//! Durable, node-local replica membership metadata.
//!
//! This store provides atomic local persistence and epoch compare-and-swap.
//! It is NOT a distributed consensus authority and does NOT fence writes at a
//! tenant database boundary. A production deployment must replace/coordinate
//! this local authority with a quorum-backed control plane and enforce fencing
//! tokens in the selected database adapter before enabling tenant writes.

use crate::host_offer_store::{
    atomic_replace, node_state_directory, set_private_directory_permissions,
    set_private_file_options, sync_state_directory,
};
use crate::replica_scheduler::{HandoffPlan, ReplicaMember, ReplicaSet, ReplicaState};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const SCHEMA_VERSION: u32 = 1;
const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PRODUCT_REPLICA_SETS: usize = 10_000;
const MAX_REPLICAS_PER_PRODUCT: usize = 1_024;
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedReplicaState {
    schema_version: u32,
    replica_sets: BTreeMap<String, ReplicaSet>,
}

struct ProcessLock {
    path: PathBuf,
    _file: File,
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct ReplicaSetStore {
    state_dir: PathBuf,
    state: PersistedReplicaState,
    _process_lock: ProcessLock,
}

impl ReplicaSetStore {
    /// Open the replica metadata store in the node's private application state.
    pub fn open_for_node(instance_id: &str) -> Result<Self, String> {
        if instance_id.is_empty()
            || instance_id.len() > 64
            || !instance_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
            })
        {
            return Err("invalid node state instance id".to_string());
        }
        Self::open(node_state_directory()?.join(format!("node-{instance_id}")))
    }

    fn open(state_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&state_dir)
            .map_err(|error| format!("cannot create replica state directory: {error}"))?;
        set_private_directory_permissions(&state_dir)?;
        let state_dir = fs::canonicalize(&state_dir)
            .map_err(|error| format!("cannot resolve replica state directory: {error}"))?;

        let lock_path = state_dir.join("replica-sets.lock");
        let mut lock_options = OpenOptions::new();
        lock_options.write(true).create_new(true);
        set_private_file_options(&mut lock_options);
        let lock_file = lock_options.open(&lock_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "replica state is already locked ({}); verify the previous node process is stopped before removing a stale lock",
                    lock_path.display()
                )
            } else {
                format!("cannot acquire replica state lock: {error}")
            }
        })?;
        let mut process_lock = ProcessLock { path: lock_path, _file: lock_file };
        writeln!(process_lock._file, "pid={}", std::process::id())
            .and_then(|_| process_lock._file.sync_all())
            .map_err(|error| format!("cannot persist replica state lock: {error}"))?;

        let state_path = state_dir.join("replica-sets.json");
        let metadata = match fs::symlink_metadata(&state_path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("cannot inspect replica state: {error}")),
        };

        let first_run = metadata.is_none();
        let state = if let Some(metadata) = metadata {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("replica state must be a regular file, not a symlink".to_string());
            }
            if metadata.len() > MAX_STORE_BYTES {
                return Err("replica state exceeds the maximum supported size".to_string());
            }
            let file = File::open(&state_path)
                .map_err(|error| format!("cannot open replica state: {error}"))?;
            let mut encoded = Vec::with_capacity(metadata.len() as usize);
            file.take(MAX_STORE_BYTES + 1)
                .read_to_end(&mut encoded)
                .map_err(|error| format!("cannot read replica state: {error}"))?;
            if encoded.len() as u64 > MAX_STORE_BYTES {
                return Err("replica state exceeds the maximum supported size".to_string());
            }
            serde_json::from_slice::<PersistedReplicaState>(&encoded)
                .map_err(|error| format!("replica state is corrupt; refusing unsafe reset: {error}"))?
        } else {
            PersistedReplicaState {
                schema_version: SCHEMA_VERSION,
                replica_sets: BTreeMap::new(),
            }
        };

        if state.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported replica state schema {}; expected {}; refusing unsafe reset",
                state.schema_version, SCHEMA_VERSION
            ));
        }
        if state.replica_sets.len() > MAX_PRODUCT_REPLICA_SETS {
            return Err("replica state exceeds the configured product limit".to_string());
        }
        for (product_id, replica_set) in &state.replica_sets {
            validate_product_id(product_id)?;
            validate_replica_set(replica_set)?;
        }

        let mut store = Self { state_dir, state, _process_lock: process_lock };
        if first_run {
            store.persist()?;
        }
        Ok(store)
    }

    /// Return a snapshot of one product's locally persisted replica membership.
    pub fn get(&self, product_id: &str) -> Option<ReplicaSet> {
        self.state.replica_sets.get(product_id).cloned()
    }

    /// Register the initial writer and replica membership for a product.
    /// The initial epoch must be non-zero and exactly one member must be PRIMARY.
    pub fn create(
        &mut self,
        product_id: &str,
        replica_set: ReplicaSet,
    ) -> Result<(), String> {
        validate_product_id(product_id)?;
        validate_replica_set(&replica_set)?;
        if self.state.replica_sets.contains_key(product_id) {
            return Err("replica_set_already_exists".to_string());
        }
        if self.state.replica_sets.len() >= MAX_PRODUCT_REPLICA_SETS {
            return Err("replica_set_store_full".to_string());
        }
        let mut next = clone_state(&self.state);
        next.replica_sets.insert(product_id.to_string(), replica_set);
        self.commit(next)
    }

    /// Revalidate a scheduler handoff plan and persist the new local writer epoch.
    ///
    /// This is still only a node-local CAS; it does not fence a remote database.
    pub fn commit_handoff(
        &mut self,
        product_id: &str,
        plan: &HandoffPlan,
        next_set: ReplicaSet,
    ) -> Result<(), String> {
        let current = self.state.replica_sets.get(product_id)
            .ok_or_else(|| "replica_set_not_found".to_string())?;
        if !plan.is_current_for(current) {
            return Err("stale_or_invalid_handoff_plan".to_string());
        }
        if plan.new_writer_epoch != next_set.writer_epoch {
            return Err("handoff_epoch_mismatch".to_string());
        }
        let next_primary = next_set.members.iter()
            .find(|member| member.state == ReplicaState::Primary)
            .ok_or_else(|| "next_primary_missing".to_string())?;
        if next_primary.peer_id != plan.new_primary_peer_id {
            return Err("handoff_candidate_mismatch".to_string());
        }
        if plan.require_attestation && !next_primary.attested {
            return Err("handoff_candidate_not_attested".to_string());
        }
        self.compare_and_swap_writer(product_id, plan.expected_writer_epoch, next_set)
    }

    /// Local compare-and-swap primitive. Not a distributed authority.
    fn compare_and_swap_writer(
        &mut self,
        product_id: &str,
        expected_epoch: u64,
        next_set: ReplicaSet,
    ) -> Result<(), String> {
        validate_product_id(product_id)?;
        let current = self.state.replica_sets.get(product_id)
            .ok_or_else(|| "replica_set_not_found".to_string())?;
        if current.writer_epoch != expected_epoch {
            return Err("stale_writer_epoch".to_string());
        }
        let required_next_epoch = expected_epoch.checked_add(1)
            .ok_or_else(|| "writer_epoch_exhausted".to_string())?;
        if next_set.writer_epoch != required_next_epoch {
            return Err("invalid_next_writer_epoch".to_string());
        }
        validate_replica_set(&next_set)?;
        let old_primary = current.members.iter()
            .find(|member| member.state == ReplicaState::Primary)
            .ok_or_else(|| "current_primary_missing".to_string())?;
        let new_primary = next_set.members.iter()
            .find(|member| member.state == ReplicaState::Primary)
            .ok_or_else(|| "next_primary_missing".to_string())?;
        if old_primary.peer_id == new_primary.peer_id {
            return Err("writer_identity_unchanged".to_string());
        }
        if !new_primary.admitted || !new_primary.healthy || !new_primary.capacity_available {
            return Err("next_primary_not_ready".to_string());
        }
        if new_primary.applied_seq < old_primary.applied_seq {
            return Err("next_primary_behind_current_writer".to_string());
        }

        let mut next = clone_state(&self.state);
        next.replica_sets.insert(product_id.to_string(), next_set);
        self.commit(next)
    }

    fn commit(&mut self, next: PersistedReplicaState) -> Result<(), String> {
        self.persist_state(&next)?;
        self.state = next;
        Ok(())
    }

    fn persist(&self) -> Result<(), String> {
        self.persist_state(&self.state)
    }

    fn persist_state(&self, state: &PersistedReplicaState) -> Result<(), String> {
        let encoded = serde_json::to_vec(state)
            .map_err(|error| format!("cannot serialize replica state: {error}"))?;
        if encoded.len() as u64 > MAX_STORE_BYTES {
            return Err("replica state would exceed the maximum supported size".to_string());
        }
        let target = self.state_dir.join("replica-sets.json");
        let temp_id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temporary = self.state_dir.join(format!(
            "replica-sets.{}.{}.tmp",
            std::process::id(),
            temp_id
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_private_file_options(&mut options);
        let mut file = options.open(&temporary)
            .map_err(|error| format!("cannot create temporary replica state: {error}"))?;
        if let Err(error) = file.write_all(&encoded).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot flush temporary replica state: {error}"));
        }
        drop(file);
        if let Err(error) = atomic_replace(&temporary, &target) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot atomically replace replica state: {error}"));
        }
        sync_state_directory(&self.state_dir)?;
        Ok(())
    }
}

fn clone_state(state: &PersistedReplicaState) -> PersistedReplicaState {
    PersistedReplicaState {
        schema_version: state.schema_version,
        replica_sets: state.replica_sets.clone(),
    }
}

fn validate_product_id(product_id: &str) -> Result<(), String> {
    if product_id.is_empty()
        || product_id.len() > 128
        || !product_id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
        })
    {
        return Err("invalid_product_id".to_string());
    }
    Ok(())
}

fn validate_replica_set(replica_set: &ReplicaSet) -> Result<(), String> {
    if replica_set.writer_epoch == 0 {
        return Err("writer_epoch_must_be_nonzero".to_string());
    }
    if replica_set.members.is_empty() {
        return Err("replica_set_must_not_be_empty".to_string());
    }
    if replica_set.members.len() > MAX_REPLICAS_PER_PRODUCT {
        return Err("replica_set_exceeds_member_limit".to_string());
    }
    let mut peer_ids = HashSet::with_capacity(replica_set.members.len());
    let mut primary_count = 0usize;
    for member in &replica_set.members {
        if member.peer_id.trim().is_empty() || member.peer_id.len() > 128 {
            return Err("invalid_replica_peer_id".to_string());
        }
        if !peer_ids.insert(member.peer_id.as_str()) {
            return Err("duplicate_replica_peer_id".to_string());
        }
        if member.state == ReplicaState::Primary {
            primary_count += 1;
        }
    }
    if primary_count != 1 {
        return Err("replica_set_must_have_exactly_one_primary".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    fn test_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "decentralhost-replica-store-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn member(peer_id: &str, state: ReplicaState, applied_seq: u64) -> ReplicaMember {
        ReplicaMember {
            peer_id: peer_id.to_string(),
            state,
            applied_seq,
            admitted: true,
            healthy: true,
            capacity_available: true,
            attested: true,
        }
    }

    fn initial_set() -> ReplicaSet {
        ReplicaSet {
            writer_epoch: 1,
            members: vec![
                member("host-a", ReplicaState::Primary, 42),
                member("host-b", ReplicaState::Follower, 42),
            ],
        }
    }

    fn promoted_set() -> ReplicaSet {
        ReplicaSet {
            writer_epoch: 2,
            members: vec![
                member("host-a", ReplicaState::Follower, 42),
                member("host-b", ReplicaState::Primary, 42),
            ],
        }
    }

    #[test]
    fn membership_survives_store_reopen() {
        let dir = test_dir();
        {
            let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
            store.create("product-1", initial_set()).unwrap();
        }
        {
            let store = ReplicaSetStore::open(dir.clone()).unwrap();
            assert_eq!(store.get("product-1"), Some(initial_set()));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writer_epoch_compare_and_swap_is_durable_and_monotonic() {
        let dir = test_dir();
        {
            let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
            store.create("product-1", initial_set()).unwrap();
            let plan = crate::replica_scheduler::plan_handoff(
                &initial_set(),
                "host-b",
                crate::replica_scheduler::HandoffPolicy { require_attestation: true },
            ).unwrap();
            store.commit_handoff("product-1", &plan, promoted_set()).unwrap();
        }
        {
            let store = ReplicaSetStore::open(dir.clone()).unwrap();
            assert_eq!(store.get("product-1"), Some(promoted_set()));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_epoch_cannot_overwrite_a_newer_writer() {
        let dir = test_dir();
        let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
        store.create("product-1", initial_set()).unwrap();
        let plan = crate::replica_scheduler::plan_handoff(
            &initial_set(),
            "host-b",
            crate::replica_scheduler::HandoffPolicy { require_attestation: true },
        ).unwrap();
        store.commit_handoff("product-1", &plan, promoted_set()).unwrap();
        assert_eq!(
            store.compare_and_swap_writer("product-1", 1, promoted_set()),
            Err("stale_writer_epoch".to_string())
        );
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn product_membership_is_isolated_by_product_id() {
        let dir = test_dir();
        let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
        store.create("product-a", initial_set()).unwrap();
        assert_eq!(store.get("product-b"), None);
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_duplicate_peer_ids_and_multiple_primaries() {
        let dir = test_dir();
        let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
        let mut duplicate = initial_set();
        duplicate.members[1].peer_id = "host-a".to_string();
        assert!(store.create("duplicate", duplicate).is_err());

        let mut two_primaries = initial_set();
        two_primaries.members[1].state = ReplicaState::Primary;
        assert!(store.create("two-primaries", two_primaries).is_err());

        let mut no_primary = initial_set();
        no_primary.members[0].state = ReplicaState::Follower;
        assert!(store.create("no-primary", no_primary).is_err());
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_epoch_jump_and_same_writer_promotion() {
        let dir = test_dir();
        let mut store = ReplicaSetStore::open(dir.clone()).unwrap();
        store.create("product-1", initial_set()).unwrap();

        let mut epoch_jump = promoted_set();
        epoch_jump.writer_epoch = 3;
        assert_eq!(
            store.compare_and_swap_writer("product-1", 1, epoch_jump),
            Err("invalid_next_writer_epoch".to_string())
        );
        let mut same_writer = initial_set();
        same_writer.writer_epoch = 2;
        assert_eq!(
            store.compare_and_swap_writer("product-1", 1, same_writer),
            Err("writer_identity_unchanged".to_string())
        );

        let plan = crate::replica_scheduler::plan_handoff(
            &initial_set(),
            "host-b",
            crate::replica_scheduler::HandoffPolicy { require_attestation: true },
        ).unwrap();
        let mut unattested_next = promoted_set();
        unattested_next.members[1].attested = false;
        assert_eq!(
            store.commit_handoff("product-1", &plan, unattested_next),
            Err("handoff_candidate_not_attested".to_string())
        );
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_state_fails_closed_instead_of_resetting_membership() {
        let dir = test_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("replica-sets.json"), b"{broken").unwrap();
        assert!(ReplicaSetStore::open(dir.clone()).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn second_store_cannot_open_same_state_directory_concurrently() {
        let dir = test_dir();
        let first = ReplicaSetStore::open(dir.clone()).unwrap();
        assert!(ReplicaSetStore::open(dir.clone()).is_err());
        drop(first);
        assert!(ReplicaSetStore::open(dir.clone()).is_ok());
        let _ = fs::remove_dir_all(dir);
    }
}
