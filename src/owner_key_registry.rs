//! Owner-local immutable key checkpoints, not a distributed freshness authority.
//! Only a separately trusted current checkpoint hash and epoch select a record.
//! This module does not activate execution keys, re-encrypt data or revoke keys.

use crate::tenant_identity::WorkloadId;
use std::io::Read;
use std::path::{Path, PathBuf};

const HEADER: &[u8; 6] = b"DHKR\x00\x01";
pub(super) const CHECKPOINT_LEN: usize = 6 + 16 + 32 + 4 + 32 + 32;
const LEN: usize = CHECKPOINT_LEN;
const MAX_EPOCH: u32 = 0x7fff_ffff;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyCheckpoint {
    fingerprint: [u8; 16],
    workload_id: WorkloadId,
    epoch: u32,
    envelope_hash: [u8; 32],
    previous_hash: [u8; 32],
}

impl KeyCheckpoint {
    pub(super) fn initial(
        fingerprint: [u8; 16],
        workload_id: WorkloadId,
        envelope_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        Self::checked(fingerprint, workload_id, 1, envelope_hash, [0; 32])
    }

    fn checked(
        fingerprint: [u8; 16],
        workload_id: WorkloadId,
        epoch: u32,
        envelope_hash: [u8; 32],
        previous_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        if !(1..=MAX_EPOCH).contains(&epoch)
            || envelope_hash == [0; 32]
            || (epoch == 1) != (previous_hash == [0; 32])
        {
            return Err("invalid key checkpoint epoch or hash");
        }
        Ok(Self {
            fingerprint,
            workload_id,
            epoch,
            envelope_hash,
            previous_hash,
        })
    }

    // Constructs a proposed successor, never an activation.
    pub(super) fn successor(&self, envelope_hash: [u8; 32]) -> Result<Self, &'static str> {
        if envelope_hash == self.envelope_hash {
            return Err("successor must reference a new envelope");
        }
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or("key checkpoint epoch exhausted")?;
        Self::checked(
            self.fingerprint,
            self.workload_id,
            epoch,
            envelope_hash,
            self.hash(),
        )
    }

    pub(super) fn to_bytes(&self) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        bytes[..6].copy_from_slice(HEADER);
        bytes[6..22].copy_from_slice(&self.fingerprint);
        bytes[22..54].copy_from_slice(self.workload_id.as_bytes());
        bytes[54..58].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[58..90].copy_from_slice(&self.envelope_hash);
        bytes[90..122].copy_from_slice(&self.previous_hash);
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != LEN || &bytes[..6] != HEADER {
            return Err("invalid key checkpoint format or length");
        }
        let field = "invalid key checkpoint field";
        Self::checked(
            bytes[6..22].try_into().map_err(|_| field)?,
            WorkloadId::from_bytes(bytes[22..54].try_into().map_err(|_| field)?),
            u32::from_be_bytes(bytes[54..58].try_into().map_err(|_| field)?),
            bytes[58..90].try_into().map_err(|_| field)?,
            bytes[90..122].try_into().map_err(|_| field)?,
        )
    }

    pub(super) fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_bytes()).as_bytes()
    }

    pub(super) fn epoch(&self) -> u32 {
        self.epoch
    }

    pub(super) fn decision_path(&self, root: &Path) -> PathBuf {
        root.join(format!(
            "{}-{}-{:08x}.dhrd",
            hex::encode(self.fingerprint),
            hex::encode(self.workload_id.as_bytes()),
            self.epoch
        ))
    }

    pub(super) fn envelope_hash(&self) -> &[u8; 32] {
        &self.envelope_hash
    }

    fn path(root: &Path, fingerprint: &[u8; 16], workload_id: WorkloadId, epoch: u32) -> PathBuf {
        root.join(format!(
            "{}-{}-{:08x}.dhkr",
            hex::encode(fingerprint),
            hex::encode(workload_id.as_bytes()),
            epoch
        ))
    }

    /// The caller must have authenticated the pinned envelope before this
    /// operation. Exclusive publication prevents replacing an initial record
    /// in this registry directory, including concurrent registrations.
    pub(super) fn publish_initial(&self, root: &Path) -> Result<(), &'static str> {
        if self.epoch != 1 {
            return Err("only initial key registration is enabled");
        }
        crate::owner_file_access::publish_new_private(
            &Self::path(root, &self.fingerprint, self.workload_id, self.epoch),
            &self.to_bytes(),
        )
    }

    /// Idempotent initial enrollment/retry. Only the exact authenticated
    /// checkpoint may already exist; do not repair or replace bad records.
    pub(super) fn ensure_initial(&self, root: &Path) -> Result<(), &'static str> {
        if self.epoch != 1 {
            return Err("only initial key registration is enabled");
        }
        let path = Self::path(root, &self.fingerprint, self.workload_id, 1);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                Self::load_pinned(root, &self.fingerprint, self.workload_id, 1, &self.hash())?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.publish_initial(root)
            }
            Err(_) => Err("cannot inspect initial checkpoint"),
        }
    }

    /// Check a separate owner-controlled journal. Directory enumeration is
    /// not a trust anchor: the caller still supplies an independent exact
    /// hash and epoch, and every canonical record must form one chain.
    /// No API here advances the journal or activates a prepared rotation.
    pub(super) fn require_current(
        root: &Path,
        fingerprint: &[u8; 16],
        workload_id: WorkloadId,
        epoch: u32,
        hash: &[u8; 32],
    ) -> Result<Self, &'static str> {
        let checkpoint = Self::load_pinned(root, fingerprint, workload_id, epoch, hash)?;
        let head = Self::journal_head(root, fingerprint, workload_id)?
            .ok_or("missing independent freshness journal")?;
        if head != checkpoint {
            return Err("stale key checkpoint: freshness journal has a different current epoch");
        }
        Ok(checkpoint)
    }

    fn journal_head(
        root: &Path,
        fingerprint: &[u8; 16],
        workload_id: WorkloadId,
    ) -> Result<Option<Self>, &'static str> {
        const MAX_DIRECTORY_ENTRIES: usize = 65_536;
        const MAX_CHAIN_ENTRIES: usize = 4096;
        let _guard = crate::owner_file_access::check_private_parent(&root.join("freshness-probe"))?;
        let prefix = format!(
            "{}-{}-",
            hex::encode(fingerprint),
            hex::encode(workload_id.as_bytes())
        );
        let mut epochs = Vec::new();
        // The private directory and same-account boundary are trusted.
        // Bound both enumeration and per-workload work; reject rather than
        // silently truncate a journal or skip a malformed scoped entry.
        for (index, item) in std::fs::read_dir(root)
            .map_err(|_| "cannot enumerate freshness journal")?
            .enumerate()
        {
            if index >= MAX_DIRECTORY_ENTRIES {
                return Err("freshness directory exceeds entry limit");
            }
            let item = item.map_err(|_| "cannot inspect freshness entry")?;
            let name = item.file_name();
            let Some(name) = name.to_str() else {
                return Err("invalid freshness filename");
            };
            let Some(suffix) = name.strip_prefix(&prefix) else {
                continue;
            };
            let digits = suffix
                .strip_suffix(".dhkr")
                .ok_or("invalid scoped freshness filename")?;
            if digits.len() != 8 {
                return Err("invalid scoped freshness epoch");
            }
            let epoch =
                u32::from_str_radix(digits, 16).map_err(|_| "invalid scoped freshness epoch")?;
            if !(1..=MAX_EPOCH).contains(&epoch) || digits != format!("{epoch:08x}") {
                return Err("noncanonical scoped freshness epoch");
            }
            if epochs.len() >= MAX_CHAIN_ENTRIES {
                return Err("freshness chain exceeds entry limit");
            }
            epochs.push(epoch);
        }
        epochs.sort_unstable();
        let mut previous: Option<Self> = None;
        for (index, epoch) in epochs.into_iter().enumerate() {
            if epoch != index as u32 + 1 {
                return Err("freshness journal has a gap or duplicate epoch");
            }
            let path = Self::path(root, fingerprint, workload_id, epoch);
            let mut bytes = Vec::with_capacity(LEN + 1);
            crate::owner_file_access::open_regular(&path, true)?
                .take((LEN + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read freshness checkpoint")?;
            let current = Self::from_bytes(&bytes)?;
            if &current.fingerprint != fingerprint
                || current.workload_id != workload_id
                || current.epoch != epoch
            {
                return Err("freshness checkpoint scope mismatch");
            }
            if let Some(old) = previous {
                if old.successor(current.envelope_hash)? != current {
                    return Err("freshness checkpoint chain mismatch");
                }
            }
            previous = Some(current);
        }
        Ok(previous)
    }

    pub(super) fn enroll_freshness(&self, root: &Path) -> Result<(), &'static str> {
        if self.epoch != 1 {
            return Err("only initial freshness enrollment is enabled");
        }
        if let Some(head) = Self::journal_head(root, &self.fingerprint, self.workload_id)? {
            if head != *self {
                return Err("freshness journal already contains a different current checkpoint");
            }
            return Ok(());
        }
        self.ensure_initial(root)?;
        Self::require_current(
            root,
            &self.fingerprint,
            self.workload_id,
            self.epoch,
            &self.hash(),
        )?;
        Ok(())
    }

    pub(super) fn load_pinned(
        root: &Path,
        fingerprint: &[u8; 16],
        workload_id: WorkloadId,
        epoch: u32,
        expected_hash: &[u8; 32],
    ) -> Result<Self, &'static str> {
        if !(1..=MAX_EPOCH).contains(&epoch) {
            return Err("invalid expected checkpoint epoch");
        }
        let path = Self::path(root, fingerprint, workload_id, epoch);
        let file = crate::owner_file_access::open_regular(&path, true)?;
        let mut bytes = Vec::with_capacity(LEN + 1);
        file.take((LEN + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read key checkpoint")?;
        if bytes.len() != LEN || blake3::hash(&bytes).as_bytes() != expected_hash {
            return Err("key checkpoint does not match the independently trusted hash");
        }
        let checkpoint = Self::from_bytes(&bytes)?;
        if &checkpoint.fingerprint != fingerprint
            || checkpoint.workload_id != workload_id
            || checkpoint.epoch != epoch
        {
            return Err("key checkpoint context mismatch");
        }
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> KeyCheckpoint {
        KeyCheckpoint::initial([1; 16], WorkloadId::from_bytes([2; 32]), [3; 32]).unwrap()
    }

    #[test]
    fn separate_freshness_journal_rejects_stale_valid_pins_and_gaps() {
        let dir = crate::owner_file_access::private_test_dir();
        let first = initial();
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            1,
            &first.hash()
        )
        .is_err());
        first.enroll_freshness(dir.path()).unwrap();
        first.enroll_freshness(dir.path()).unwrap();
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            1,
            &first.hash()
        )
        .is_ok());
        // Simulate a later committed checkpoint. Production activation
        // remains disabled; a preparation alone cannot publish this record.
        let second = first.successor([5; 32]).unwrap();
        let path = KeyCheckpoint::path(dir.path(), &first.fingerprint, first.workload_id, 2);
        crate::owner_file_access::publish_new_private(&path, &second.to_bytes()).unwrap();
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            1,
            &first.hash()
        )
        .is_err());
        assert!(first.enroll_freshness(dir.path()).is_err());
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            2,
            &second.hash()
        )
        .is_ok());
        std::fs::remove_file(KeyCheckpoint::path(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            1,
        ))
        .unwrap();
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            2,
            &second.hash()
        )
        .is_err());
        assert!(first.enroll_freshness(dir.path()).is_err());
    }

    #[test]
    fn freshness_rejects_fork_and_wrong_scope_and_preserves_initial_retry() {
        let dir = crate::owner_file_access::private_test_dir();
        let first = initial();
        first.ensure_initial(dir.path()).unwrap();
        first.ensure_initial(dir.path()).unwrap();
        let alternate =
            KeyCheckpoint::initial(first.fingerprint, first.workload_id, [9; 32]).unwrap();
        assert!(alternate.ensure_initial(dir.path()).is_err());
        let next = alternate.successor([5; 32]).unwrap();
        let path = KeyCheckpoint::path(dir.path(), &first.fingerprint, first.workload_id, 2);
        crate::owner_file_access::publish_new_private(&path, &next.to_bytes()).unwrap();
        assert!(KeyCheckpoint::require_current(
            dir.path(),
            &first.fingerprint,
            first.workload_id,
            2,
            &next.hash()
        )
        .is_err());
    }

    #[test]
    fn initial_record_is_immutable_and_lookup_requires_independent_pin() {
        let dir = crate::owner_file_access::private_test_dir();
        let checkpoint = initial();
        checkpoint.publish_initial(dir.path()).unwrap();
        let loaded = KeyCheckpoint::load_pinned(
            dir.path(),
            &checkpoint.fingerprint,
            checkpoint.workload_id,
            1,
            &checkpoint.hash(),
        )
        .unwrap();
        assert_eq!(loaded.envelope_hash(), &[3; 32]);
        let alternative =
            KeyCheckpoint::initial(checkpoint.fingerprint, checkpoint.workload_id, [4; 32])
                .unwrap();
        assert!(alternative.publish_initial(dir.path()).is_err());
        assert!(KeyCheckpoint::load_pinned(
            dir.path(),
            &checkpoint.fingerprint,
            checkpoint.workload_id,
            1,
            &alternative.hash(),
        )
        .is_err());
        let path = KeyCheckpoint::path(
            dir.path(),
            &checkpoint.fingerprint,
            checkpoint.workload_id,
            1,
        );
        std::fs::write(&path, alternative.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(),
            &checkpoint.fingerprint,
            checkpoint.workload_id,
            1,
            &checkpoint.hash(),
        )
        .is_err());
    }

    #[test]
    fn valid_successor_links_previous_record_but_cannot_be_activated() {
        let dir = crate::owner_file_access::private_test_dir();
        let previous = initial();
        let next = previous.successor([5; 32]).unwrap();
        assert_eq!(next.epoch, 2);
        assert_eq!(next.previous_hash, previous.hash());
        assert_eq!(next.workload_id.as_bytes(), previous.workload_id.as_bytes());
        assert!(previous.successor(previous.envelope_hash).is_err());
        assert!(next.publish_initial(dir.path()).is_err());
        let last = KeyCheckpoint::checked(
            previous.fingerprint,
            previous.workload_id,
            MAX_EPOCH,
            [6; 32],
            [7; 32],
        )
        .unwrap();
        assert!(last.successor([8; 32]).is_err());
    }

    #[test]
    fn rejects_cross_scope_and_wrong_epoch_even_with_matching_hash() {
        let dir = crate::owner_file_access::private_test_dir();
        let checkpoint = initial();
        let wrong_id = WorkloadId::from_bytes([9; 32]);
        let path = KeyCheckpoint::path(dir.path(), &checkpoint.fingerprint, wrong_id, 2);
        crate::owner_file_access::publish_new_private(&path, &checkpoint.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(),
            &checkpoint.fingerprint,
            wrong_id,
            2,
            &checkpoint.hash(),
        )
        .is_err());
        let path = KeyCheckpoint::path(dir.path(), &[9; 16], checkpoint.workload_id, 1);
        crate::owner_file_access::publish_new_private(&path, &checkpoint.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(),
            &[9; 16],
            checkpoint.workload_id,
            1,
            &checkpoint.hash(),
        )
        .is_err());
    }

    #[test]
    fn checkpoint_parser_rejects_trailing_bytes_and_invalid_chain_fields() {
        let bytes = initial().to_bytes();
        assert!(KeyCheckpoint::from_bytes(&bytes[..LEN - 1]).is_err());
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(KeyCheckpoint::from_bytes(&extra).is_err());
        for (offset, value) in [(5, 2), (57, 0), (90, 1), (57, 2)] {
            let mut bad = bytes;
            bad[offset] = value;
            assert!(KeyCheckpoint::from_bytes(&bad).is_err());
        }
    }

    #[test]
    fn two_concurrent_registrations_cannot_replace_the_winner() {
        let dir = crate::owner_file_access::private_test_dir();
        let first = initial();
        let second = KeyCheckpoint::initial(first.fingerprint, first.workload_id, [8; 32]).unwrap();
        let root = dir.path();
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| first.publish_initial(root));
            let b = s.spawn(|| second.publish_initial(root));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        let winner = if a.is_ok() { first } else { second };
        assert!(KeyCheckpoint::load_pinned(
            root,
            &winner.fingerprint,
            winner.workload_id,
            1,
            &winner.hash(),
        )
        .is_ok());
    }
}
