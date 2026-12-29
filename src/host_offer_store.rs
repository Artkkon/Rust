use crate::economy::HostOffer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const SCHEMA_VERSION: u32 = 1;
pub(crate) const MAX_STORE_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_REMOTE_PUBLISHERS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    schema_version: u32,
    local_offer: HostOffer,
    remote_offers: BTreeMap<String, HostOffer>,
}

use crate::process_lock::ProcessLock;

pub struct HostOfferStore {
    state_dir: PathBuf,
    state: PersistedState,
    _process_lock: ProcessLock,
}

impl HostOfferStore {
    pub fn open_for_node(instance_id: &str) -> Result<Self, String> {
        if instance_id.is_empty()
            || instance_id.len() > 64
            || !instance_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == 45 || byte == 95)
        {
            return Err("invalid node state instance id".to_string());
        }
        Self::open(state_directory()?.join(format!("node-{instance_id}")))
    }

    fn open(state_dir: PathBuf) -> Result<Self, String> {
        crate::identity::ensure_state_root(&state_dir)
            .map_err(|error| format!("cannot prepare private node state directory: {error}"))?;
        let process_lock = ProcessLock::acquire(&state_dir.join("host-offers.lock"))?;

        let state_path = state_dir.join("host-offers.json");
        let state_metadata = match fs::symlink_metadata(&state_path) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("cannot inspect host offer store: {error}")),
        };
        let first_run = state_metadata.is_none();
        let mut state = if let Some(metadata) = state_metadata {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("host offer store must be a regular file, not a symlink".to_string());
            }
            if metadata.len() > MAX_STORE_BYTES {
                return Err("host offer store exceeds the maximum supported size".to_string());
            }
            let file = File::open(&state_path)
                .map_err(|error| format!("cannot open host offer store: {error}"))?;
            let mut encoded = Vec::with_capacity(metadata.len() as usize);
            file.take(MAX_STORE_BYTES + 1)
                .read_to_end(&mut encoded)
                .map_err(|error| format!("cannot read host offer store: {error}"))?;
            if encoded.len() as u64 > MAX_STORE_BYTES {
                return Err("host offer store exceeds the maximum supported size".to_string());
            }
            serde_json::from_slice::<PersistedState>(&encoded)
                .map_err(|error| format!("host offer store is corrupt; refusing unsafe reset: {error}"))?
        } else {
            PersistedState {
                schema_version: SCHEMA_VERSION,
                local_offer: HostOffer::default(),
                remote_offers: BTreeMap::new(),
            }
        };

        if state.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported host offer store schema {}; expected {}; refusing unsafe reset",
                state.schema_version, SCHEMA_VERSION
            ));
        }

        let now = unix_now();
        if state.local_offer.offer_version == 0
            || state.local_offer.issued_at_unix > now.saturating_add(60)
            || state.local_offer.expires_at_unix <= state.local_offer.issued_at_unix
            || state.local_offer.expires_at_unix.saturating_sub(state.local_offer.issued_at_unix)
                > HostOffer::MAX_LIFETIME_SECS
        {
            return Err("persisted local host offer has invalid version or lifetime; refusing unsafe reset".to_string());
        }
        let local_offer_expired = state.local_offer.expires_at_unix <= now;
        if local_offer_expired {
            state.local_offer.renew(now)?;
        }
        state.local_offer.validate_at(now)
            .map_err(|reason| format!("persisted local host offer is invalid: {reason}"))?;
        if state.remote_offers.len() > MAX_REMOTE_PUBLISHERS {
            return Err("persisted remote host offer catalogue exceeds its configured bound".to_string());
        }
        for (peer_id, offer) in &state.remote_offers {
            if peer_id.is_empty() || peer_id.len() > 128 {
                return Err("persisted remote host offer has an invalid publisher id".to_string());
            }
            if offer.expires_at_unix > now {
                offer.validate_at(now)
                    .map_err(|reason| format!("persisted remote offer from {peer_id} is invalid: {reason}"))?;
            }
        }

        let expired_remote_count = state.remote_offers.len();
        state.remote_offers.retain(|_, offer| offer.expires_at_unix > now);
        let changed = first_run || local_offer_expired || state.remote_offers.len() != expired_remote_count;
        let store = Self {
            state_dir,
            state,
            _process_lock: process_lock,
        };
        if changed {
            store.persist_state(&store.state, first_run)?;
        }
        Ok(store)
    }

    pub fn local_offer(&self) -> HostOffer {
        self.state.local_offer.clone()
    }

    pub fn remote_offers(&self) -> BTreeMap<String, HostOffer> {
        self.state.remote_offers.clone()
    }

    pub fn update_local_prices(
        &mut self,
        storage: u64,
        bandwidth: u64,
        ram: u64,
        vram: u64,
        gpu_second: u64,
        now: u64,
    ) -> Result<HostOffer, String> {
        let mut next = self.state.clone();
        next.local_offer.update_prices(storage, bandwidth, ram, vram, gpu_second, now)?;
        next.local_offer.validate_at(now)
            .map_err(|reason| format!("updated local host offer is invalid: {reason}"))?;
        self.commit(next)?;
        Ok(self.state.local_offer.clone())
    }

    pub fn renew_local_offer(&mut self, now: u64) -> Result<HostOffer, String> {
        let mut next = self.state.clone();
        next.local_offer.renew(now)?;
        next.local_offer.validate_at(now)
            .map_err(|reason| format!("renewed local host offer is invalid: {reason}"))?;
        self.commit(next)?;
        Ok(self.state.local_offer.clone())
    }

    pub fn store_remote_offer(
        &mut self,
        authenticated_peer_id: &str,
        offer: HostOffer,
        now: u64,
    ) -> Result<u64, &'static str> {
        if authenticated_peer_id.is_empty() || authenticated_peer_id.len() > 128 {
            return Err("invalid_publisher_id");
        }
        offer.validate_at(now)?;
        let current = self.state.remote_offers.get(authenticated_peer_id);
        match current {
            Some(existing) if offer.offer_version < existing.offer_version => {
                return Err("stale_offer_version");
            }
            Some(existing) if offer.offer_version == existing.offer_version && *existing == offer => {
                return Ok(existing.offer_version);
            }
            Some(existing) if offer.offer_version == existing.offer_version => {
                return Err("conflicting_offer_version");
            }
            _ => {}
        }
        if current.is_none() && self.state.remote_offers.len() >= MAX_REMOTE_PUBLISHERS {
            return Err("offer_store_full");
        }

        let version = offer.offer_version;
        let mut next = self.state.clone();
        next.remote_offers.insert(authenticated_peer_id.to_string(), offer);
        self.commit(next).map_err(|_| "offer_persistence_failed")?;
        Ok(version)
    }

    pub fn prune_expired_remote(&mut self, now: u64) -> Result<usize, String> {
        let mut next = self.state.clone();
        let before = next.remote_offers.len();
        next.remote_offers.retain(|_, offer| offer.expires_at_unix > now);
        let removed = before - next.remote_offers.len();
        if removed > 0 {
            self.commit(next)?;
        }
        Ok(removed)
    }

    fn commit(&mut self, next: PersistedState) -> Result<(), String> {
        self.persist_state(&next, false)?;
        self.state = next;
        Ok(())
    }

    fn persist_state(&self, state: &PersistedState, first_run: bool) -> Result<(), String> {
        let encoded = serde_json::to_vec(state)
            .map_err(|error| format!("cannot serialize host offer store: {error}"))?;
        if encoded.len() as u64 > MAX_STORE_BYTES {
            return Err("host offer store would exceed the maximum supported size".to_string());
        }
        #[cfg(windows)]
        return self.persist_private(&encoded, first_run).map_err(str::to_string);
        #[cfg(not(windows))]
        {
            let _ = first_run;
            self.persist_local(&encoded)
        }
    }

    #[cfg(windows)]
    fn persist_private(&self, encoded: &[u8], first_run: bool) -> Result<(), &'static str> {
        use crate::owner_file_windows as windows;
        use rand::RngCore;

        // A temporary file made with the process default ACL may be
        // unreadable on a later launch. Give each new version the same
        // explicit user protection as the node directory at creation.
        let target = self.state_dir.join("host-offers.json");
        let guard = crate::owner_file_access::check_private_parent(&target)?;
        let mut random = [0; 16];
        rand::rngs::OsRng.try_fill_bytes(&mut random)
            .map_err(|_| "cannot generate temporary host offer name")?;
        let temp = format!("host-offers.{}.tmp", hex::encode(random));
        let mut file = windows::create_private_at(guard.parent(), std::ffi::OsStr::new(&temp))?;
        let result = (|| {
            crate::private_file_windows::verify_private_handle(&file)?;
            file.write_all(encoded).and_then(|_| file.sync_all())
                .map_err(|_| "cannot flush temporary host offer store")?;
            if first_run {
                windows::rename_new(&file, guard.parent(), guard.leaf())
            } else {
                windows::replace_host_offers(&file, &guard)
            }
        })();
        if result.is_err() {
            windows::discard_temporary(&file);
        }
        result
    }

    #[cfg(not(windows))]
    fn persist_local(&self, encoded: &[u8]) -> Result<(), String> {
        let target = self.state_dir.join("host-offers.json");
        let temporary = self.state_dir.join(format!("host-offers.{}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_private_file_options(&mut options);
        let mut file = options.open(&temporary)
            .map_err(|error| format!("cannot create temporary host offer store: {error}"))?;
        let write_result = file.write_all(encoded).and_then(|_| file.sync_all());
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot flush temporary host offer store: {error}"));
        }
        drop(file);
        if let Err(error) = atomic_replace(&temporary, &target) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("cannot atomically replace host offer store: {error}"));
        }
        sync_state_directory(&self.state_dir)?;
        Ok(())
    }
}


fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn ensure_absolute(path: PathBuf) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Err("node state directory must be an absolute path; refusing to use the working directory".to_string())
    }
}

pub(crate) fn node_state_directory() -> Result<PathBuf, String> {
    state_directory()
}

fn state_directory() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .ok_or("LOCALAPPDATA/APPDATA is not configured")?;
        return ensure_absolute(PathBuf::from(root).join("DecentralHost").join("node-state"));
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").ok_or("HOME is not configured")?;
        return ensure_absolute(PathBuf::from(home).join("Library").join("Application Support").join("DecentralHost").join("node-state"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(root) = std::env::var_os("XDG_STATE_HOME") {
            return ensure_absolute(PathBuf::from(root).join("decentralhost").join("node"));
        }
        let home = std::env::var_os("HOME").ok_or("HOME is not configured")?;
        return ensure_absolute(PathBuf::from(home).join(".local").join("state").join("decentralhost").join("node"));
    }
    #[allow(unreachable_code)]
    Err("unsupported operating system for node state directory".to_string())
}

#[cfg(unix)]
pub(crate) fn set_private_directory_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("cannot restrict node state directory permissions: {error}"))
}

#[cfg(not(unix))]
pub(crate) fn set_private_directory_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn set_private_file_options(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
pub(crate) fn set_private_file_options(_options: &mut OpenOptions) {}

#[cfg(unix)]
pub(crate) fn sync_state_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| format!("host offer store committed but directory sync failed: {error}"))
}

#[cfg(not(unix))]
pub(crate) fn sync_state_directory(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
pub(crate) fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "Kernel32")]
    extern "system" {
        fn MoveFileExW(existing_name: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    let source_wide: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination_wide: Vec<u16> = destination.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        MoveFileExW(source_wide.as_ptr(), destination_wide.as_ptr(), 0x1 | 0x8)
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn first_open_persists_default_and_restart_preserves_version() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        let first_version;
        {
            let store = HostOfferStore::open(dir.clone()).unwrap();
            first_version = store.local_offer().offer_version;
            assert_eq!(first_version, 1);
        }
        {
            let store = HostOfferStore::open(dir.clone()).unwrap();
            assert_eq!(store.local_offer().offer_version, first_version);
        }
    }

    #[cfg(windows)]
    #[test]
    fn every_replacement_is_private_and_failed_writes_preserve_the_previous_version() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path();
        let path = dir.join("host-offers.json");
        for version in 1..=4 {
            let mut store = HostOfferStore::open(dir.to_owned()).unwrap();
            assert_eq!(store.local_offer().offer_version, version);
            let before = fs::read(&path).unwrap();
            let held = OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
            crate::private_file_windows::verify_private_handle(&held).unwrap();
            assert!(store.renew_local_offer(unix_now()).is_err());
            assert_eq!(store.local_offer().offer_version, version);
            drop(held);
            assert_eq!(fs::read(&path).unwrap(), before);
            assert_eq!(store.renew_local_offer(unix_now()).unwrap().offer_version, version + 1);
            drop(store);
            crate::owner_file_access::open_regular(&path, true).unwrap();
            assert!(!fs::read_dir(dir).unwrap().any(|e| e.unwrap().path().extension().is_some_and(|s| s == "tmp")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn unreadable_catalogue_is_never_reinitialized() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path();
        let path = dir.join("host-offers.json");
        drop(HostOfferStore::open(dir.to_owned()).unwrap());
        let before = fs::read(&path).unwrap();
        let held = OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        let error = HostOfferStore::open(dir.to_owned()).err().unwrap();
        assert!(error.contains("cannot open host offer store"));
        drop(held);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(HostOfferStore::open(dir.to_owned()).unwrap().local_offer().offer_version, 1);
    }

    #[test]
    fn local_update_is_durable_before_return_and_advances_after_restart() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        {
            let mut store = HostOfferStore::open(dir.clone()).unwrap();
            let updated = store.update_local_prices(100, 50, 20, 10, 5, unix_now()).unwrap();
            assert_eq!(updated.offer_version, 2);
            assert_eq!(updated.price_per_mb_storage, 100);
        }
        {
            let mut store = HostOfferStore::open(dir.clone()).unwrap();
            assert_eq!(store.local_offer().offer_version, 2);
            let renewed = store.renew_local_offer(unix_now()).unwrap();
            assert_eq!(renewed.offer_version, 3);
        }
    }

    #[test]
    fn remote_offers_survive_restart_and_keep_version_rules() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        let peer = "12D3KooWTestPublisher";
        let offer = HostOffer::new_default(unix_now());
        {
            let mut store = HostOfferStore::open(dir.clone()).unwrap();
            assert_eq!(store.store_remote_offer(peer, offer.clone(), unix_now()), Ok(1));
        }
        {
            let mut store = HostOfferStore::open(dir.clone()).unwrap();
            assert_eq!(store.remote_offers().get(peer), Some(&offer));
            assert_eq!(store.store_remote_offer(peer, offer.clone(), unix_now()), Ok(1));
            let mut conflict = offer.clone();
            conflict.price_per_mb_storage += 1;
            assert_eq!(store.store_remote_offer(peer, conflict, unix_now()), Err("conflicting_offer_version"));
            let mut newer = offer.clone();
            newer.offer_version = 2;
            assert_eq!(store.store_remote_offer(peer, newer, unix_now()), Ok(2));
            let stale = offer.clone();
            assert_eq!(store.store_remote_offer(peer, stale, unix_now()), Err("stale_offer_version"));
        }
    }


    #[test]
    fn expired_remote_offers_are_pruned_on_restart() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        let peer = "12D3KooWExpiredPublisher";
        {
            let mut store = HostOfferStore::open(dir.clone()).unwrap();
            let offer = HostOffer::new_default(unix_now());
            assert_eq!(store.store_remote_offer(peer, offer, unix_now()), Ok(1));
        }
        let state_path = dir.join("host-offers.json");
        let mut state: PersistedState =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        state.remote_offers.get_mut(peer).unwrap().expires_at_unix = unix_now().saturating_sub(1);
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        {
            let store = HostOfferStore::open(dir.clone()).unwrap();
            assert!(store.remote_offers().is_empty());
        }
    }

    #[test]
    fn expired_local_offer_is_renewed_without_resetting_version() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        {
            let _store = HostOfferStore::open(dir.clone()).unwrap();
        }
        let state_path = dir.join("host-offers.json");
        let mut state: PersistedState =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        state.local_offer.offer_version = 7;
        state.local_offer.issued_at_unix = unix_now().saturating_sub(7_200);
        state.local_offer.expires_at_unix = unix_now().saturating_sub(1);
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        {
            let store = HostOfferStore::open(dir.clone()).unwrap();
            assert_eq!(store.local_offer().offer_version, 8);
            assert!(store.local_offer().expires_at_unix > unix_now());
        }
    }

    #[test]
    fn corrupt_store_fails_closed_instead_of_resetting_version() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("host-offers.json"), b"{not-json").unwrap();
        assert!(HostOfferStore::open(dir.clone()).is_err());
    }

    #[test]
    fn second_process_lock_attempt_is_rejected() {
        let fixture = crate::owner_file_access::private_test_dir();
        let dir = fixture.path().to_path_buf();
        let first = HostOfferStore::open(dir.clone()).unwrap();
        assert!(HostOfferStore::open(dir.clone()).is_err());
        drop(first);
        assert!(HostOfferStore::open(dir.clone()).is_ok());
    }
}
