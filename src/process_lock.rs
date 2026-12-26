//! Persistent marker + OS-owned exclusive lock for node-local state.
//! Never unlink a marker after acquiring or releasing its lock: another
//! process could otherwise lock a different inode at the same path.
//! Trusted local state directory and cooperating binaries only.

use std::fs::{self, File, TryLockError};
use std::io::Read;
use std::path::Path;

const MARKER: &[u8] = b"DecentralHost/state-lock/v2\n";

pub(super) struct ProcessLock {
    _file: File,
    #[cfg(windows)]
    _parent: crate::owner_file_windows::LockedPath,
}

// Explicitly unlock on Linux: a concurrent fork may temporarily retain
// the open file description until exec, even with O_CLOEXEC.
#[cfg(target_os = "linux")]
impl Drop for ProcessLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

impl ProcessLock {
    pub(super) fn acquire(path: &Path) -> Result<Self, String> {
        // Keep the historical name. An old binary uses create_new and
        // therefore cannot acquire a v2 marker. Never reinterpret its PID
        // file (even if stale) as a v2 lock, or remove it automatically.
        match fs::symlink_metadata(path) {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Err(error) = crate::owner_file_access::publish_new_private(path, MARKER) {
                    // A concurrent first initializer may have won publication.
                    // It is safe to proceed only via the checked open, lock
                    // and exact marker validation below.
                    if fs::symlink_metadata(path).is_err() {
                        return Err(format!("cannot initialize state lock {path:?}: {error}"));
                    }
                }
            }
            Err(e) => return Err(format!("cannot inspect state lock {path:?}: {e}")),
        }
        Self::acquire_existing(path)
    }

    /// Reopen a provisioned lock without creating a marker, even if its
    /// directory entry disappears between an existence check and this open.
    pub(super) fn acquire_existing(path: &Path) -> Result<Self, String> {
        #[cfg(windows)]
        let parent = crate::owner_file_access::check_private_parent(path)?;
        #[cfg(windows)]
        let file = crate::owner_file_windows::open_state_lock(&parent)?;
        #[cfg(target_os = "linux")]
        let file = crate::owner_file_linux::open_state_lock(path)?;
        #[cfg(all(unix, not(target_os = "linux")))]
        let file = {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let _parent = crate::owner_file_access::check_private_parent(path)?;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
                .map_err(|e| format!("cannot open state lock: {e}"))?;
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o777 != 0o600
                || metadata.nlink() != 1
            {
                return Err("unsafe state lock file".into());
            }
            file
        };
        #[cfg(not(any(unix, windows)))]
        let file: File = return Err("state locking unsupported on this platform".into());

        match file.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "node state is already locked ({path:?}); another process holds the OS lock"
                ))
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!("cannot acquire OS state lock {path:?}: {e}"))
            }
        }
        // On Windows an exclusive lock can also block other handles' reads.
        // Validate only after acquiring, using the very same handle.
        let mut marker = Vec::with_capacity(MARKER.len() + 1);
        (&file)
            .take((MARKER.len() + 1) as u64)
            .read_to_end(&mut marker)
            .map_err(|e| format!("cannot read state lock marker: {e}"))?;
        if marker.as_slice() != MARKER {
            return Err(format!("legacy or invalid state lock ({path:?}); stop ALL old and new processes using this directory before offline inspection/migration; no automatic removal"));
        }
        // Closing the handle, even on abrupt process exit, releases the OS
        // lock. Leave the marker in place to preserve its identity.
        Ok(Self {
            _file: file,
            #[cfg(windows)]
            _parent: parent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn persistent_marker_excludes_old_creator_and_releases_on_drop() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("host-offers.lock");
        let first = ProcessLock::acquire(&path).unwrap();
        assert!(ProcessLock::acquire(&path).is_err());
        assert!(fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .is_err());
        drop(first);
        assert_eq!(fs::read(&path).unwrap(), MARKER);
        let second = ProcessLock::acquire(&path).unwrap();
        drop(second);
        assert_eq!(fs::read(&path).unwrap(), MARKER);
    }

    #[test]
    fn legacy_pid_marker_is_not_adopted_or_deleted() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("replica-sets.lock");
        crate::owner_file_access::publish_new_private(&path, b"pid=12345\n").unwrap();
        assert!(ProcessLock::acquire(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"pid=12345\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_symlink_and_hard_link_markers() {
        use std::os::unix::fs::symlink;
        let dir = crate::owner_file_access::private_test_dir();
        let real = dir.path().join("real.lock");
        crate::owner_file_access::publish_new_private(&real, MARKER).unwrap();
        let alias = dir.path().join("alias.lock");
        symlink(&real, &alias).unwrap();
        assert!(ProcessLock::acquire(&alias).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&real, &alias).unwrap();
        assert!(ProcessLock::acquire(&real).is_err());
        assert!(ProcessLock::acquire(&alias).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_unlock_releases_shared_file_description() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("shared.lock");
        let first = ProcessLock::acquire(&path).unwrap();
        // dup shares the same open file description, just as fork does.
        let inherited = first._file.try_clone().unwrap();
        assert!(ProcessLock::acquire(&path).is_err());
        drop(first);
        let second = ProcessLock::acquire(&path).unwrap();
        drop(inherited);
        assert!(ProcessLock::acquire(&path).is_err());
        drop(second);
        assert!(ProcessLock::acquire(&path).is_ok());
    }

    const CHILD_DIR: &str = "DH_STATE_LOCK_TEST_CHILD_DIR";

    #[test]
    fn child_holds_lock() {
        let Some(dir) = std::env::var_os(CHILD_DIR) else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let _lock = ProcessLock::acquire(&dir.join("host-offers.lock")).unwrap();
        fs::write(dir.join("ready"), b"ready").unwrap();
        std::thread::sleep(Duration::from_secs(60));
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn abrupt_subprocess_exit_releases_lock_without_unlink() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("host-offers.lock");
        let mut child = ChildGuard(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "process_lock::tests::child_holds_lock",
                    "--nocapture",
                ])
                .env(CHILD_DIR, dir.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.path().join("ready").exists() {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "child exited before locking"
            );
            assert!(Instant::now() < deadline, "child did not acquire lock");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ProcessLock::acquire(&path).is_err());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(fs::read(&path).unwrap(), MARKER);
        let _reopened = ProcessLock::acquire(&path).unwrap();
    }
}
