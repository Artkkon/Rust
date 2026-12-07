//! File and immediate parent-directory protection for encrypted owner envelopes.
//! Linux private operations use a checked, handle-relative directory walk.
//! Windows pins the directory chain without delete sharing; ancestor ACLs
//! still require trust. Privileged and same-account processes are outside this boundary.

use std::fs::{self, File, OpenOptions};
#[cfg(not(target_os = "linux"))]
use std::io::Write;
use std::path::Path;
#[cfg(any(test, not(any(target_os = "linux", windows))))]
use std::path::PathBuf;

pub(super) fn open_regular(path: &Path, private: bool) -> Result<File, &'static str> {
    #[cfg(target_os = "linux")]
    if private {
        return crate::owner_file_linux::open_private(path);
    }
    let _parent = if private { Some(check_private_parent(path)?) } else { None };
    #[cfg(windows)]
    let path = _parent.as_ref().map(|guard| guard.path()).unwrap_or(path);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        if private {
            // Prevent concurrent ordinary writers/deleters during this read.
            options.share_mode(0x1);
        }
    }
    #[cfg(not(any(unix, windows)))]
    return Err("owner file access is unsupported on this platform");

    let file = options.open(path).map_err(|_| "cannot open owner file")?;
    let metadata = file.metadata().map_err(|_| "cannot inspect owner file")?;
    if !metadata.is_file() {
        return Err("owner file must be a regular file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x0000_0400 != 0 {
            return Err("owner file must not be a reparse point");
        }
        if private {
            crate::private_file_windows::verify_private_handle(&file)?;
        }
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no pointer arguments or preconditions.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("workload envelope must be owned by this user with owner-only permissions");
        }
    }
    Ok(file)
}

fn parent_of(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn directory_handle(path: &Path, write_acl: bool) -> Result<File, &'static str> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = write_acl;
        options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let access = 0x8000_0000 | 0x0002_0000 | if write_acl { 0x0004_0000 } else { 0 };
        // OPEN_REPARSE_POINT | BACKUP_SEMANTICS; omit FILE_SHARE_DELETE.
        options.access_mode(access).share_mode(0x1 | 0x2).custom_flags(0x0020_0000 | 0x0200_0000);
    }
    #[cfg(not(any(unix, windows)))]
    return Err("owner directory access is unsupported on this platform");

    let file = options.open(path).map_err(|_| "cannot open owner directory without following links")?;
    let metadata = file.metadata().map_err(|_| "cannot inspect owner directory")?;
    if !metadata.is_dir() {
        return Err("owner vault parent must be a directory");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x0000_0400 != 0 {
            return Err("owner vault directory must not be a reparse point");
        }
    }
    Ok(file)
}

fn check_directory(file: &File) -> Result<(), &'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(|_| "cannot inspect owner directory")?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700 {
            return Err("owner vault directory requires current owner and mode 0700");
        }
    }
    #[cfg(windows)]
    crate::private_file_windows::verify_private_handle(file)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn check_private_parent(path: &Path) -> Result<File, &'static str> {
    crate::owner_file_linux::private_parent(path)
}

#[cfg(windows)]
pub(super) fn check_private_parent(path: &Path) -> Result<crate::owner_file_windows::LockedPath, &'static str> {
    let guard = crate::owner_file_windows::lock_parent(path)?;
    check_directory(guard.parent())?;
    Ok(guard)
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(super) fn check_private_parent(path: &Path) -> Result<File, &'static str> {
    let parent = directory_handle(parent_of(path), false)?;
    check_directory(&parent)?;
    Ok(parent)
}

fn protect_new_directory(path: &Path) -> Result<(), &'static str> {
    let file = directory_handle(path, true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot set owner vault directory permissions")?;
    }
    #[cfg(windows)]
    crate::private_file_windows::restrict_windows_handle_acl(&file, true)
        .map_err(|_| "cannot set owner vault directory DACL")?;
    check_directory(&file)
}

/// Explicit initialization only; never chmod or rewrite an existing directory.
#[cfg(target_os = "linux")]
pub(super) fn init_private_directory(path: &Path) -> Result<(), &'static str> {
    crate::owner_file_linux::init_private_directory(path)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn init_private_directory(path: &Path) -> Result<(), &'static str> {
    #[cfg(not(any(unix, windows)))]
    return Err("owner directory access is unsupported on this platform");
    #[cfg(windows)]
    let guard = crate::owner_file_windows::lock_parent(path)?;
    #[cfg(windows)]
    let path = guard.path();
    #[cfg(windows)]
    {
        crate::private_file_windows::create_private_directory(path)?;
        // Do not repair a directory after creation. Inspect the new object;
        // fail closed if the filesystem did not apply the protected DACL.
        let file = directory_handle(path, false)
            .map_err(|_| "new directory created but cannot be inspected; inspect it before use")?;
        check_directory(&file)
            .map_err(|_| "new directory created but DACL verification failed; inspect it before use")?;
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|_| "cannot create new owner vault directory (must not exist)")?;
        protect_new_directory(path).map_err(|_| "new directory created but protection failed; inspect it before use")?;
    }
    #[cfg(unix)]
    File::open(parent_of(path)).and_then(|directory| directory.sync_all())
        .map_err(|_| "directory created but parent sync failed; inspect it before use")?;
    Ok(())
}

// The tests use the same path and ACL policy as production. In particular,
// a protected child under an untrusted ancestor is not a valid test fixture.
#[cfg(all(test, not(windows)))]
pub(super) type PrivateTestDir = tempfile::TempDir;

#[cfg(all(test, not(windows)))]
pub(super) fn private_test_dir() -> PrivateTestDir {
    let dir = tempfile::tempdir().unwrap();
    protect_new_directory(dir.path()).unwrap();
    dir
}

#[cfg(all(test, windows))]
pub(super) struct PrivateTestDir {
    path: PathBuf,
}

#[cfg(all(test, windows))]
impl PrivateTestDir {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(all(test, windows))]
impl Drop for PrivateTestDir {
    fn drop(&mut self) {
        // Only our own exclusively created fixture, never a candidate base.
        // Cleanup failure (e.g. a leftover open handle) leaves the directory
        // in place rather than attempting to modify permissions or ancestors.
        if let Err(error) = fs::remove_dir_all(&self.path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!("cannot remove private test directory {:?}: {error}", self.path);
            }
        }
    }
}

#[cfg(all(test, windows))]
fn private_test_dir_in(base: &Path) -> Result<PrivateTestDir, &'static str> {
    use rand::RngCore;
    if !base.is_absolute() {
        return Err("private test base must be absolute");
    }
    let mut random = [0u8; 16];
    rand::rngs::OsRng.try_fill_bytes(&mut random)
        .map_err(|_| "cannot generate private test directory name")?;
    let path = base.join(format!("decentralhost-test-{}", hex::encode(random)));
    // No chmod of a preexisting object. The production initializer audits
    // every ancestor, creates an exclusive protected directory and verifies
    // its ACL. No test data exists before these checks succeed.
    init_private_directory(&path)?;
    let dir = PrivateTestDir { path };
    // Exercise precisely the same private-parent check used for real files.
    check_private_parent(&dir.path().join("probe.dhwe"))?;
    Ok(dir)
}

#[cfg(all(test, windows))]
pub(super) fn private_test_dir() -> PrivateTestDir {
    // An explicit override is a single requested base, not permission to
    // bypass its audit or silently fall back elsewhere.
    if let Some(base) = std::env::var_os("DH_TEST_PRIVATE_ROOT") {
        return private_test_dir_in(Path::new(&base))
            .unwrap_or_else(|error| panic!("DH_TEST_PRIVATE_ROOT failed the production directory policy: {error}"));
    }
    // Standard %TEMP% may have an ancestor granting other users mutation
    // rights. Prefer per-user application data, then the user's home, then
    // the configured OS temp directory if its entire chain is acceptable.
    // No process-global environment mutation, including in parallel tests.
    let mut candidates: Vec<PathBuf> = ["LOCALAPPDATA", "USERPROFILE"].iter()
        .filter_map(|name| std::env::var_os(name).map(PathBuf::from))
        .collect();
    candidates.push(std::env::temp_dir());
    let mut errors = Vec::new();
    for candidate in candidates {
        match private_test_dir_in(&candidate) {
            Ok(dir) => return dir,
            Err(error) => errors.push(format!("{candidate:?}: {error}")),
        }
    }
    panic!("No trusted private Windows test base. Set DH_TEST_PRIVATE_ROOT to an existing trusted local directory; no ACL checks were relaxed. {}", errors.join("; "));
}

#[cfg(not(any(target_os = "linux", windows)))]
struct PendingFile(PathBuf, bool);

#[cfg(not(any(target_os = "linux", windows)))]
impl Drop for PendingFile {
    fn drop(&mut self) {
        if self.1 { let _ = fs::remove_file(&self.0); }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    crate::owner_file_linux::publish_new_private(path, bytes)
}

#[cfg(windows)]
struct PendingWindowsFile {
    file: File,
    published: bool,
}

#[cfg(windows)]
impl Drop for PendingWindowsFile {
    fn drop(&mut self) {
        if !self.published {
            crate::owner_file_windows::discard_temporary(&self.file);
        }
    }
}

#[cfg(windows)]
pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    use std::os::windows::fs::MetadataExt;
    use rand::RngCore;
    let guard = check_private_parent(path)?;
    let path = guard.path();
    let mut random = [0u8; 16];
    rand::rngs::OsRng.try_fill_bytes(&mut random)
        .map_err(|_| "cannot generate temporary envelope name")?;
    let temp = format!(".owner-{}.pending.dhwe", hex::encode(random));
    let leaf = path.file_name().ok_or("missing Windows publication leaf")?;
    let file = crate::owner_file_windows::create_private_at(guard.parent(), std::ffi::OsStr::new(&temp))?;
    let mut pending = PendingWindowsFile { file, published: false };
    let metadata = pending.file.metadata().map_err(|_| "cannot inspect new private Windows file")?;
    if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 {
        return Err("new Windows object is not a regular non-reparse file");
    }
    crate::private_file_windows::verify_private_handle(&pending.file)?;
    #[cfg(test)]
    crash_checkpoint("temporary_created");
    #[cfg(test)]
    crash_during_write(&mut pending.file, bytes);
    pending.file.write_all(bytes).and_then(|_| pending.file.sync_all())
        .map_err(|_| "cannot write workload key envelope")?;
    #[cfg(test)]
    crash_checkpoint("data_synced");
    // No path lookup of the temporary file and no close/reopen gap.
    crate::owner_file_windows::rename_new(&pending.file, guard.parent(), leaf)?;
    pending.published = true;
    #[cfg(test)]
    crash_checkpoint("published");
    drop(pending);
    // Windows rename already removed the temporary name. Retain the same
    // test checkpoint vocabulary used by the Unix hard-link path.
    #[cfg(test)]
    crash_checkpoint("temporary_removed");
    drop(guard);
    #[cfg(test)]
    crash_checkpoint("completed");
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    #[cfg(not(any(unix, windows)))]
    return Err("owner file access is unsupported on this platform");

    let parent_handle = check_private_parent(path)?;
    #[cfg(windows)]
    let path = parent_handle.path();
    let parent = parent_of(path);
    let mut random = [0u8; 16];
    use rand::RngCore;
    rand::rngs::OsRng.try_fill_bytes(&mut random)
        .map_err(|_| "cannot generate temporary envelope name")?;
    let temporary_path = parent.join(format!(".owner-{}.pending.dhwe", hex::encode(random)));
    #[cfg(windows)]
    let mut file = crate::private_file_windows::create_private_file(&temporary_path)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(&temporary_path)
            .map_err(|_| "cannot create temporary workload key envelope")?
    };
    // Install the cleanup guard only after exclusive creation succeeds.
    let mut pending = PendingFile(temporary_path, true);
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| "cannot set owner-only envelope permissions")?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let metadata = file.metadata().map_err(|_| "cannot inspect new private Windows file")?;
            if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 {
                return Err("new Windows object is not a regular non-reparse file");
            }
            crate::private_file_windows::verify_private_handle(&file)?;
        }
        #[cfg(test)]
        crash_checkpoint("temporary_created");
        #[cfg(test)]
        crash_during_write(&mut file, bytes);
        file.write_all(bytes).and_then(|_| file.sync_all())
            .map_err(|_| "cannot write workload key envelope")
    })();
    drop(file);
    result?;
    #[cfg(test)]
    crash_checkpoint("data_synced");
    // The final name refers to the same protected inode/file record.
    // A hard link never overwrites an existing destination.
    fs::hard_link(&pending.0, path).map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => "workload key envelope destination already exists",
        _ => "cannot publish workload key envelope (filesystem must support hard links)",
    })?;
    #[cfg(test)]
    crash_checkpoint("published");
    fs::remove_file(&pending.0)
        .map_err(|_| "envelope published but temporary cleanup failed; verify the saved file")?;
    pending.1 = false;
    drop(pending);
    #[cfg(test)]
    crash_checkpoint("temporary_removed");
    #[cfg(unix)]
    parent_handle.sync_all()
        .map_err(|_| "envelope published but directory sync failed; verify the saved file")?;
    drop(parent_handle);
    #[cfg(test)]
    crash_checkpoint("completed");
    Ok(())
}

// Fault injection exists exclusively in the unit-test executable. The
// production dh-owner binary has no environment-controlled crash hooks.
// Exit bypasses Rust destructors while letting the OS close process handles.
#[cfg(test)]
const CRASH_CODE: i32 = 86;
#[cfg(test)]
const CRASH_STAGE_ENV: &str = "DH_OWNER_TEST_CRASH_STAGE";
#[cfg(test)]
const CRASH_TARGET_ENV: &str = "DH_OWNER_TEST_CRASH_TARGET";

#[cfg(test)]
pub(super) fn crash_checkpoint(stage: &str) {
    if std::env::var(CRASH_STAGE_ENV).ok().as_deref() == Some(stage)
        && std::env::var_os(CRASH_TARGET_ENV).is_some()
    {
        std::process::exit(CRASH_CODE);
    }
}

#[cfg(test)]
pub(super) fn crash_during_write(file: &mut File, bytes: &[u8]) {
    if std::env::var(CRASH_STAGE_ENV).ok().as_deref() == Some("partial_write")
        && std::env::var_os(CRASH_TARGET_ENV).is_some()
    {
        use std::io::Write;
        file.write_all(&bytes[..bytes.len() / 2]).unwrap();
        std::process::exit(CRASH_CODE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These are synthetic bytes, not real recovery material or workload keys.
    const RECORD: &[u8] = b"synthetic authenticated-envelope test payload";
    const RETRY_RECORD: &[u8] = b"different synthetic envelope for retry";

    #[test]
    fn crash_child() {
        let Some(target) = std::env::var_os(CRASH_TARGET_ENV) else {
            return;
        };
        assert!(std::env::var_os(CRASH_STAGE_ENV).is_some());
        publish_new_private(Path::new(&target), RECORD).unwrap();
        panic!("child did not reach the requested crash checkpoint");
    }

    fn run_crash_child(path: &Path, stage: &str) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "owner_file_access::tests::crash_child", "--nocapture"])
            .env(CRASH_STAGE_ENV, stage)
            .env(CRASH_TARGET_ENV, path)
            .status().unwrap();
        assert_eq!(status.code(), Some(CRASH_CODE), "checkpoint {stage}");
    }

    fn read_private_bytes(path: &Path) -> Vec<u8> {
        use std::io::Read;
        let mut bytes = Vec::new();
        open_regular(path, true).unwrap().read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn pending_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with(".owner-") && name.ends_with(".pending.dhwe")
            }).collect()
    }

    #[test]
    fn crash_before_publication_never_exposes_partial_final_file() {
        for stage in ["temporary_created", "partial_write", "data_synced"] {
            let dir = private_test_dir();
            let path = dir.path().join("key.dhwe");
            run_crash_child(&path, stage);
            assert!(!path.exists(), "{stage}");
            let pending = pending_files(dir.path());
            assert_eq!(pending.len(), 1, "{stage}");
            let expected: &[u8] = match stage {
                "temporary_created" => b"",
                "partial_write" => &RECORD[..RECORD.len() / 2],
                "data_synced" => RECORD,
                _ => unreachable!(),
            };
            assert_eq!(read_private_bytes(&pending[0]), expected, "{stage}");
            // An orphaned temporary file is not selected or silently promoted.
            publish_new_private(&path, RETRY_RECORD).unwrap();
            assert_eq!(read_private_bytes(&path), RETRY_RECORD);
            assert_eq!(read_private_bytes(&pending[0]), expected);
            assert_eq!(pending_files(dir.path()).len(), 1);
        }
    }

    #[test]
    fn crash_after_publication_keeps_complete_record_and_rejects_retry() {
        for stage in ["published", "temporary_removed", "completed"] {
            let dir = private_test_dir();
            let path = dir.path().join("key.dhwe");
            run_crash_child(&path, stage);
            assert_eq!(read_private_bytes(&path), RECORD, "{stage}");
            assert!(publish_new_private(&path, RETRY_RECORD).is_err());
            assert_eq!(read_private_bytes(&path), RECORD);
            let pending = pending_files(dir.path());
            // Windows publishes by handle rename; Unix uses a hard link.
            let has_pending = !cfg!(windows) && stage == "published";
            assert_eq!(pending.len(), if has_pending { 1 } else { 0 });
            if has_pending {
                assert_eq!(read_private_bytes(&pending[0]), RECORD);
                // Removing the extra name must not remove the published inode.
                fs::remove_file(&pending[0]).unwrap();
                assert_eq!(read_private_bytes(&path), RECORD);
            }
        }
    }

    #[test]
    fn crash_while_retrying_existing_destination_preserves_original() {
        for stage in ["partial_write", "data_synced"] {
            let dir = private_test_dir();
            let path = dir.path().join("key.dhwe");
            publish_new_private(&path, RETRY_RECORD).unwrap();
            run_crash_child(&path, stage);
            assert_eq!(read_private_bytes(&path), RETRY_RECORD);
            assert!(publish_new_private(&path, RECORD).is_err());
            assert_eq!(read_private_bytes(&path), RETRY_RECORD);
        }
    }

    #[cfg(unix)]
    #[test]
    fn newly_published_file_is_private_and_permissive_input_is_rejected() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = private_test_dir();
        let path = dir.path().join("envelope.dhwe");
        publish_new_private(&path, b"encrypted").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(open_regular(&path, true).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_regular(&path, true).is_err());
        assert!(open_regular(&path, false).is_ok());
        assert_eq!(fs::read(&path).unwrap(), b"encrypted");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt;
        let dir = private_test_dir();
        let path = dir.path().join("fifo");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open_regular(&path, true).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn private_fixtures_are_distinct_protected_and_cleaned_without_touching_base() {
        let base = private_test_dir();
        let marker = base.path().join("keep.dhwe");
        publish_new_private(&marker, b"preserve").unwrap();
        let first = private_test_dir_in(base.path()).unwrap();
        let second = private_test_dir_in(base.path()).unwrap();
        let first_path = first.path().to_owned();
        let second_path = second.path().to_owned();
        assert_ne!(first_path, second_path);
        assert!(check_private_parent(&first_path.join("test.dhwe")).is_ok());
        publish_new_private(&first_path.join("test.dhwe"), b"fixture").unwrap();
        drop(first);
        assert!(!first_path.exists());
        assert!(second_path.exists());
        drop(second);
        assert!(!second_path.exists());
        assert_eq!(fs::read(marker).unwrap(), b"preserve");
        assert!(base.path().exists());
        assert!(private_test_dir_in(Path::new("relative")).is_err());
    }

    #[test]
    fn explicit_directory_initialization_never_replaces_existing_directory() {
        let dir = private_test_dir();
        let path = dir.path().join("vault");
        init_private_directory(&path).unwrap();
        assert!(check_private_parent(&path.join("file.dhwe")).is_ok());
        fs::write(path.join("marker"), b"keep").unwrap();
        assert!(init_private_directory(&path).is_err());
        assert_eq!(fs::read(path.join("marker")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_permissive_and_symlink_parents() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = private_test_dir();
        let vault = root.path().join("vault");
        init_private_directory(&vault).unwrap();
        let target = vault.join("key.dhwe");
        publish_new_private(&target, b"encrypted").unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_regular(&target, true).is_err());
        assert!(publish_new_private(&vault.join("other.dhwe"), b"new").is_err());
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.path().join("alias");
        symlink(&vault, &alias).unwrap();
        assert!(open_regular(&alias.join("key.dhwe"), true).is_err());
        assert!(publish_new_private(&alias.join("other.dhwe"), b"new").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"encrypted");
    }

    #[test]
    fn publishing_preserves_existing_destination_and_cleans_temporary_name() {
        let dir = private_test_dir();
        let path = dir.path().join("envelope.dhwe");
        publish_new_private(&path, b"first").unwrap();
        assert!(publish_new_private(&path, b"second").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
