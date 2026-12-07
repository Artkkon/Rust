//! File and immediate parent-directory protection for encrypted owner envelopes.
//! Linux private operations use a checked, handle-relative directory walk.
//! Windows pins the directory chain without delete sharing; ancestor ACLs
//! still require trust. Privileged and same-account processes are outside this boundary.

use std::fs::{self, File, OpenOptions};
#[cfg(not(target_os = "linux"))]
use std::io::Write;
use std::path::Path;
#[cfg(not(target_os = "linux"))]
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
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|_| "cannot create new owner vault directory (must not exist)")?;
    protect_new_directory(path).map_err(|_| "new directory created but protection failed; inspect it before use")?;
    #[cfg(unix)]
    File::open(parent_of(path)).and_then(|directory| directory.sync_all())
        .map_err(|_| "directory created but parent sync failed; inspect it before use")?;
    Ok(())
}

#[cfg(test)]
pub(super) fn private_test_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    protect_new_directory(dir.path()).unwrap();
    dir
}

#[cfg(not(target_os = "linux"))]
struct PendingFile(PathBuf, bool);

#[cfg(not(target_os = "linux"))]
impl Drop for PendingFile {
    fn drop(&mut self) {
        if self.1 { let _ = fs::remove_file(&self.0); }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    crate::owner_file_linux::publish_new_private(path, bytes)
}

#[cfg(not(target_os = "linux"))]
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
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // GENERIC_WRITE, READ_CONTROL, WRITE_DAC; never follow a reparse point.
        options.access_mode(0x4000_0000 | 0x0002_0000 | 0x0004_0000)
            .custom_flags(0x0020_0000);
    }
    // Install the cleanup guard only after exclusive creation succeeds.
    let mut file = options.open(&temporary_path)
        .map_err(|_| "cannot create temporary workload key envelope")?;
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
            crate::private_file_windows::restrict_windows_handle_acl(&file, false)
                .map_err(|_| "cannot set owner and SYSTEM envelope ACL")?;
            crate::private_file_windows::verify_private_handle(&file)?;
        }
        file.write_all(bytes).and_then(|_| file.sync_all())
            .map_err(|_| "cannot write workload key envelope")
    })();
    drop(file);
    result?;
    // The final name refers to the same protected inode/file record.
    // A hard link never overwrites an existing destination.
    fs::hard_link(&pending.0, path).map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => "workload key envelope destination already exists",
        _ => "cannot publish workload key envelope (filesystem must support hard links)",
    })?;
    fs::remove_file(&pending.0)
        .map_err(|_| "envelope published but temporary cleanup failed; verify the saved file")?;
    pending.1 = false;
    drop(pending);
    #[cfg(unix)]
    parent_handle.sync_all()
        .map_err(|_| "envelope published but directory sync failed; verify the saved file")?;
    drop(parent_handle);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
