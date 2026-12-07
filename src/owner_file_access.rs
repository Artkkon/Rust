//! File-level protection for encrypted owner envelopes, not a directory sandbox.
//! The caller must choose a trusted parent directory. Privileged processes
//! and other processes under the same account are outside this boundary.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) fn open_regular(path: &Path, private: bool) -> Result<File, &'static str> {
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
        // Existing Windows DACLs are not yet independently verified.
        // Do not change permissions of a caller-supplied existing file.
        let _ = private;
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

struct PendingFile(PathBuf);

impl Drop for PendingFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    #[cfg(not(any(unix, windows)))]
    return Err("owner file access is unsupported on this platform");

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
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
    let pending = PendingFile(temporary_path);
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| "cannot set owner-only envelope permissions")?;
        }
        #[cfg(windows)]
        crate::private_file_windows::restrict_windows_handle_acl(&file, false)
            .map_err(|_| "cannot set owner and SYSTEM envelope ACL")?;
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
    drop(pending);
    #[cfg(unix)]
    File::open(parent).and_then(|directory| directory.sync_all())
        .map_err(|_| "envelope published but directory sync failed; verify the saved file")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn newly_published_file_is_private_and_permissive_input_is_rejected() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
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
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open_regular(&path, true).is_err());
    }

    #[test]
    fn publishing_preserves_existing_destination_and_cleans_temporary_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("envelope.dhwe");
        publish_new_private(&path, b"first").unwrap();
        assert!(publish_new_private(&path, b"second").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
