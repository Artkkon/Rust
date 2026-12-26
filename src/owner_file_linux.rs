//! Linux owner-vault operations anchored to directory file descriptors.
//! Root and the current effective UID are trusted, including their processes.
//! Mount administration, same-account modification and rollback are out of scope.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions or arguments.
    unsafe { libc::geteuid() }
}

fn name(value: &OsStr) -> Result<CString, &'static str> {
    CString::new(value.as_bytes()).map_err(|_| "owner path contains a NUL byte")
}

fn file_name(path: &Path) -> Result<CString, &'static str> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("owner paths must not contain parent traversal");
    }
    name(
        path.file_name()
            .ok_or("owner path needs a final file or directory name")?,
    )
}

fn open_at(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    // SAFETY: parent is an open fd; name is NUL terminated; mode is supplied
    // even for calls without O_CREAT.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_ancestor(dir: &File) -> Result<(), &'static str> {
    let m = dir
        .metadata()
        .map_err(|_| "cannot inspect owner path ancestor")?;
    if !m.is_dir() || (m.uid() != 0 && m.uid() != uid()) {
        return Err("owner path ancestor must belong to root or the current user");
    }
    // A root-owned sticky directory such as /tmp is allowed. Other users
    // cannot remove or rename entries owned by root or this effective UID.
    // Every opened child is independently checked before use.
    let trusted_sticky = m.uid() == 0 && m.mode() & 0o1000 != 0;
    if m.mode() & 0o022 != 0 && !trusted_sticky {
        return Err("owner path ancestor is writable by other users");
    }
    Ok(())
}

fn checked_walk(path: &Path) -> Result<File, &'static str> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("owner paths must not contain parent traversal");
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| "cannot locate current directory")?
            .join(path)
    };
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(DIR_FLAGS)
        .open("/")
        .map_err(|_| "cannot open filesystem root")?;
    check_ancestor(&dir)?;
    for part in absolute.components() {
        match part {
            Component::RootDir | Component::CurDir => (),
            Component::Normal(value) => {
                let child = open_at(&dir, &name(value)?, DIR_FLAGS, 0)
                    .map_err(|_| "cannot open owner path ancestor without following links")?;
                check_ancestor(&child)?;
                dir = child;
            }
            _ => return Err("unsupported owner path component"),
        }
    }
    Ok(dir)
}

fn parent(path: &Path) -> Result<(File, CString), &'static str> {
    let leaf = file_name(path)?;
    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((checked_walk(parent_path)?, leaf))
}

fn check_private_directory(dir: &File) -> Result<(), &'static str> {
    let m = dir
        .metadata()
        .map_err(|_| "cannot inspect owner vault directory")?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o777 != 0o700 {
        return Err("owner vault directory requires current owner and mode 0700");
    }
    Ok(())
}

pub(super) fn private_parent(path: &Path) -> Result<File, &'static str> {
    let (dir, _) = parent(path)?;
    check_private_directory(&dir)?;
    Ok(dir)
}

pub(super) fn open_private(path: &Path) -> Result<File, &'static str> {
    let (dir, leaf) = parent(path)?;
    check_private_directory(&dir)?;
    let file = open_at(
        &dir,
        &leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| "cannot open owner envelope without following links")?;
    let m = file
        .metadata()
        .map_err(|_| "cannot inspect owner envelope")?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o077 != 0 {
        return Err("owner envelope requires a regular current-user owner-only file");
    }
    Ok(file)
}

/// Writable, non-following handle to an existing private lock marker.
pub(super) fn open_state_lock(path: &Path) -> Result<File, &'static str> {
    let (dir, leaf) = parent(path)?;
    check_private_directory(&dir)?;
    let file = open_at(
        &dir,
        &leaf,
        libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| "cannot open private state lock without following links")?;
    let m = file.metadata().map_err(|_| "cannot inspect state lock")?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("state lock must be a single-link current-user regular mode-0600 file");
    }
    Ok(file)
}

/// Service-manager credential reads allow searchable, non-listable
/// ancestor directories; never follow links or read a writable secret.
pub(super) fn open_service_credential(path: &Path) -> Result<File, &'static str> {
    if !path.is_absolute() {
        return Err("credential path must be absolute");
    }
    let leaf = file_name(path)?;
    let parent_path = path.parent().ok_or("missing credential directory")?;
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open("/")
        .map_err(|_| "cannot open credential filesystem root")?;
    check_ancestor(&dir)?;
    for part in parent_path.components() {
        match part {
            Component::RootDir | Component::CurDir => (),
            Component::Normal(value) => {
                let child = open_at(&dir, &name(value)?, flags, 0)
                    .map_err(|_| "cannot traverse credential directory without following links")?;
                check_ancestor(&child)?;
                dir = child;
            }
            _ => return Err("unsupported credential path component"),
        }
    }
    let file = open_at(
        &dir,
        &leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| "service credential missing or unreadable")?;
    let m = file
        .metadata()
        .map_err(|_| "cannot inspect service credential")?;
    if !m.is_file()
        || (m.uid() != 0 && m.uid() != uid())
        || m.mode() & 0o077 != 0
        || m.mode() & 0o222 != 0
        || m.nlink() != 1
    {
        return Err("service credential must be a read-only, owner-only regular single-link file");
    }
    Ok(file)
}

/// Offline identity repair: checked ancestor walk, current owner and no
/// untrusted write permission. Unlike normal private reads, allow old
/// read permissions until the independently pinned PeerId is verified.
pub(super) fn open_identity_migration(path: &Path) -> Result<(File, File), &'static str> {
    let (dir, leaf) = parent(path)?;
    let directory = dir
        .metadata()
        .map_err(|_| "cannot inspect node identity directory")?;
    if directory.uid() != uid() || directory.mode() & 0o022 != 0 {
        return Err(
            "node identity directory must be owned by this user and not writable by others",
        );
    }
    let file = open_at(
        &dir,
        &leaf,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
        0,
    )
    .map_err(|_| "cannot open existing node identity")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect node identity")?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
    {
        return Err("node identity must be a single-link regular file owned by this user and not writable by others");
    }
    Ok((dir, file))
}

pub(super) fn init_private_directory(path: &Path) -> Result<(), &'static str> {
    let (dir, leaf) = parent(path)?;
    // SAFETY: checked parent fd and NUL-terminated leaf name.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err("cannot create new owner vault directory (must not exist)");
    }
    let new_dir = open_at(&dir, &leaf, DIR_FLAGS, 0)
        .map_err(|_| "directory created but cannot open it; inspect before use")?;
    new_dir
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "directory created but protection failed; inspect before use")?;
    check_private_directory(&new_dir)?;
    new_dir
        .sync_all()
        .and_then(|_| dir.sync_all())
        .map_err(|_| "directory created but sync failed; inspect before use")
}

fn unlink_at(dir: &File, leaf: &CStr) -> io::Result<()> {
    // SAFETY: checked dir fd, NUL-terminated leaf, no directory removal.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), leaf.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct Pending<'a> {
    dir: &'a File,
    leaf: CString,
    active: bool,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = unlink_at(self.dir, &self.leaf);
        }
    }
}

fn publish_at(dir: &File, leaf: &CStr, bytes: &[u8]) -> Result<(), &'static str> {
    check_private_directory(dir)?;
    use rand::RngCore;
    let mut random = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| "cannot generate temporary envelope name")?;
    let temp = CString::new(format!(".owner-{}.pending.dhwe", hex::encode(random)))
        .map_err(|_| "invalid temporary envelope name")?;
    let mut file = open_at(
        dir,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )
    .map_err(|_| "cannot create temporary workload key envelope")?;
    let mut pending = Pending {
        dir,
        leaf: temp,
        active: true,
    };
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "cannot set owner-only envelope permissions")?;
    #[cfg(test)]
    crate::owner_file_access::crash_checkpoint("temporary_created");
    #[cfg(test)]
    crate::owner_file_access::crash_during_write(&mut file, bytes);
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "cannot write workload key envelope")?;
    #[cfg(test)]
    crate::owner_file_access::crash_checkpoint("data_synced");
    // SAFETY: both names resolve in the very same checked directory fd.
    // linkat without AT_SYMLINK_FOLLOW never replaces an existing leaf.
    if unsafe {
        libc::linkat(
            dir.as_raw_fd(),
            pending.leaf.as_ptr(),
            dir.as_raw_fd(),
            leaf.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(match io::Error::last_os_error().kind() {
            io::ErrorKind::AlreadyExists => "workload key envelope destination already exists",
            _ => "cannot publish workload key envelope (filesystem must support hard links)",
        });
    }
    #[cfg(test)]
    crate::owner_file_access::crash_checkpoint("published");
    unlink_at(dir, &pending.leaf)
        .map_err(|_| "envelope published but temporary cleanup failed; verify the saved file")?;
    pending.active = false;
    #[cfg(test)]
    crate::owner_file_access::crash_checkpoint("temporary_removed");
    dir.sync_all()
        .map_err(|_| "envelope published but directory sync failed; verify the saved file")?;
    #[cfg(test)]
    crate::owner_file_access::crash_checkpoint("completed");
    Ok(())
}

pub(super) fn publish_new_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let (dir, leaf) = parent(path)?;
    publish_at(&dir, &leaf, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_symlink_and_other_writable_ancestors() {
        let root = crate::owner_file_access::private_test_dir();
        let outer = root.path().join("outer");
        init_private_directory(&outer).unwrap();
        let inner = outer.join("inner");
        init_private_directory(&inner).unwrap();
        let key = inner.join("key.dhwe");
        publish_new_private(&key, b"encrypted").unwrap();
        let alias = root.path().join("alias");
        symlink(&outer, &alias).unwrap();
        assert!(open_private(&alias.join("inner/key.dhwe")).is_err());
        assert!(publish_new_private(&alias.join("inner/new.dhwe"), b"new").is_err());
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_private(&key).is_err());
        assert!(publish_new_private(&inner.join("new.dhwe"), b"new").is_err());
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open_private(&key).is_ok());
    }

    #[test]
    fn publication_stays_in_open_directory_after_path_replacement() {
        let root = crate::owner_file_access::private_test_dir();
        let vault = root.path().join("vault");
        let moved = root.path().join("moved");
        init_private_directory(&vault).unwrap();
        let target = vault.join("key.dhwe");
        let (dir, leaf) = parent(&target).unwrap();
        fs::rename(&vault, &moved).unwrap();
        init_private_directory(&vault).unwrap();
        publish_at(&dir, &leaf, b"encrypted").unwrap();
        assert!(!target.exists());
        assert_eq!(fs::read(moved.join("key.dhwe")).unwrap(), b"encrypted");
        assert_eq!(fs::read_dir(&moved).unwrap().count(), 1);
    }

    #[test]
    fn parent_traversal_is_rejected_without_writing() {
        let root = crate::owner_file_access::private_test_dir();
        let path = root.path().join("../outside.dhwe");
        assert!(publish_new_private(&path, b"encrypted").is_err());
        assert!(open_private(&path).is_err());
        assert!(init_private_directory(&root.path().join("../outside")).is_err());
    }
}
