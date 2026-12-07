//! Windows owner-vault path pinning.
//!
//! Only ordinary local drive paths are supported. Each existing directory
//! is opened without following its final reparse point, and all directory
//! handles are kept open without FILE_SHARE_DELETE for the operation.
//! Each ancestor is also checked with a conservative owner/DACL policy.
//! This is not native handle-relative NT access. Privileged and same-account
//! changes, drive mappings and already-authorized handles remain out of scope.

use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};

const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub(super) struct LockedPath {
    path: PathBuf,
    directories: Vec<File>,
}

impl LockedPath {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn parent(&self) -> &File {
        // Constructed only after a successful root and parent walk.
        self.directories.last().expect("locked path has a parent")
    }
}

fn check_component(component: &std::ffi::OsStr) -> Result<(), &'static str> {
    let units: Vec<u16> = component.encode_wide().collect();
    if units.is_empty()
        || units.iter().any(|&u| u < 32 || matches!(u, 34 | 42 | 47 | 58 | 60 | 62 | 63 | 92 | 124))
        || matches!(units.last().copied(), Some(32 | 46))
    {
        return Err("unsupported owner vault path component");
    }
    // Reject DOS device aliases even though operations use verbatim paths.
    let text = component.to_string_lossy();
    let stem = text.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.get(3..), Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
    {
        return Err("DOS device aliases are not allowed in owner vault paths");
    }
    Ok(())
}

fn checked_absolute(path: &Path) -> Result<(PathBuf, Vec<std::ffi::OsString>), &'static str> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("owner paths must not contain parent traversal");
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
            return Err("drive-relative and root-relative owner paths are unsupported");
        }
        std::env::current_dir().map_err(|_| "cannot locate current directory")?.join(path)
    };
    let mut parts = absolute.components();
    let drive = match parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err("owner vault requires a local drive path"),
        },
        _ => return Err("owner vault path must have a drive prefix"),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err("owner vault path must be absolute");
    }

    // Reject network drives/removable filesystems: no claim is made about
    // remote sharing, permissions or rename semantics.
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    let ordinary_root = [drive as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: NUL-terminated drive root, no retained pointer.
    if unsafe { GetDriveTypeW(ordinary_root.as_ptr()) } != 3 {
        return Err("owner vault requires a local fixed drive");
    }

    let mut names = Vec::new();
    for part in parts {
        match part {
            Component::Normal(value) => {
                check_component(value)?;
                names.push(value.to_owned());
            }
            Component::CurDir => (),
            _ => return Err("unsupported owner vault path component"),
        }
    }
    if names.is_empty() {
        return Err("owner vault path needs a final file or directory name");
    }
    // Use one absolute verbatim spelling for checks and subsequent operations;
    // never fall back to the original relative path or Win32 normalization.
    Ok((PathBuf::from(format!(r"\\?\{}:\", drive as char)), names))
}

fn lock_directory(path: &Path) -> Result<File, &'static str> {
    let file = OpenOptions::new()
        .read(true)
        // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL.
        .access_mode(0x1 | 0x80 | 0x0002_0000)
        // FILE_SHARE_READ | FILE_SHARE_WRITE, not FILE_SHARE_DELETE.
        .share_mode(0x1 | 0x2)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| "cannot lock owner vault ancestor")?;
    let metadata = file.metadata().map_err(|_| "cannot inspect owner vault ancestor")?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("owner vault ancestor must be a non-reparse directory");
    }
    crate::private_file_windows::verify_ancestor_handle(&file)?;
    Ok(file)
}

pub(super) fn lock_parent(path: &Path) -> Result<LockedPath, &'static str> {
    let (mut current, mut names) = checked_absolute(path)?;
    let leaf = names.pop().ok_or("owner vault path needs a final name")?;
    let mut directories = vec![lock_directory(&current)?];
    for component in names {
        current.push(component);
        directories.push(lock_directory(&current)?);
    }
    current.push(leaf);
    Ok(LockedPath { path: current, directories })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_parent_traversal_and_ambiguous_names() {
        let root = crate::owner_file_access::private_test_dir();
        for leaf in ["../outside.dhwe", "key.dhwe:stream", "NUL", "key.dhwe.", "key.dhwe "] {
            assert!(lock_parent(&root.path().join(leaf)).is_err(), "{leaf}");
        }
        assert!(lock_parent(Path::new(r"\\server\share\key.dhwe")).is_err());
        assert!(lock_parent(Path::new(r"C:key.dhwe")).is_err());
    }

    #[test]
    fn ancestor_rename_is_blocked_while_chain_is_held() {
        let root = crate::owner_file_access::private_test_dir();
        let outer = root.path().join("outer");
        let inner = outer.join("inner");
        crate::owner_file_access::init_private_directory(&outer).unwrap();
        crate::owner_file_access::init_private_directory(&inner).unwrap();
        let moved = root.path().join("moved");
        let guard = lock_parent(&inner.join("key.dhwe")).unwrap();
        assert!(fs::rename(&outer, &moved).is_err());
        drop(guard);
        fs::rename(&outer, &moved).unwrap();
        assert!(moved.join("inner").is_dir());
    }

    #[test]
    fn reparse_ancestor_is_rejected_if_symlink_creation_is_available() {
        let root = crate::owner_file_access::private_test_dir();
        let outer = root.path().join("outer");
        let inner = outer.join("inner");
        crate::owner_file_access::init_private_directory(&outer).unwrap();
        crate::owner_file_access::init_private_directory(&inner).unwrap();
        let alias = root.path().join("alias");
        // Windows Developer Mode or SeCreateSymbolicLinkPrivilege may be
        // required. Other symlink errors are test failures, not skips.
        match std::os::windows::fs::symlink_dir(&outer, &alias) {
            Ok(()) => (),
            Err(e) if e.raw_os_error() == Some(1314) => {
                eprintln!("symlink test skipped: Windows privilege not held");
                return;
            }
            Err(e) => panic!("cannot create test symlink: {e}"),
        }
        let target = alias.join("inner/key.dhwe");
        assert!(lock_parent(&target).is_err());
        assert!(crate::owner_file_access::publish_new_private(&target, b"encrypted").is_err());
        assert!(!inner.join("key.dhwe").exists());
    }
}
