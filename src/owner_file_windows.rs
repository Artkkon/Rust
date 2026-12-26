//! Windows owner-vault path pinning.
//!
//! Only ordinary local drive paths are supported. Each existing directory
//! is opened without following its final reparse point, and all directory
//! handles are kept open without FILE_SHARE_DELETE for the operation.
//! Each ancestor is also checked with a conservative owner/DACL policy.
//! After opening the local drive root, each component is accessed relative
//! to the previously checked directory handle. Privileged and same-account
//! changes, drive mappings and already-authorized handles remain out of scope.

use std::ffi::{c_void, OsStr};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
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

    pub(super) fn leaf(&self) -> &OsStr {
        self.path.file_name().expect("locked path has a leaf")
    }

    pub(super) fn parent(&self) -> &File {
        // Constructed only after a successful root and parent walk.
        self.directories.last().expect("locked path has a parent")
    }
}

fn check_component(component: &std::ffi::OsStr) -> Result<(), &'static str> {
    let units: Vec<u16> = component.encode_wide().collect();
    if units.is_empty()
        || units
            .iter()
            .any(|&u| u < 32 || matches!(u, 34 | 42 | 47 | 58 | 60 | 62 | 63 | 92 | 124))
        || matches!(units.last().copied(), Some(32 | 46))
    {
        return Err("unsupported owner vault path component");
    }
    // Reject DOS device aliases even though operations use verbatim paths.
    let text = component.to_string_lossy();
    let stem = text
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(
            stem.get(3..),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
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
        std::env::current_dir()
            .map_err(|_| "cannot locate current directory")?
            .join(path)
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
        // FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL.
        .access_mode(0x1 | 0x20 | 0x80 | 0x0002_0000)
        // FILE_SHARE_READ | FILE_SHARE_WRITE, not FILE_SHARE_DELETE.
        .share_mode(0x1 | 0x2)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
        .open(path)
        .map_err(|_| "cannot lock owner vault ancestor")?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect owner vault ancestor")?;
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
    let last = names.len().saturating_sub(1);
    for (index, component) in names.into_iter().enumerate() {
        let parent = directories.last().ok_or("missing checked parent")?;
        // Ancestors only need traversal. The immediate parent of the leaf is
        // also the object relative to which private files/directories are
        // created, so its handle needs FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY.
        // Requesting those rights on every ancestor would deny access through
        // directories that are intentionally read-only (for example C:\Users).
        let mode = if index == last {
            RelativeMode::DirectoryOpenParent
        } else {
            RelativeMode::DirectoryOpen
        };
        let child = relative_file(parent, &component, mode)?;
        crate::private_file_windows::verify_ancestor_handle(&child)?;
        current.push(component);
        directories.push(child);
    }
    current.push(leaf);
    Ok(LockedPath {
        path: current,
        directories,
    })
}

// Native NT structures use pointer alignment on both 32- and 64-bit Windows.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

// IO_STATUS_BLOCK's first member is a status/pointer union.
#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut *mut c_void,
        access: u32,
        attributes: *mut ObjectAttributes,
        status: *mut IoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
    fn NtSetInformationFile(
        file: *mut c_void,
        status: *mut IoStatusBlock,
        information: *mut c_void,
        length: u32,
        class: i32,
    ) -> i32;
}

enum RelativeMode {
    DirectoryOpen,
    DirectoryOpenParent,
    DirectoryCreate,
    FileRead,
    FileLock,
    FileCreate,
}

/// Single-component synchronous open/create, relative to a checked handle.
fn relative_file(parent: &File, leaf: &OsStr, mode: RelativeMode) -> Result<File, &'static str> {
    check_component(leaf)?;
    let mut name: Vec<u16> = leaf.encode_wide().collect();
    if name.len() > 255 {
        return Err("Windows private object name too long");
    }
    let byte_len = (name.len() * 2) as u16;
    name.push(0);
    let mut unicode = UnicodeString {
        length: byte_len,
        maximum_length: byte_len + 2,
        buffer: name.as_mut_ptr(),
    };
    let (directory, create, access, sharing) = match mode {
        // FILE_LIST_DIRECTORY | FILE_TRAVERSE | READ_ATTRIBUTES | READ_CONTROL.
        RelativeMode::DirectoryOpen => (true, false, 0x1 | 0x20 | 0x80 | 0x0002_0000, 0x1 | 0x2),
        // The same traversal rights plus FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
        // for the immediate parent of the object being created.
        RelativeMode::DirectoryOpenParent => (
            true,
            false,
            0x1 | 0x20 | 0x80 | 0x0002_0000 | 0x2 | 0x4,
            0x1 | 0x2,
        ),
        RelativeMode::DirectoryCreate => (true, true, 0x1 | 0x20 | 0x80 | 0x0002_0000, 0x1 | 0x2),
        RelativeMode::FileRead => (false, false, 0x8000_0000 | 0x0002_0000, 0x1),
        // GENERIC_READ | GENERIC_WRITE | READ_CONTROL, allow competing lock
        // handles but not deletion or replacement while any is open.
        RelativeMode::FileLock => (
            false,
            false,
            0x8000_0000 | 0x4000_0000 | 0x0002_0000,
            0x1 | 0x2,
        ),
        RelativeMode::FileCreate => (
            false,
            true,
            0x4000_0000 | 0x0001_0000 | 0x0002_0000 | 0x80,
            0,
        ),
    };
    let descriptor = if create {
        Some(crate::private_file_windows::CreationDescriptor::new()?)
    } else {
        None
    };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle().cast(),
        object_name: &mut unicode,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE; not inheritable.
        security_descriptor: descriptor
            .as_ref()
            .map_or(core::ptr::null_mut(), |d| d.as_ptr()),
        security_quality_of_service: core::ptr::null_mut(),
    };
    let mut handle = core::ptr::null_mut();
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    // SYNCHRONIZE; FILE_CREATE or FILE_OPEN; FILE_SYNCHRONOUS_IO_NONALERT;
    // FILE_DIRECTORY_FILE or FILE_NON_DIRECTORY_FILE; FILE_OPEN_REPARSE_POINT.
    // SAFETY: all pointers reference live storage for the synchronous call.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            access | 0x0010_0000,
            &mut attributes,
            &mut status,
            core::ptr::null_mut(),
            if create && !directory { 0x80 } else { 0 },
            sharing,
            if create { 2 } else { 1 },
            0x20 | (if directory { 0x1 } else { 0x40 }) | 0x0020_0000,
            core::ptr::null_mut(),
            0,
        )
    };
    if result < 0 || handle.is_null() || handle as isize == -1 {
        #[cfg(test)]
        eprintln!(
            "NtCreateFile failed: status={result:#x}, leaf={leaf:?}, access={access:#x}, share={sharing:#x}"
        );
        return Err("cannot open or create directory-relative Windows vault object");
    }
    // SAFETY: successful NtCreateFile returned an owned file handle.
    let file = unsafe { File::from_raw_handle(handle) };
    // FILE_CREATED = 2, FILE_OPENED = 1.
    if result != 0 || status.information != (if create { 2 } else { 1 }) {
        return Err("unexpected Windows vault open/create result");
    }
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect Windows vault object")?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        })
    {
        return Err("Windows vault object has wrong type or is a reparse point");
    }
    Ok(file)
}

pub(super) fn create_private_at(parent: &File, leaf: &OsStr) -> Result<File, &'static str> {
    relative_file(parent, leaf, RelativeMode::FileCreate)
}

pub(super) fn create_directory_at(guard: &LockedPath) -> Result<(), &'static str> {
    let file = relative_file(guard.parent(), guard.leaf(), RelativeMode::DirectoryCreate)?;
    crate::private_file_windows::verify_private_handle(&file)
}

pub(super) fn open_private_at(guard: &LockedPath) -> Result<File, &'static str> {
    crate::private_file_windows::verify_private_handle(guard.parent())?;
    let file = relative_file(guard.parent(), guard.leaf(), RelativeMode::FileRead)?;
    crate::private_file_windows::verify_private_handle(&file)?;
    Ok(file)
}

pub(super) fn open_state_lock(guard: &LockedPath) -> Result<File, &'static str> {
    crate::private_file_windows::verify_private_handle(guard.parent())?;
    let file = relative_file(guard.parent(), guard.leaf(), RelativeMode::FileLock)?;
    crate::private_file_windows::verify_private_handle(&file)?;
    Ok(file)
}

// Native FILE_RENAME_INFORMATION uses a variable-length WCHAR array and a
// pointer-aligned header. Use an aligned allocation, including a terminating
// NUL (not counted in FileNameLength) and room for the fixed C structure.
#[repr(C)]
struct RenameInfo {
    flags: u32,
    root_directory: *mut core::ffi::c_void,
    name_length: u32,
    name: [u16; 1],
}

#[link(name = "Kernel32")]
unsafe extern "system" {
    fn SetFileInformationByHandle(
        file: *mut core::ffi::c_void,
        class: i32,
        information: *mut core::ffi::c_void,
        size: u32,
    ) -> i32;
}

/// Publish exactly the already-open file at a single leaf relative to the
/// checked parent handle. The caller retains the whole ancestor chain.
pub(super) fn rename_new(file: &File, parent: &File, leaf: &OsStr) -> Result<(), &'static str> {
    check_component(leaf)?;
    let name: Vec<u16> = leaf.encode_wide().collect();
    if name.len() > 255 {
        return Err("Windows publication name too long");
    }
    let offset = std::mem::offset_of!(RenameInfo, name);
    let bytes = std::mem::size_of::<RenameInfo>() + (name.len() + 1) * 2;
    let word = std::mem::size_of::<usize>();
    let mut buffer = vec![0usize; (bytes + word - 1) / word];
    let info = buffer.as_mut_ptr().cast::<RenameInfo>();
    // SAFETY: the aligned zero-filled buffer contains the fixed header and
    // sufficient trailing storage for the UTF-16 name, including its NUL.
    // ReplaceIfExists is FALSE and RootDirectory is the checked parent.
    unsafe {
        (*info).flags = 0;
        (*info).root_directory = parent.as_raw_handle().cast();
        (*info).name_length = (name.len() * 2) as u32;
        core::ptr::copy_nonoverlapping(
            name.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(),
            name.len(),
        );
    }
    // Native FileRenameInformation = 10. DELETE access is acquired at
    // exclusive creation. The synchronous handle ensures completion before
    // the stack and name buffer are released.
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    if unsafe {
        NtSetInformationFile(
            file.as_raw_handle().cast(),
            &mut status,
            buffer.as_mut_ptr().cast(),
            bytes as u32,
            10,
        )
    } != 0
    {
        return Err("cannot publish private Windows file without replacement");
    }
    Ok(())
}

/// Mark the exact open temporary file for deletion on close. Do not retry
/// cleanup by path if the handle operation fails; an orphan is safer.
pub(super) fn discard_temporary(file: &File) {
    // FILE_DISPOSITION_INFO contains one BOOLEAN (not a Win32 BOOL).
    let mut delete_file = 1u8;
    // SAFETY: valid open handle and one-byte FileDispositionInfo structure.
    let _ = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            4,
            (&mut delete_file as *mut u8).cast(),
            1,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn publication_uses_open_file_and_never_replaces_destination() {
        use std::io::Write;
        let root = crate::owner_file_access::private_test_dir();
        let target = root.path().join("final.dhwe");
        let guard = lock_parent(&target).unwrap();
        let temp = guard.path().parent().unwrap().join("pending");
        let mut file = create_private_at(guard.parent(), OsStr::new("pending")).unwrap();
        file.write_all(b"new").unwrap();
        file.sync_all().unwrap();
        assert!(fs::rename(&temp, root.path().join("stolen")).is_err());
        crate::owner_file_access::publish_new_private(&target, b"original").unwrap();
        assert!(rename_new(&file, guard.parent(), OsStr::new("final.dhwe")).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        let second = guard.path().with_file_name("new.dhwe");
        rename_new(&file, guard.parent(), OsStr::new("new.dhwe")).unwrap();
        drop(file);
        assert!(!temp.exists());
        assert_eq!(fs::read(second).unwrap(), b"new");
        assert_eq!(fs::read(target).unwrap(), b"original");
    }

    #[test]
    fn relative_publication_rejects_paths_and_uses_selected_parent() {
        use std::io::Write;
        let root = crate::owner_file_access::private_test_dir();
        let other = crate::owner_file_access::private_test_dir();
        let guard = lock_parent(&root.path().join("final.dhwe")).unwrap();
        let other_guard = lock_parent(&other.path().join("final.dhwe")).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            r"..\escape",
            r"C:\escape",
            "key:stream",
            "NUL",
        ] {
            assert!(
                create_private_at(guard.parent(), OsStr::new(bad)).is_err(),
                "{bad}"
            );
        }
        let mut first = create_private_at(guard.parent(), OsStr::new("pending")).unwrap();
        crate::private_file_windows::verify_private_handle(&first).unwrap();
        first.write_all(b"first").unwrap();
        first.sync_all().unwrap();
        assert!(create_private_at(guard.parent(), OsStr::new("pending")).is_err());
        let mut second = create_private_at(other_guard.parent(), OsStr::new("pending")).unwrap();
        second.write_all(b"second").unwrap();
        second.sync_all().unwrap();
        for bad in ["..", r"..\escape", r"C:\escape", "key:stream"] {
            assert!(rename_new(&first, guard.parent(), OsStr::new(bad)).is_err());
        }
        rename_new(&first, guard.parent(), OsStr::new("final.dhwe")).unwrap();
        rename_new(&second, other_guard.parent(), OsStr::new("final.dhwe")).unwrap();
        drop(first);
        drop(second);
        assert_eq!(fs::read(root.path().join("final.dhwe")).unwrap(), b"first");
        assert_eq!(
            fs::read(other.path().join("final.dhwe")).unwrap(),
            b"second"
        );
        assert!(!root.path().join("pending").exists());
        assert!(!other.path().join("pending").exists());
    }

    #[test]
    fn relative_directory_creation_and_read_use_checked_parent() {
        use std::io::Read;
        let root = crate::owner_file_access::private_test_dir();
        let other = crate::owner_file_access::private_test_dir();
        for (base, value) in [(root.path(), &b"first"[..]), (other.path(), &b"second"[..])] {
            let path = base.join("child");
            let guard = lock_parent(&path).unwrap();
            create_directory_at(&guard).unwrap();
            assert!(create_directory_at(&guard).is_err());
            let record = path.join("data.dhwe");
            crate::owner_file_access::publish_new_private(&record, value).unwrap();
            let read_guard = lock_parent(&record).unwrap();
            let mut file = open_private_at(&read_guard).unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes.as_slice(), value);
            assert!(fs::write(&record, b"overwrite").is_err());
            assert!(fs::rename(&record, path.join("moved")).is_err());
            assert!(open_private_at(&lock_parent(&path).unwrap()).is_err());
        }
    }

    #[test]
    fn discard_uses_exact_open_temporary_file() {
        let root = crate::owner_file_access::private_test_dir();
        let path = root.path().join("pending");
        let guard = lock_parent(&path).unwrap();
        let file = create_private_at(guard.parent(), OsStr::new("pending")).unwrap();
        discard_temporary(&file);
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn rejects_parent_traversal_and_ambiguous_names() {
        let root = crate::owner_file_access::private_test_dir();
        for leaf in [
            "../outside.dhwe",
            "key.dhwe:stream",
            "NUL",
            "key.dhwe.",
            "key.dhwe ",
        ] {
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
        assert!(crate::owner_file_access::init_private_directory(&alias.join("new")).is_err());
        assert!(!outer.join("new").exists());
        assert!(crate::owner_file_access::open_regular(&target, true).is_err());
    }
}
