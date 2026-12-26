//! Windows private-object creation and handle-based ACL verification.
//! Owner-vault files and directories receive a protected DACL at creation,
//! not via a path-based repair after creation.
use std::fs::File;

// The explicit creation descriptor uses the same policy as the existing
// handle verifier. No inheritable ACEs, only OWNER RIGHTS and SYSTEM.
const PRIVATE_DACL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)";

// Keep TOKEN_USER's aligned backing storage alive for every use of its SID.
// Creation and verification must use the same process user, including when
// the token's default owner is the Administrators group.
struct ProcessUser(Vec<usize>);

impl ProcessUser {
    fn sid(&self) -> *mut core::ffi::c_void {
        self.0[0] as *mut core::ffi::c_void
    }

    fn current() -> Result<Self, &'static str> {
        type Ptr = *mut core::ffi::c_void;
        use std::ptr::null_mut;
        #[link(name = "Advapi32")]
        unsafe extern "system" {
            fn OpenProcessToken(process: Ptr, access: u32, token: *mut Ptr) -> i32;
            fn GetTokenInformation(
                token: Ptr,
                class: u32,
                info: Ptr,
                len: u32,
                needed: *mut u32,
            ) -> i32;
            fn IsValidSid(sid: Ptr) -> i32;
        }
        #[link(name = "Kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> Ptr;
            fn CloseHandle(handle: Ptr) -> i32;
        }
        struct Token(Ptr);
        impl Drop for Token {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let mut raw_token = null_mut();
        // TOKEN_QUERY and the process token, not a configurable group identity.
        if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut raw_token) } == 0 {
            return Err("cannot query current Windows user");
        }
        let token = Token(raw_token);
        let mut needed = 0u32;
        // TokenUser = 1. First call obtains the required byte length.
        unsafe {
            GetTokenInformation(token.0, 1, null_mut(), 0, &mut needed);
        }
        if needed < std::mem::size_of::<usize>() as u32 || needed > 65536 {
            return Err("invalid Windows token user size");
        }
        // usize storage ensures alignment for the SID_AND_ATTRIBUTES pointer.
        let mut buffer = vec![
            0usize;
            (needed as usize + std::mem::size_of::<usize>() - 1)
                / std::mem::size_of::<usize>()
        ];
        if unsafe {
            GetTokenInformation(token.0, 1, buffer.as_mut_ptr().cast(), needed, &mut needed)
        } == 0
        {
            return Err("cannot read current Windows user SID");
        }
        let user = Self(buffer);
        if user.sid().is_null() || unsafe { IsValidSid(user.sid()) } == 0 {
            return Err("invalid current Windows user SID");
        }
        Ok(user)
    }

    fn creation_sddl(&self) -> Result<Vec<u16>, &'static str> {
        type Ptr = *mut core::ffi::c_void;
        #[link(name = "Advapi32")]
        unsafe extern "system" {
            fn ConvertSidToStringSidW(sid: Ptr, text: *mut *mut u16) -> i32;
        }
        #[link(name = "Kernel32")]
        unsafe extern "system" {
            fn LocalFree(memory: Ptr) -> Ptr;
            fn lstrlenW(text: *const u16) -> i32;
        }
        let mut text = core::ptr::null_mut();
        // SAFETY: the token buffer owns the valid SID. On success Windows
        // supplies a NUL-terminated string which is copied before LocalFree.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 || text.is_null() {
            return Err("cannot encode private Windows owner SID");
        }
        let mut wide: Vec<u16> = "O:".encode_utf16().collect();
        unsafe {
            let len = lstrlenW(text);
            if len > 0 {
                wide.extend_from_slice(std::slice::from_raw_parts(text, len as usize));
            }
            LocalFree(text.cast());
        }
        if wide.len() == 2 {
            return Err("empty Windows owner SID");
        }
        wide.extend(PRIVATE_DACL.encode_utf16().chain(Some(0)));
        Ok(wide)
    }
}

pub(super) struct CreationDescriptor(*mut core::ffi::c_void);

impl CreationDescriptor {
    pub(super) fn new() -> Result<Self, &'static str> {
        #[link(name = "Advapi32")]
        unsafe extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor: *const u16,
                revision: u32,
                output: *mut *mut core::ffi::c_void,
                size: *mut u32,
            ) -> i32;
        }
        let wide = ProcessUser::current()?.creation_sddl()?;
        let mut descriptor = Self(core::ptr::null_mut());
        // SAFETY: NUL-terminated SDDL with OS-derived SID and writable output pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut descriptor.0,
                core::ptr::null_mut(),
            )
        } == 0
            || descriptor.0.is_null()
        {
            return Err("cannot build private Windows creation descriptor");
        }
        Ok(descriptor)
    }

    pub(super) fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.0
    }
}

impl Drop for CreationDescriptor {
    fn drop(&mut self) {
        #[link(name = "Kernel32")]
        unsafe extern "system" {
            fn LocalFree(memory: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        }
        if !self.0.is_null() {
            // SAFETY: allocation returned by the SDDL conversion function.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn restrict_windows_handle_acl(file: &File, directory: bool) -> Result<(), String> {
    set_handle_acl(file, directory, PRIVATE_DACL)
}

fn set_handle_acl(file: &File, directory: bool, sddl: &str) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    // Apply the owner-only descriptor to the already-opened, no-follow handle
    // so the ACL update cannot be redirected by replacing the path.
    #[link(name = "Advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor: *const u16,
            revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut core::ffi::c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut core::ffi::c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut core::ffi::c_void,
            object_type: u32,
            security_information: u32,
            owner: *mut core::ffi::c_void,
            group: *mut core::ffi::c_void,
            dacl: *mut core::ffi::c_void,
            sacl: *mut core::ffi::c_void,
        ) -> u32;
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GetFileInformationByHandleEx(
            handle: *mut core::ffi::c_void,
            info_class: i32,
            info: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    #[repr(C)]
    struct FileAttributeTagInfo {
        attributes: u32,
        reparse_tag: u32,
    }

    let handle = file.as_raw_handle().cast::<core::ffi::c_void>();
    let mut tag = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    let inspected = unsafe {
        GetFileInformationByHandleEx(
            handle,
            9,
            (&mut tag as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    let is_directory = tag.attributes & 0x0000_0010 != 0;
    if inspected == 0
        || tag.attributes & 0x0000_0400 != 0
        || tag.reparse_tag != 0
        || is_directory != directory
    {
        return Err("private file object is not a regular non-reparse object".to_string());
    }
    let sddl: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = core::ptr::null_mut();
    let mut descriptor_size = 0;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            &mut descriptor_size,
        )
    } == 0
        || descriptor.is_null()
    {
        return Err("cannot create owner-only private file ACL".to_string());
    }
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = core::ptr::null_mut();
    let dacl_read = unsafe {
        GetSecurityDescriptorDacl(
            descriptor,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    let applied = if dacl_read != 0 && dacl_present != 0 && !dacl.is_null() {
        unsafe {
            SetSecurityInfo(
                handle,
                1,
                0x0000_0004 | 0x8000_0000,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        }
    } else {
        1
    };
    unsafe { LocalFree(descriptor) };
    let _ = (descriptor_size, dacl_defaulted);
    if dacl_read == 0 || dacl_present == 0 || applied != 0 {
        return Err("cannot restrict private file ACL to the current owner".to_string());
    }
    Ok(())
}

/// Read the owner and protected DACL on the existing handle; never repair it.
/// Accept only explicit full-access ACEs for the actual owner (or OWNER RIGHTS)
/// and SYSTEM, with no inheritance, deny, callback or unknown ACE types.
pub(crate) fn verify_private_handle(file: &File) -> Result<(), &'static str> {
    verify_handle_policy(file, true, None)
}

/// Conservative ancestor policy: trust only the current user, SYSTEM,
/// local Administrators and the specific Windows servicing identity.
/// Do not attempt to calculate effective permissions from group membership.
pub(crate) fn verify_ancestor_handle(file: &File) -> Result<(), &'static str> {
    verify_handle_policy(file, false, None)
}

/// Explicit, offline node identity repair only. Require the current user as
/// owner and reject untrusted mutation rights even before the ACL is repaired.
/// A file (unlike a directory) must not grant other users write/append data.
pub(crate) fn verify_identity_migration_handle(
    file: &File,
    directory: bool,
) -> Result<(), &'static str> {
    verify_handle_policy(file, false, Some(directory))
}

/// Refuse multiply linked secret files before changing their ACL in place.
pub(crate) fn verify_single_link(file: &File) -> Result<(), &'static str> {
    use core::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(handle: *mut c_void, information: *mut u32) -> i32;
    }
    // BY_HANDLE_FILE_INFORMATION: 13 DWORDs (three two-DWORD FILETIMEs).
    // nNumberOfLinks is DWORD index 10. The buffer has DWORD alignment.
    let mut information = [0u32; 13];
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), information.as_mut_ptr()) }
        == 0
        || information[10] != 1
    {
        return Err("node identity must have exactly one hard link");
    }
    Ok(())
}

// For an ordinary directory, read/list/traverse and creation of new names
// are not permission to change existing trusted directory entries. Each
// child is checked independently. Reject every other grant to an untrusted
// trustee, including DELETE_CHILD, WRITE_ATTRIBUTES, WRITE_DAC and WRITE_OWNER.
const SAFE_ANCESTOR_GRANTS: u32 = 0x0000_0001
    | 0x0000_0002
    | 0x0000_0004
    | 0x0000_0008
    | 0x0000_0020
    | 0x0000_0080
    | 0x0002_0000
    | 0x0010_0000
    | 0x8000_0000
    | 0x2000_0000;

fn verify_handle_policy(
    file: &File,
    private: bool,
    migration: Option<bool>,
) -> Result<(), &'static str> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    type Ptr = *mut c_void;
    #[link(name = "Advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: Ptr,
            kind: u32,
            info: u32,
            owner: *mut Ptr,
            group: *mut Ptr,
            dacl: *mut Ptr,
            sacl: *mut Ptr,
            descriptor: *mut Ptr,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            descriptor: Ptr,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn IsValidAcl(acl: Ptr) -> i32;
        fn GetAclInformation(acl: Ptr, info: Ptr, size: u32, class: u32) -> i32;
        fn GetAce(acl: Ptr, index: u32, ace: *mut Ptr) -> i32;
        fn IsValidSid(sid: Ptr) -> i32;
        fn EqualSid(first: Ptr, second: Ptr) -> i32;
        fn ConvertStringSidToSidW(text: *const u16, sid: *mut Ptr) -> i32;
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn LocalFree(memory: Ptr) -> Ptr;
    }
    struct Local(Ptr);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    #[repr(C)]
    struct AclSize {
        count: u32,
        used: u32,
        free: u32,
    }

    fn well_known_sid(text: &str) -> Result<Local, &'static str> {
        let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let mut sid = Local(null_mut());
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid.0) } == 0 || sid.0.is_null() {
            return Err("cannot resolve private file well-known SID");
        }
        Ok(sid)
    }

    let process_user = ProcessUser::current()?;
    let user = process_user.sid();
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = Local(null_mut());
    // SE_FILE_OBJECT; OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    if unsafe {
        GetSecurityInfo(
            file.as_raw_handle().cast(),
            1,
            0x1 | 0x4,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor.0,
        )
    } != 0
        || descriptor.0.is_null()
        || owner.is_null()
        || user.is_null()
        || dacl.is_null()
    {
        return Err("cannot inspect owner and DACL of private file");
    }
    if unsafe { IsValidSid(owner) == 0 || IsValidSid(user) == 0 } {
        return Err("invalid Windows owner or user SID");
    }
    let system = well_known_sid("S-1-5-18")?;
    let owner_rights = well_known_sid("S-1-3-4")?;
    let administrators = well_known_sid("S-1-5-32-544")?;
    let trusted_installer =
        well_known_sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?;
    let trusted = |sid: Ptr| unsafe {
        EqualSid(sid, user) != 0
            || EqualSid(sid, system.0) != 0
            || EqualSid(sid, administrators.0) != 0
            || EqualSid(sid, trusted_installer.0) != 0
    };
    if ((private || migration.is_some()) && unsafe { EqualSid(owner, user) } == 0)
        || (!private && migration.is_none() && !trusted(owner))
    {
        return Err("Windows object has an untrusted owner");
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || control & 0x0004 == 0
        || (private && control & 0x1000 == 0)
        || unsafe { IsValidAcl(dacl) } == 0
    {
        return Err("Windows object requires a valid DACL (protected for private objects)");
    }
    let mut size = AclSize {
        count: 0,
        used: 0,
        free: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut size as *mut AclSize).cast(),
            std::mem::size_of::<AclSize>() as u32,
            2,
        )
    } == 0
        || (private && size.count != 2)
    {
        return Err("cannot inspect Windows DACL or invalid private grant count");
    }
    let mut owner_grant = false;
    let mut system_grant = false;
    for index in 0..size.count {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            return Err("cannot inspect private file ACE");
        }
        // ACCESS_ALLOWED_ACE: 4-byte header, 4-byte mask, then SID.
        // IsValidAcl and GetAce establish the ACE allocation; validate size
        // and type before reading the variable-length SID.
        let ptr = ace.cast::<u8>();
        let (kind, flags, len) = unsafe {
            (
                *ptr,
                *ptr.add(1),
                u16::from_le_bytes([*ptr.add(2), *ptr.add(3)]) as usize,
            )
        };
        // Ordinary allow/deny ACEs have the same header and SID layout.
        // Object-specific, conditional, callback and unknown ACEs fail closed.
        if len < 16
            || (private && (kind != 0 || flags != 0))
            || (!private && (!matches!(kind, 0 | 1) || flags & !0x1f != 0))
        {
            return Err("unsupported ACE in Windows DACL");
        }
        let mask =
            unsafe { u32::from_le_bytes([*ptr.add(4), *ptr.add(5), *ptr.add(6), *ptr.add(7)]) };
        let sid = unsafe { ptr.add(8) };
        let subauthorities = unsafe { *sid.add(1) } as usize;
        if 16 + 4 * subauthorities != len
            || (private && mask != 0x001f01ff)
            || unsafe { IsValidSid(sid.cast()) } == 0
        {
            return Err("invalid private file ACE");
        }
        let sid = sid.cast::<c_void>();
        if !private {
            // Inherit-only entries do not grant rights on this directory.
            // Deny entries never add access; deliberately do not subtract
            // them from broad allows (conservative, may reject safe ACLs).
            if kind == 1 || flags & 0x08 != 0 {
                continue;
            }
            let allowed = if migration == Some(false) {
                SAFE_ANCESTOR_GRANTS & !(0x2 | 0x4)
            } else {
                SAFE_ANCESTOR_GRANTS
            };
            if !trusted(sid)
                && unsafe { EqualSid(sid, owner_rights.0) } == 0
                && mask & !allowed != 0
            {
                return Err("untrusted Windows ancestor grants mutation or deletion rights");
            }
            continue;
        }
        if unsafe { EqualSid(sid, system.0) } != 0 && !system_grant {
            system_grant = true;
        } else if unsafe { EqualSid(sid, user) != 0 || EqualSid(sid, owner_rights.0) != 0 }
            && !owner_grant
        {
            owner_grant = true;
        } else {
            return Err("unexpected trustee in private file DACL");
        }
    }
    if private && (!owner_grant || !system_grant) {
        return Err("private file DACL lacks owner or SYSTEM grant");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn ancestor_acl_distinguishes_read_and_create_from_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ancestor");
        std::fs::create_dir(&path).unwrap();
        let file = OpenOptions::new()
            .read(true)
            .access_mode(0x8000_0000 | 0x0002_0000 | 0x0004_0000)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(&path)
            .unwrap();
        for grant in ["FR", "0x00000004", "0x00000002", "FX"] {
            let acl = format!("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;{grant};;;WD)");
            set_handle_acl(&file, true, &acl).unwrap();
            assert!(verify_ancestor_handle(&file).is_ok(), "{grant}");
            assert!(verify_private_handle(&file).is_err());
        }
        for grant in [
            "FA",
            "FW",
            "0x00000040",
            "0x00000100",
            "0x00010000",
            "0x00040000",
            "0x00080000",
        ] {
            let acl = format!("D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;{grant};;;WD)");
            set_handle_acl(&file, true, &acl).unwrap();
            assert!(verify_ancestor_handle(&file).is_err(), "{grant}");
        }
        // Inherit-only entries do not apply to the ancestor itself.
        set_handle_acl(&file, true, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OIIO;FA;;;WD)").unwrap();
        assert!(verify_ancestor_handle(&file).is_ok());
        // A broad allow is not made acceptable by guessing deny/group effects.
        set_handle_acl(
            &file,
            true,
            "D:P(D;;0x00000040;;;WD)(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;WD)",
        )
        .unwrap();
        assert!(verify_ancestor_handle(&file).is_err());
        restrict_windows_handle_acl(&file, true).unwrap();
        assert!(verify_private_handle(&file).is_ok());
    }

    #[test]
    fn new_descriptor_explicitly_sets_owner_to_process_user() {
        type Ptr = *mut core::ffi::c_void;
        #[link(name = "Advapi32")]
        unsafe extern "system" {
            fn GetSecurityDescriptorOwner(sd: Ptr, owner: *mut Ptr, defaulted: *mut i32) -> i32;
            fn EqualSid(a: Ptr, b: Ptr) -> i32;
        }
        let sd = CreationDescriptor::new().unwrap();
        let process_user = ProcessUser::current().unwrap();
        let mut owner = core::ptr::null_mut();
        let mut defaulted = 1;
        // SAFETY: the descriptor and token buffers stay alive through comparison.
        unsafe {
            assert_ne!(
                GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted),
                0
            );
            assert!(!owner.is_null());
            assert_eq!(defaulted, 0);
            assert_ne!(EqualSid(owner, process_user.sid()), 0);
        }
    }

    #[test]
    fn new_objects_are_private_without_post_creation_acl_repair() {
        let dir = crate::owner_file_access::private_test_dir();
        let parent = dir.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        let parent_handle = OpenOptions::new()
            .read(true)
            .access_mode(0x8000_0000 | 0x0002_0000 | 0x0004_0000)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(&parent)
            .unwrap();
        // An inheritable Everyone grant would be unsafe on child objects.
        set_handle_acl(
            &parent_handle,
            true,
            "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)",
        )
        .unwrap();
        let child = parent.join("private");
        crate::owner_file_access::init_private_directory(&child).unwrap();
        let child_guard =
            crate::owner_file_access::check_private_parent(&child.join("probe")).unwrap();
        verify_private_handle(child_guard.parent()).unwrap();
        assert!(crate::owner_file_access::init_private_directory(&child).is_err());
        // Direct native creation under the same audited parent with inherited
        // Everyone grants tests the creation descriptor, not a later repair.
        let file_path = parent.join("private-file");
        let guard = crate::owner_file_windows::lock_parent(&file_path).unwrap();
        let mut file =
            crate::owner_file_windows::create_private_at(guard.parent(), guard.leaf()).unwrap();
        verify_private_handle(&file).unwrap();
        use std::io::Write;
        file.write_all(b"test bytes").unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(
            crate::owner_file_windows::create_private_at(guard.parent(), guard.leaf()).is_err()
        );
        let reopened = File::open(&file_path).unwrap();
        verify_private_handle(&reopened).unwrap();
        assert_eq!(std::fs::read(&file_path).unwrap(), b"test bytes");
    }

    #[test]
    fn rejects_broadened_dacl_without_repairing_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-test");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(0x4000_0000 | 0x0002_0000 | 0x0004_0000)
            .open(&path)
            .unwrap();
        restrict_windows_handle_acl(&file, false).unwrap();
        verify_private_handle(&file).unwrap();
        set_handle_acl(&file, false, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FR;;;WD)").unwrap();
        assert!(verify_private_handle(&file).is_err());
        assert!(verify_private_handle(&file).is_err());
    }
}
