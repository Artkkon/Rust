//! Shared Windows ACL helper for an already opened, non-reparse file handle.
use std::fs::File;

#[cfg(windows)]
pub(crate) fn restrict_windows_handle_acl(file: &File, directory: bool) -> Result<(), String> {
    set_handle_acl(file, directory, "D:P(A;;FA;;;OW)(A;;FA;;;SY)")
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
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    type Ptr = *mut c_void;
    #[link(name = "Advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(handle: Ptr, kind: u32, info: u32, owner: *mut Ptr,
            group: *mut Ptr, dacl: *mut Ptr, sacl: *mut Ptr, descriptor: *mut Ptr) -> u32;
        fn GetSecurityDescriptorControl(descriptor: Ptr, control: *mut u16, revision: *mut u32) -> i32;
        fn IsValidAcl(acl: Ptr) -> i32;
        fn GetAclInformation(acl: Ptr, info: Ptr, size: u32, class: u32) -> i32;
        fn GetAce(acl: Ptr, index: u32, ace: *mut Ptr) -> i32;
        fn IsValidSid(sid: Ptr) -> i32;
        fn EqualSid(first: Ptr, second: Ptr) -> i32;
        fn ConvertStringSidToSidW(text: *const u16, sid: *mut Ptr) -> i32;
        fn OpenProcessToken(process: Ptr, access: u32, token: *mut Ptr) -> i32;
        fn GetTokenInformation(token: Ptr, class: u32, info: Ptr, len: u32, needed: *mut u32) -> i32;
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Ptr;
        fn CloseHandle(handle: Ptr) -> i32;
        fn LocalFree(memory: Ptr) -> Ptr;
    }
    struct Local(Ptr);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0); }
            }
        }
    }
    struct Token(Ptr);
    impl Drop for Token {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0); }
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

    let mut raw_token = null_mut();
    // TOKEN_QUERY and the process token, not a configurable group identity.
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut raw_token) } == 0 {
        return Err("cannot query current Windows user");
    }
    let token = Token(raw_token);
    let mut needed = 0u32;
    // TokenUser = 1. First call obtains the required byte length.
    unsafe { GetTokenInformation(token.0, 1, null_mut(), 0, &mut needed); }
    if needed < std::mem::size_of::<usize>() as u32 || needed > 65536 {
        return Err("invalid Windows token user size");
    }
    // usize storage ensures alignment for the SID_AND_ATTRIBUTES pointer.
    let mut buffer = vec![0usize; (needed as usize + std::mem::size_of::<usize>() - 1) / std::mem::size_of::<usize>()];
    if unsafe { GetTokenInformation(token.0, 1, buffer.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err("cannot read current Windows user SID");
    }
    let user = buffer[0] as Ptr;
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = Local(null_mut());
    // SE_FILE_OBJECT; OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    if unsafe { GetSecurityInfo(file.as_raw_handle().cast(), 1, 0x1 | 0x4,
        &mut owner, null_mut(), &mut dacl, null_mut(), &mut descriptor.0) } != 0
        || descriptor.0.is_null() || owner.is_null() || user.is_null() || dacl.is_null() {
        return Err("cannot inspect owner and DACL of private file");
    }
    if unsafe { IsValidSid(owner) == 0 || IsValidSid(user) == 0 || EqualSid(owner, user) == 0 } {
        return Err("private file is not owned by the current Windows user");
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || control & 0x1004 != 0x1004
        || unsafe { IsValidAcl(dacl) } == 0 {
        return Err("private file requires a valid protected DACL");
    }
    let mut size = AclSize { count: 0, used: 0, free: 0 };
    if unsafe { GetAclInformation(dacl, (&mut size as *mut AclSize).cast(),
        std::mem::size_of::<AclSize>() as u32, 2) } == 0 || size.count != 2 {
        return Err("private file DACL must contain exactly two explicit grants");
    }
    let system = well_known_sid("S-1-5-18")?;
    let owner_rights = well_known_sid("S-1-3-4")?;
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
            (*ptr, *ptr.add(1), u16::from_le_bytes([*ptr.add(2), *ptr.add(3)]) as usize)
        };
        if kind != 0 || flags != 0 || len < 16 {
            return Err("unsupported ACE in private file DACL");
        }
        let mask = unsafe { u32::from_le_bytes([*ptr.add(4), *ptr.add(5), *ptr.add(6), *ptr.add(7)]) };
        let sid = unsafe { ptr.add(8) };
        let subauthorities = unsafe { *sid.add(1) } as usize;
        if 16 + 4 * subauthorities != len || mask != 0x001f01ff
            || unsafe { IsValidSid(sid.cast()) } == 0 {
            return Err("invalid private file ACE");
        }
        let sid = sid.cast::<c_void>();
        if unsafe { EqualSid(sid, system.0) } != 0 && !system_grant {
            system_grant = true;
        } else if unsafe { EqualSid(sid, user) != 0 || EqualSid(sid, owner_rights.0) != 0 } && !owner_grant {
            owner_grant = true;
        } else {
            return Err("unexpected trustee in private file DACL");
        }
    }
    if !owner_grant || !system_grant {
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
    fn rejects_broadened_dacl_without_repairing_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-test");
        let file = OpenOptions::new().write(true).create_new(true)
            .access_mode(0x4000_0000 | 0x0002_0000 | 0x0004_0000)
            .open(&path).unwrap();
        restrict_windows_handle_acl(&file, false).unwrap();
        verify_private_handle(&file).unwrap();
        set_handle_acl(&file, false, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FR;;;WD)").unwrap();
        assert!(verify_private_handle(&file).is_err());
        assert!(verify_private_handle(&file).is_err());
    }
}
