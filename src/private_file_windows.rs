//! Shared Windows ACL helper for an already opened, non-reparse file handle.
use std::fs::File;

#[cfg(windows)]
pub(crate) fn restrict_windows_handle_acl(file: &File, directory: bool) -> Result<(), String> {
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
        fn LocalFree(memory: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "Kernel32")]
    unsafe extern "system" {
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
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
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

