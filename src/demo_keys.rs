//! Explicitly demo-only workload key storage.
//!
//! Unix uses a 0700 directory and 0600 key file. Windows uses a protected
//! owner-only DACL on the demo directory and key file. Failure to apply the
//! platform protection is an error; plaintext is never written as fallback.

use crate::workload::{PrivacyProfile, SealedWorkload, WorkloadCapabilities};
use rand::rngs::OsRng;
use rand::RngCore;
#[cfg(not(unix))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const DEMO_KEY_FILE: &str = "demo-workload-v1.key";
const MAX_STORED_KEY_BYTES: usize = 4096;

/// Local key for explicitly selected P2P demonstration actions only.
/// It has no Debug, Clone, or serialization implementation.
pub(crate) struct DemoWorkloadKey(Zeroizing<[u8; 32]>);

impl DemoWorkloadKey {
    pub(crate) fn generate() -> Result<Self, &'static str> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut key[..])
            .map_err(|_| "demo workload key generation failed")?;
        Ok(Self(key))
    }

    pub(crate) fn seal_for_tenant(
        &self,
        epoch_salt: &[u8],
        payload: &[u8],
        memory_limit_mb: u32,
    ) -> Result<SealedWorkload, Box<dyn std::error::Error + Send + Sync>> {
        SealedWorkload::seal_for_tenant(&self.0, epoch_salt, payload, memory_limit_mb)
    }

    pub(crate) fn seal_with_capabilities(
        &self,
        epoch_salt: &[u8],
        capabilities: WorkloadCapabilities,
        replication_factor: u8,
        payload: &[u8],
        initial_db_state: Option<&[u8]>,
        memory_limit_mb: u32,
    ) -> Result<SealedWorkload, Box<dyn std::error::Error + Send + Sync>> {
        SealedWorkload::seal_with_capabilities(
            &self.0,
            epoch_salt,
            capabilities,
            replication_factor,
            payload,
            initial_db_state,
            memory_limit_mb,
        )
    }

    pub(crate) fn seal_with_privacy_profile(
        &self,
        epoch_salt: &[u8],
        capabilities: WorkloadCapabilities,
        privacy_profile: PrivacyProfile,
        replication_factor: u8,
        payload: &[u8],
        initial_db_state: Option<&[u8]>,
        memory_limit_mb: u32,
    ) -> Result<SealedWorkload, Box<dyn std::error::Error + Send + Sync>> {
        SealedWorkload::seal_with_privacy_profile(
            &self.0,
            epoch_salt,
            capabilities,
            privacy_profile,
            replication_factor,
            payload,
            initial_db_state,
            memory_limit_mb,
        )
    }

    pub(crate) fn derive_rendezvous_key(&self, epoch_salt: &[u8]) -> [u8; 32] {
        SealedWorkload::derive_rendezvous_key(&self.0, epoch_salt)
    }

    pub(crate) fn unseal(
        &self,
        workload: &SealedWorkload,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        workload.unseal_with_key(&self.0)
    }

    pub(crate) fn unseal_db_state(
        &self,
        workload: &SealedWorkload,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        workload.unseal_db_state(&self.0)
    }

    /// Load or create the local demo-only key. Corrupt or inaccessible state
    /// fails closed and is never silently replaced.
    pub(crate) fn load_or_create() -> Result<Self, String> {
        #[cfg(not(any(unix, windows)))]
        return Err("demo workload key storage is unsupported on this platform".to_string());

        let base = crate::host_offer_store::node_state_directory()
            .map_err(|_| "cannot locate node state for demo key".to_string())?;
        fs::create_dir_all(&base)
            .map_err(|_| "cannot create demo key state directory".to_string())?;
        let canonical_base = fs::canonicalize(&base)
            .map_err(|_| "cannot resolve demo key state directory".to_string())?;
        let demo_dir = canonical_base.join("demo-keys");
        create_demo_directory(&demo_dir)?;
        let metadata = fs::symlink_metadata(&demo_dir)
            .map_err(|_| "cannot inspect demo key directory".to_string())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("demo key directory must not be a symlink".to_string());
        }
        crate::host_offer_store::set_private_directory_permissions(&demo_dir)?;
        #[cfg(windows)]
        restrict_windows_acl(&demo_dir)?;
        let demo_dir = fs::canonicalize(&demo_dir)
            .map_err(|_| "cannot resolve demo key directory".to_string())?;
        cleanup_stale_temporary_keys(&demo_dir);
        let path = demo_dir.join(DEMO_KEY_FILE);

        match read_existing(&path) {
            Ok(Some(key)) => Ok(key),
            Ok(None) => Self::generate_and_store(&path),
            Err(error) => Err(error),
        }
    }

    fn generate_and_store(path: &Path) -> Result<Self, String> {
        let key = Self::generate().map_err(str::to_owned)?;
        let stored = Zeroizing::new(key.0.to_vec());
        let parent = path
            .parent()
            .ok_or_else(|| "invalid demo workload key path".to_string())?;
        let temporary_path = temporary_key_path(parent)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        crate::host_offer_store::set_private_file_options(&mut options);
        #[cfg(windows)]
        set_windows_private_file_options(&mut options, true);
        let mut file = options
            .open(&temporary_path)
            .map_err(|_| "cannot create temporary demo workload key".to_string())?;
        #[cfg(windows)]
        if let Err(error) = restrict_windows_handle_acl(&file, false) {
            drop(file);
            let _ = fs::remove_file(&temporary_path);
            return Err(error);
        }
        if file
            .write_all(&stored)
            .and_then(|_| file.sync_all())
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(&temporary_path);
            return Err("cannot persist demo workload key".to_string());
        }
        drop(file);

        match fs::hard_link(&temporary_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&temporary_path);
                crate::host_offer_store::sync_state_directory(parent)?;
                Ok(key)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&temporary_path);
                read_existing(path)?.ok_or_else(|| "demo workload key disappeared".to_string())
            }
            Err(_) => {
                let _ = fs::remove_file(&temporary_path);
                Err("cannot atomically publish demo workload key".to_string())
            }
        }
    }
}

fn temporary_key_path(parent: &Path) -> Result<std::path::PathBuf, String> {
    let mut random = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| "temporary demo key name generation failed".to_string())?;
    Ok(parent.join(format!(
        ".demo-workload-{}.pending.key",
        hex::encode(random)
    )))
}

fn cleanup_stale_temporary_keys(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let Some(cutoff) =
        std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(24 * 60 * 60))
    else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(".demo-workload-") || !name.ends_with(".pending.key") {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.modified().is_ok_and(|modified| modified < cutoff)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn read_existing(path: &Path) -> Result<Option<DemoWorkloadKey>, String> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot open demo workload key file".to_string()),
        }
    };
    #[cfg(not(unix))]
    let file = {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot inspect demo workload key file".to_string()),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("demo workload key must be a regular file".to_string());
        }
        if metadata.len() != 32 {
            return Err("invalid demo workload key file length".to_string());
        }

        #[cfg(windows)]
        let file = open_windows_key_file(path)?;
        #[cfg(not(windows))]
        let file = File::open(path).map_err(|_| "cannot open demo workload key file".to_string())?;
        file
    };
    #[cfg(windows)]
    {
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect demo workload key handle".to_string())?;
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x0000_0400 != 0 || !metadata.is_file() {
            return Err("demo workload key must not be a reparse point".to_string());
        }
        restrict_windows_handle_acl(&file, false)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file
            .metadata()
            .map_err(|_| "cannot inspect demo workload key handle".to_string())?;
        if !opened.is_file() {
            return Err("demo workload key must be a regular file".to_string());
        }
        if opened.len() != 32 {
            return Err("invalid demo workload key file length".to_string());
        }
        if opened.mode() & 0o077 != 0 {
            return Err("demo workload key must have owner-only permissions".to_string());
        }
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(32));
    file.take((MAX_STORED_KEY_BYTES + 1) as u64)
        .read_to_end(&mut encoded)
        .map_err(|_| "cannot read demo workload key file".to_string())?;
    if encoded.len() != 32 {
        return Err("invalid demo workload key file length".to_string());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&encoded);
    Ok(Some(DemoWorkloadKey(key)))
}

#[cfg(unix)]
fn create_demo_directory(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err("cannot create demo key directory".to_string()),
    }
}

#[cfg(windows)]
fn create_demo_directory(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => Err("cannot create demo key directory".to_string()),
    }
}

#[cfg(not(any(unix, windows)))]
fn create_demo_directory(_path: &Path) -> Result<(), String> {
    Err("demo workload key storage is unsupported on this platform".to_string())
}

#[cfg(windows)]
fn restrict_windows_acl(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;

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
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut core::ffi::c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn GetFileInformationByHandleEx(
            handle: *mut core::ffi::c_void,
            info_class: i32,
            info: *mut core::ffi::c_void,
            size: u32,
        ) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    #[repr(C)]
    struct FileAttributeTagInfo {
        attributes: u32,
        reparse_tag: u32,
    }

    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
    let mut security_descriptor = core::ptr::null_mut();
    let mut descriptor_size = 0;
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut security_descriptor,
            &mut descriptor_size,
        )
    };
    if converted == 0 || security_descriptor.is_null() {
        return Err("cannot create owner-only demo key ACL".to_string());
    }
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            0x0002_0000 | 0x0004_0000,
            0x0000_0001 | 0x0000_0002 | 0x0000_0004,
            core::ptr::null_mut(),
            3,
            0x0020_0000 | 0x0200_0000,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        unsafe { LocalFree(security_descriptor) };
        return Err("cannot open demo key path without following reparse points".to_string());
    }
    let mut tag_info = FileAttributeTagInfo {
        attributes: 0,
        reparse_tag: 0,
    };
    let inspected = unsafe {
        GetFileInformationByHandleEx(
            handle,
            9,
            (&mut tag_info as *mut FileAttributeTagInfo).cast(),
            std::mem::size_of::<FileAttributeTagInfo>() as u32,
        )
    };
    if inspected == 0
        || tag_info.attributes & 0x0000_0400 != 0
        || tag_info.attributes & 0x0000_0010 == 0
        || tag_info.reparse_tag != 0
    {
        unsafe {
            CloseHandle(handle);
            LocalFree(security_descriptor);
        }
        return Err("demo key path must not be a Windows reparse point".to_string());
    }
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = core::ptr::null_mut();
    let dacl_read = unsafe {
        GetSecurityDescriptorDacl(
            security_descriptor,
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
    unsafe {
        CloseHandle(handle);
        LocalFree(security_descriptor);
    }
    let _ = (descriptor_size, dacl_defaulted);
    if dacl_read == 0 || dacl_present == 0 || applied != 0 {
        return Err("cannot restrict demo key ACL to the current owner".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows_handle_acl(file: &File, directory: bool) -> Result<(), String> {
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
        return Err("demo key object is not a regular non-reparse object".to_string());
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
        return Err("cannot create owner-only demo key ACL".to_string());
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
        return Err("cannot restrict demo key ACL to the current owner".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn set_windows_private_file_options(options: &mut OpenOptions, write: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    let access = if write {
        0x4000_0000 | 0x0002_0000 | 0x0004_0000
    } else {
        0x8000_0000 | 0x0002_0000 | 0x0004_0000
    };
    options.access_mode(access).custom_flags(0x0020_0000);
}

#[cfg(windows)]
fn open_windows_key_file(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    set_windows_private_file_options(&mut options, false);
    let file = options.open(path).map_err(|_| {
        "cannot open demo workload key without following reparse points".to_string()
    })?;
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect demo workload key handle".to_string())?;
    use std::os::windows::fs::MetadataExt;
    if metadata.file_attributes() & 0x0000_0400 != 0 || !metadata.is_file() {
        return Err("demo workload key must be a regular non-reparse file".to_string());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::WorkloadCapabilities;

    #[cfg(unix)]
    #[test]
    fn dangling_demo_key_symlink_is_rejected_as_invalid_state() {
        let path = temporary_key_path(&std::env::temp_dir()).unwrap();
        std::os::unix::fs::symlink(path.with_extension("absent"), &path).unwrap();
        let result = read_existing(&path);
        fs::remove_file(path).unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn demo_keys_are_random_and_do_not_decrypt_other_workloads() {
        let first = DemoWorkloadKey::generate().unwrap();
        let second = DemoWorkloadKey::generate().unwrap();
        assert_ne!(first.0.as_ref(), second.0.as_ref());

        let sealed = first
            .seal_with_capabilities(
                b"demo-epoch",
                WorkloadCapabilities::default(),
                1,
                b"demo payload",
                None,
                64,
            )
            .unwrap();
        assert!(second.unseal(&sealed).is_err());
        assert_eq!(first.unseal(&sealed).unwrap(), b"demo payload");
    }

    #[test]
    fn key_generation_and_storage_errors_do_not_supply_a_fallback() {
        assert!(DemoWorkloadKey::generate().is_ok());
        #[cfg(not(any(unix, windows)))]
        assert!(DemoWorkloadKey::load_or_create().is_err());
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn stored_demo_key_round_trips_and_corrupt_state_fails_closed() {
        let root = std::env::temp_dir().join(format!("dh-demo-key-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        crate::host_offer_store::set_private_directory_permissions(&root).unwrap();
        #[cfg(windows)]
        restrict_windows_acl(&root).unwrap();
        let path = root.join(DEMO_KEY_FILE);
        let first = DemoWorkloadKey::generate().unwrap();
        let stored = Zeroizing::new(first.0.to_vec());
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        crate::host_offer_store::set_private_file_options(&mut options);
        #[cfg(windows)]
        set_windows_private_file_options(&mut options, true);
        let mut file = options.open(&path).unwrap();
        file.write_all(&stored).unwrap();
        file.sync_all().unwrap();
        let second = read_existing(&path).unwrap().unwrap();
        assert_eq!(first.0.as_ref(), second.0.as_ref());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(read_existing(&path), Err(error) if error.contains("owner-only")));
            file.set_permissions(fs::Permissions::from_mode(0o600)).unwrap();
        }

        fs::write(&path, b"corrupt").unwrap();
        assert!(read_existing(&path).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn concurrent_key_creators_publish_only_a_complete_shared_key() {
        let root = std::env::temp_dir().join(format!("dh-demo-key-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        crate::host_offer_store::set_private_directory_permissions(&root).unwrap();
        #[cfg(windows)]
        restrict_windows_acl(&root).unwrap();
        let path = root.join(DEMO_KEY_FILE);

        let first_path = path.clone();
        let first = std::thread::spawn(move || DemoWorkloadKey::generate_and_store(&first_path));
        let second_path = path.clone();
        let second = std::thread::spawn(move || DemoWorkloadKey::generate_and_store(&second_path));
        let first = first.join().unwrap().unwrap();
        let second = second.join().unwrap().unwrap();

        assert_eq!(first.0.as_ref(), second.0.as_ref());
        assert_eq!(fs::metadata(&path).unwrap().len(), 32);
        fs::remove_dir_all(root).unwrap();
    }
}
