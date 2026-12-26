use ed25519_dalek::SigningKey;
use libp2p::identity::{ed25519 as libp2p_ed25519, Keypair};
use libp2p::PeerId;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

pub struct NodeIdentity {
    pub signing_key: SigningKey,
}

impl NodeIdentity {
    /// Load the node identity from private application state, preserving the
    /// legacy working-directory key when one exists.
    pub fn load_or_generate_for_node(
        instance_id: &str,
        legacy_path: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::load_or_generate_in_state_directory(
            instance_id,
            legacy_path,
            &crate::host_offer_store::node_state_directory()?,
        )
    }

    pub(super) fn load_or_generate_in_state_directory(
        instance_id: &str,
        legacy_path: &Path,
        state_root: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        validate_instance_id(instance_id)?;

        if !state_root.is_absolute() {
            return Err("Node state directory must be absolute".into());
        }
        #[cfg(any(windows, target_os = "linux"))]
        if let Some(intent) = crate::identity_restore_intent::read(state_root, instance_id)? {
            let signing_key =
                crate::identity_restore_intent::load(state_root, instance_id, &intent)?;
            return Ok(Self { signing_key });
        }
        ensure_state_root(state_root)?;
        let state_dir = state_root.join(format!("node-{instance_id}"));
        // Create with restrictive permissions, not by repairing a directory
        // after creation. Existing state must already satisfy the policy.
        match fs::symlink_metadata(&state_dir) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::owner_file_access::init_private_directory(&state_dir)?;
            }
            Err(error) => return Err(error.into()),
        }
        let key_path = state_dir.join("identity.ed25519");
        let _parent = crate::owner_file_access::check_private_parent(&key_path)
            .map_err(|error| format!("Unsafe node identity directory: {error}; preserve the existing identity and inspect its permissions"))?;

        #[cfg(windows)]
        {
            return load_or_create_windows(instance_id, &state_dir, legacy_path);
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(signing_key) = crate::identity_systemd::load_if_bound(
                instance_id,
                &state_dir,
                std::env::var_os("DH_NODE_IDENTITY_BACKEND").as_deref(),
                std::env::var_os("CREDENTIALS_DIRECTORY")
                    .as_deref()
                    .map(Path::new),
            )? {
                return Ok(Self { signing_key });
            }
            eprintln!("[IDENTITY] Linux legacy private-file storage: no OS credential binding configured; this backend does not encrypt the seed");
        }

        #[cfg(not(windows))]
        match fs::symlink_metadata(&key_path) {
            Ok(_) => {
                let signing_key = read_signing_key(&key_path)?;
                println!("Загружен ключ идентичности узла из {:?}", key_path);
                Ok(Self { signing_key })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let (signing_key, migrated) = match fs::symlink_metadata(legacy_path) {
                    Ok(_) => (read_signing_key(legacy_path)?, true),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        (SigningKey::generate(&mut rand_crypto::rng()), false)
                    }
                    Err(error) => return Err(error.into()),
                };
                // Do not accept a replacement after any publication failure.
                // A concurrent first start may fail and retry, but it never
                // overwrites a winning identity or starts with a different key.
                persist_new_key(&key_path, &signing_key)?;
                if migrated {
                    eprintln!(
                        "[IDENTITY] Ключ перенесён в приватный каталог состояния: {:?}. Старый файл {:?} оставлен на месте; удалите его вручную после проверки резервной копии.",
                        key_path, legacy_path
                    );
                } else {
                    println!("Создан ключ идентичности узла в {:?}", key_path);
                }
                Ok(Self { signing_key })
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn to_libp2p_keypair(&self) -> Result<Keypair, Box<dyn std::error::Error + Send + Sync>> {
        let mut keypair_bytes = Zeroizing::new(self.signing_key.to_keypair_bytes());
        let kp = libp2p_ed25519::Keypair::try_from_bytes(&mut keypair_bytes[..])?;
        Ok(Keypair::from(kp))
    }
}

// Create missing application directories one component at a time through
// the checked vault initializer. Never canonicalize away a symlink ancestor.
// Existing roots are validated by the checked walk when a node directory
// is initialized or its private parent is opened.
pub(super) fn ensure_state_root(
    path: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(()),
        Ok(_) => Err("Node state root must be a regular directory, not a symlink".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or("Missing node state ancestor")?;
            ensure_state_root(parent)?;
            crate::owner_file_access::init_private_directory(path)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn read_signing_key(
    path: &Path,
) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    // Includes handle-based owner/DACL or Unix mode verification and no-follow
    // opening. Legacy sources must also be in a verified private directory.
    let file = crate::owner_file_access::open_regular(path, true).map_err(|error| {
        format!("Unsafe or unreadable node identity at {path:?}: {error}; do not delete the key")
    })?;
    read_key_handle(&file, path)
}

fn read_key_handle(
    file: &std::fs::File,
    path: &Path,
) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(33));
    file.take(33).read_to_end(&mut bytes)?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid node identity length at {path:?} (expected 32 bytes); do not replace the key"
        )
        .into());
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&key_bytes))
}

#[cfg(any(not(windows), test))]
fn persist_new_key(path: &Path, signing_key: &SigningKey) -> Result<(), &'static str> {
    let bytes = Zeroizing::new(signing_key.to_bytes());
    // File contents are flushed before no-clobber publication. Linux also
    // flushes the containing directory; Windows power-loss durability is open.
    crate::owner_file_access::publish_new_private(path, &bytes[..])
}

type IdentityError = Box<dyn std::error::Error + Send + Sync>;

#[cfg(windows)]
pub(super) const DPAPI_FILE: &str = "identity.ed25519.dpapi";

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn exists_checked(path: &Path) -> Result<bool, IdentityError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
pub(super) fn read_dpapi(instance: &str, path: &Path) -> Result<SigningKey, IdentityError> {
    let file = crate::owner_file_access::open_regular(path, true)?;
    let mut record = Vec::new();
    file.take((crate::identity_dpapi::MAX_RECORD + 1) as u64)
        .read_to_end(&mut record)?;
    Ok(crate::identity_dpapi::open(instance, &record)?)
}

#[cfg(windows)]
pub(super) fn publish_dpapi(
    instance: &str,
    path: &Path,
    key: &SigningKey,
) -> Result<(), IdentityError> {
    let record = crate::identity_dpapi::seal(instance, key)?;
    crate::owner_file_access::publish_new_private(path, &record)?;
    let saved = read_dpapi(instance, path)?;
    if saved.verifying_key() != key.verifying_key() {
        return Err("published DPAPI identity did not verify; preserve all files".into());
    }
    Ok(())
}

#[cfg(windows)]
fn load_or_create_windows(
    instance: &str,
    directory: &Path,
    legacy: &Path,
) -> Result<NodeIdentity, IdentityError> {
    let protected = directory.join(DPAPI_FILE);
    if exists_checked(&protected)? {
        // Never try the original raw file if protected decoding fails.
        return Ok(NodeIdentity {
            signing_key: read_dpapi(instance, &protected)?,
        });
    }
    if exists_checked(&directory.join("identity.ed25519"))? || exists_checked(legacy)? {
        return Err("Existing raw node identity requires explicit migrate-node-identity-dpapi with an independently trusted PeerId; do not delete the old key".into());
    }
    let key = SigningKey::generate(&mut rand_crypto::rng());
    publish_dpapi(instance, &protected, &key)?;
    Ok(NodeIdentity { signing_key: key })
}

pub(crate) const DPAPI_USAGE: &str =
    "migrate-node-identity-dpapi <instance-id> --expect-peer-id <trusted-peer-id> (Windows only)";

pub(crate) fn run_dpapi_migration(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), IdentityError> {
    let instance = args
        .next()
        .and_then(|x| x.into_string().ok())
        .ok_or(DPAPI_USAGE)?;
    validate_instance_id(&instance)?;
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-peer-id")) {
        return Err(DPAPI_USAGE.into());
    }
    let expected: PeerId = args
        .next()
        .and_then(|x| x.into_string().ok())
        .ok_or(DPAPI_USAGE)?
        .parse()
        .map_err(|_| "Invalid expected PeerId")?;
    if args.next().is_some() {
        return Err(DPAPI_USAGE.into());
    }
    #[cfg(windows)]
    {
        let root = crate::host_offer_store::node_state_directory()?;
        let legacy = std::path::PathBuf::from(format!("node_{instance}.key"));
        migrate_dpapi(&root, &instance, &legacy, &expected)?;
        println!("DPAPI identity verified for PeerId {expected}; original raw key preserved.");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = expected;
        Err("DPAPI migration is supported only on Windows".into())
    }
}

#[cfg(windows)]
fn migrate_dpapi(
    root: &Path,
    instance: &str,
    legacy: &Path,
    expected: &PeerId,
) -> Result<(), IdentityError> {
    validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("Node state directory must be absolute".into());
    }
    let directory = root.join(format!("node-{instance}"));
    let protected = directory.join(DPAPI_FILE);
    if exists_checked(&protected)? {
        let identity = NodeIdentity {
            signing_key: read_dpapi(instance, &protected)?,
        };
        if &PeerId::from(identity.to_libp2p_keypair()?.public()) != expected {
            return Err("existing protected identity does not match expected PeerId".into());
        }
        return Ok(());
    }
    let raw = directory.join("identity.ed25519");
    let source = if exists_checked(&raw)? {
        raw.as_path()
    } else {
        legacy
    };
    // Only the strict private reader may access old key bytes; repair ACLs
    // separately if necessary. No change before validating the trusted pin.
    let identity = NodeIdentity {
        signing_key: read_signing_key(source)?,
    };
    if &PeerId::from(identity.to_libp2p_keypair()?.public()) != expected {
        return Err("raw identity does not match independently trusted PeerId".into());
    }
    ensure_state_root(root)?;
    if !exists_checked(&directory)? {
        crate::owner_file_access::init_private_directory(&directory)?;
    }
    publish_dpapi(instance, &protected, &identity.signing_key)
}

pub(super) fn validate_instance_id(instance_id: &str) -> Result<(), IdentityError> {
    if instance_id.is_empty()
        || instance_id.len() > 64
        || !instance_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid node state instance id".into());
    }
    Ok(())
}

pub(crate) const PROTECT_USAGE: &str =
    "protect-node-identity <instance-id> --expect-peer-id <trusted-peer-id>";

/// Offline maintenance only. Never creates directories or keys, never
/// changes identity bytes, and never starts the network.
pub(crate) fn run_protect(mut args: impl Iterator<Item = OsString>) -> Result<(), IdentityError> {
    let instance = args
        .next()
        .and_then(|x| x.into_string().ok())
        .ok_or(PROTECT_USAGE)?;
    validate_instance_id(&instance)?;
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-peer-id")) {
        return Err(PROTECT_USAGE.into());
    }
    let expected: PeerId = args
        .next()
        .and_then(|x| x.into_string().ok())
        .ok_or(PROTECT_USAGE)?
        .parse()
        .map_err(|_| "Invalid expected PeerId")?;
    if args.next().is_some() {
        return Err(PROTECT_USAGE.into());
    }
    let root = crate::host_offer_store::node_state_directory()?;
    protect_existing(&root, &instance, &expected)?;
    println!("Node identity permissions verified for PeerId {expected}; key bytes unchanged.");
    Ok(())
}

fn verify_expected_peer(
    file: &std::fs::File,
    path: &Path,
    expected: &PeerId,
) -> Result<(), IdentityError> {
    let identity = NodeIdentity {
        signing_key: read_key_handle(file, path)?,
    };
    let actual = PeerId::from(identity.to_libp2p_keypair()?.public());
    if &actual != expected {
        return Err(
            "Node identity does not match independently trusted PeerId; no permission changes made"
                .into(),
        );
    }
    Ok(())
}

fn protect_existing(root: &Path, instance: &str, expected: &PeerId) -> Result<(), IdentityError> {
    validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("Node state directory must be absolute".into());
    }
    let path = root
        .join(format!("node-{instance}"))
        .join("identity.ed25519");

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let (directory, file) = crate::owner_file_linux::open_identity_migration(&path)?;
        verify_expected_peer(&file, &path, expected)?;
        // Tighten the key first, then its dedicated node state directory.
        // On interruption the operation is repeatable with the same pin.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
        directory.sync_all()?;
    }
    #[cfg(windows)]
    {
        use crate::private_file_windows as acl;
        use std::fs::OpenOptions;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let guard = crate::owner_file_windows::lock_parent(&path)?;
        let directory = OpenOptions::new()
            .read(true)
            .access_mode(0x8000_0000 | 0x0002_0000 | 0x0004_0000)
            .share_mode(0x1 | 0x2)
            .custom_flags(0x0020_0000 | 0x0200_0000)
            .open(
                guard
                    .path()
                    .parent()
                    .ok_or("Missing node identity directory")?,
            )?;
        let m = directory.metadata()?;
        if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
            return Err("Node identity directory must be non-reparse".into());
        }
        acl::verify_identity_migration_handle(&directory, true)?;
        // Exclusive read plus WRITE_DAC, without data-write access or
        // following a final reparse point. No ACL change until pin matches.
        let file = OpenOptions::new()
            .read(true)
            .access_mode(0x8000_0000 | 0x0002_0000 | 0x0004_0000)
            .share_mode(0)
            .custom_flags(0x0020_0000)
            .open(guard.path())?;
        let m = file.metadata()?;
        if !m.is_file() || m.file_attributes() & 0x400 != 0 {
            return Err("Node identity must be a regular non-reparse file".into());
        }
        acl::verify_identity_migration_handle(&file, false)?;
        acl::verify_single_link(&file)?;
        verify_expected_peer(&file, &path, expected)?;
        acl::restrict_windows_handle_acl(&file, false)?;
        acl::verify_private_handle(&file)?;
        acl::restrict_windows_handle_acl(&directory, true)?;
        acl::verify_private_handle(&directory)?;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    return Err(
        "Explicit node identity permission migration is unsupported on this platform".into(),
    );

    // Verify with the ordinary production reader after releasing repair
    // handles. No automatic regeneration or fallback on failure.
    let key = NodeIdentity {
        signing_key: read_signing_key(&path)?,
    };
    if PeerId::from(key.to_libp2p_keypair()?.public()) != *expected {
        return Err("Node identity changed during migration; stop and inspect the original".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct TestDirectory(crate::owner_file_access::PrivateTestDir);

    impl TestDirectory {
        fn new() -> Self {
            Self(crate::owner_file_access::private_test_dir())
        }
    }

    #[test]
    fn generated_identity_is_persisted_and_reused() {
        let temp = TestDirectory::new();
        let legacy = temp.0.path().join("legacy.key");

        let first =
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
                .expect("generate identity");
        let second =
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
                .expect("reload identity");

        assert_eq!(first.signing_key.to_bytes(), second.signing_key.to_bytes());
        #[cfg(not(windows))]
        assert_eq!(
            fs::metadata(temp.0.path().join("node-9001").join("identity.ed25519"))
                .expect("identity file exists")
                .len(),
            32
        );
        #[cfg(windows)]
        {
            let directory = temp.0.path().join("node-9001");
            assert!(!directory.join("identity.ed25519").exists());
            assert!(fs::read(directory.join(DPAPI_FILE))
                .unwrap()
                .starts_with(b"DHNI\x00\x01"));
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn legacy_identity_is_migrated_without_changing_key_or_deleting_source() {
        let temp = TestDirectory::new();
        let legacy = temp.0.path().join("node_9001.key");
        let expected = [0x5a; 32];
        crate::owner_file_access::publish_new_private(&legacy, &expected)
            .expect("write protected legacy identity");

        let migrated =
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
                .expect("migrate legacy identity");

        assert_eq!(migrated.signing_key.to_bytes(), expected);
        assert_eq!(fs::read(&legacy).expect("legacy key remains"), expected);
        assert_eq!(
            fs::read(temp.0.path().join("node-9001").join("identity.ed25519"))
                .expect("migrated key exists"),
            expected
        );
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_migration_requires_pin_preserves_raw_key_and_never_falls_back() {
        let temp = TestDirectory::new();
        let root = temp.0.path();
        let directory = root.join("node-9001");
        crate::owner_file_access::init_private_directory(&directory).unwrap();
        let raw = directory.join("identity.ed25519");
        let protected = directory.join(DPAPI_FILE);
        let legacy = root.join("node_9001.key");
        let original = NodeIdentity {
            signing_key: SigningKey::generate(&mut rand_crypto::rng()),
        };
        let expected = PeerId::from(original.to_libp2p_keypair().unwrap().public());
        let wrong = PeerId::from(Keypair::generate_ed25519().public());
        persist_new_key(&raw, &original.signing_key).unwrap();
        assert!(NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, root).is_err());
        assert!(migrate_dpapi(root, "9001", &legacy, &wrong).is_err());
        assert!(!protected.exists());
        migrate_dpapi(root, "9001", &legacy, &expected).unwrap();
        let record = fs::read(&protected).unwrap();
        migrate_dpapi(root, "9001", &legacy, &expected).unwrap();
        assert_eq!(fs::read(&protected).unwrap(), record);
        assert_eq!(fs::read(&raw).unwrap(), original.signing_key.to_bytes());
        let loaded =
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, root).unwrap();
        assert_eq!(
            PeerId::from(loaded.to_libp2p_keypair().unwrap().public()),
            expected
        );
        fs::write(&protected, b"corrupt").unwrap();
        assert!(NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, root).is_err());
        assert!(migrate_dpapi(root, "9001", &legacy, &expected).is_err());
        assert_eq!(fs::read(&raw).unwrap(), original.signing_key.to_bytes());
        assert_eq!(fs::read(&protected).unwrap(), b"corrupt");
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_migrates_private_working_directory_legacy_key() {
        let temp = TestDirectory::new();
        let root = temp.0.path();
        let legacy = root.join("node_9001.key");
        let original = NodeIdentity {
            signing_key: SigningKey::generate(&mut rand_crypto::rng()),
        };
        let expected = PeerId::from(original.to_libp2p_keypair().unwrap().public());
        persist_new_key(&legacy, &original.signing_key).unwrap();
        migrate_dpapi(root, "9001", &legacy, &expected).unwrap();
        let loaded =
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, root).unwrap();
        assert_eq!(
            PeerId::from(loaded.to_libp2p_keypair().unwrap().public()),
            expected
        );
        assert_eq!(fs::read(&legacy).unwrap(), original.signing_key.to_bytes());
    }

    #[test]
    fn rejects_invalid_instance_id_before_creating_node_directory() {
        let temp = TestDirectory::new();
        let legacy = temp.0.path().join("legacy.key");

        let result =
            NodeIdentity::load_or_generate_in_state_directory("../escape", &legacy, temp.0.path());

        assert!(result.is_err());
        assert!(!temp.0.path().join("node-../escape").exists());
        assert_eq!(
            fs::read_dir(temp.0.path())
                .expect("read state root")
                .count(),
            0
        );
    }

    #[test]
    fn refuses_corrupt_identity_without_regeneration() {
        let temp = TestDirectory::new();
        let state = temp.0.path().join("node-9001");
        crate::owner_file_access::init_private_directory(&state).unwrap();
        let path = state.join("identity.ed25519");
        crate::owner_file_access::publish_new_private(&path, b"incomplete").unwrap();
        let legacy = temp.0.path().join("legacy.key");
        assert!(
            NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
                .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), b"incomplete");
        assert!(!legacy.exists());
    }

    #[test]
    fn publication_never_replaces_existing_identity() {
        let temp = TestDirectory::new();
        let path = temp.0.path().join("identity.ed25519");
        let first = SigningKey::generate(&mut rand_crypto::rng());
        let second = SigningKey::generate(&mut rand_crypto::rng());
        persist_new_key(&path, &first).unwrap();
        assert!(persist_new_key(&path, &second).is_err());
        assert_eq!(
            read_signing_key(&path).unwrap().to_bytes(),
            first.to_bytes()
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn explicit_migration_requires_matching_peer_id_and_preserves_bytes() {
        let temp = TestDirectory::new();
        let root = temp.0.path();
        let directory = root.join("node-9001");
        crate::owner_file_access::init_private_directory(&directory).unwrap();
        let path = directory.join("identity.ed25519");
        let identity = NodeIdentity {
            signing_key: SigningKey::generate(&mut rand_crypto::rng()),
        };
        let expected = PeerId::from(identity.to_libp2p_keypair().unwrap().public());
        let wrong = PeerId::from(Keypair::generate_ed25519().public());
        persist_new_key(&path, &identity.signing_key).unwrap();
        assert!(protect_existing(root, "9001", &wrong).is_err());
        assert_eq!(fs::read(&path).unwrap(), identity.signing_key.to_bytes());
        protect_existing(root, "9001", &expected).unwrap();
        protect_existing(root, "9001", &expected).unwrap();
        assert_eq!(fs::read(&path).unwrap(), identity.signing_key.to_bytes());
        assert!(protect_existing(root, "9002", &expected).is_err());
        assert!(!root.join("node-9002").exists());
        let alias = directory.join("alias.key");
        fs::hard_link(&path, &alias).unwrap();
        assert!(protect_existing(root, "9001", &expected).is_err());
        assert_eq!(fs::read(alias).unwrap(), identity.signing_key.to_bytes());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_migration_tightens_old_modes_only_after_peer_check() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp = TestDirectory::new();
        let root = temp.0.path();
        let directory = root.join("node-9001");
        crate::owner_file_access::init_private_directory(&directory).unwrap();
        let path = directory.join("identity.ed25519");
        let identity = NodeIdentity {
            signing_key: SigningKey::generate(&mut rand_crypto::rng()),
        };
        let expected = PeerId::from(identity.to_libp2p_keypair().unwrap().public());
        let wrong = PeerId::from(Keypair::generate_ed25519().public());
        persist_new_key(&path, &identity.signing_key).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(protect_existing(root, "9001", &wrong).is_err());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o755);
        protect_existing(root, "9001", &expected).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read(&path).unwrap(), identity.signing_key.to_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_permissive_identity_without_repairing_or_replacing_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let temp = TestDirectory::new();
        let state = temp.0.path().join("node-9001");
        crate::owner_file_access::init_private_directory(&state).unwrap();
        let path = state.join("identity.ed25519");
        crate::owner_file_access::publish_new_private(&path, &[5; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(NodeIdentity::load_or_generate_in_state_directory(
            "9001",
            &temp.0.path().join("legacy.key"),
            temp.0.path()
        )
        .is_err());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        assert_eq!(fs::read(&path).unwrap(), [5; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_node_directory_without_changing_target_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temp = TestDirectory::new();
        let target = temp.0.path().join("target");
        fs::create_dir(&target).expect("create symlink target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
            .expect("set target permissions");
        symlink(&target, temp.0.path().join("node-9001")).expect("create node directory symlink");

        let result = NodeIdentity::load_or_generate_in_state_directory(
            "9001",
            &temp.0.path().join("legacy.key"),
            temp.0.path(),
        );

        assert!(result.is_err());
        assert_eq!(
            fs::metadata(&target)
                .expect("read target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }
}
