use ed25519_dalek::SigningKey;
use libp2p::identity::{ed25519 as libp2p_ed25519, Keypair};
use rand::rngs::OsRng;
use std::fs;
use std::io::Read;
use zeroize::Zeroizing;
use std::path::Path;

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

    fn load_or_generate_in_state_directory(
        instance_id: &str,
        legacy_path: &Path,
        state_root: &Path,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if instance_id.is_empty()
            || instance_id.len() > 64
            || !instance_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("Invalid node state instance id".into());
        }

        if !state_root.is_absolute() {
            return Err("Node state directory must be absolute".into());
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
                        (SigningKey::generate(&mut OsRng), false)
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
fn ensure_state_root(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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

fn read_signing_key(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    // Includes handle-based owner/DACL or Unix mode verification and no-follow
    // opening. Legacy sources must also be in a verified private directory.
    let file = crate::owner_file_access::open_regular(path, true)
        .map_err(|error| format!("Unsafe or unreadable node identity at {path:?}: {error}; do not delete the key"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(33));
    file.take(33).read_to_end(&mut bytes)?;
    if bytes.len() != 32 {
        return Err(format!("Invalid node identity length at {path:?} (expected 32 bytes); do not replace the key").into());
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&key_bytes))
}

fn persist_new_key(path: &Path, signing_key: &SigningKey) -> Result<(), &'static str> {
    let bytes = Zeroizing::new(signing_key.to_bytes());
    // File contents are flushed before no-clobber publication. Linux also
    // flushes the containing directory; Windows power-loss durability is open.
    crate::owner_file_access::publish_new_private(path, &bytes[..])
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

        let first = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
            .expect("generate identity");
        let second = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
            .expect("reload identity");

        assert_eq!(first.signing_key.to_bytes(), second.signing_key.to_bytes());
        assert_eq!(
            fs::metadata(temp.0.path().join("node-9001").join("identity.ed25519"))
                .expect("identity file exists")
                .len(),
            32
        );
    }

    #[test]
    fn legacy_identity_is_migrated_without_changing_key_or_deleting_source() {
        let temp = TestDirectory::new();
        let legacy = temp.0.path().join("node_9001.key");
        let expected = [0x5a; 32];
        crate::owner_file_access::publish_new_private(&legacy, &expected).expect("write protected legacy identity");

        let migrated = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path())
            .expect("migrate legacy identity");

        assert_eq!(migrated.signing_key.to_bytes(), expected);
        assert_eq!(fs::read(&legacy).expect("legacy key remains"), expected);
        assert_eq!(
            fs::read(temp.0.path().join("node-9001").join("identity.ed25519"))
                .expect("migrated key exists"),
            expected
        );
    }

    #[test]
    fn rejects_invalid_instance_id_before_creating_node_directory() {
        let temp = TestDirectory::new();
        let legacy = temp.0.path().join("legacy.key");

        let result = NodeIdentity::load_or_generate_in_state_directory("../escape", &legacy, temp.0.path());

        assert!(result.is_err());
        assert!(!temp.0.path().join("node-../escape").exists());
        assert_eq!(fs::read_dir(temp.0.path()).expect("read state root").count(), 0);
    }

    #[test]
    fn refuses_corrupt_identity_without_regeneration() {
        let temp = TestDirectory::new();
        let state = temp.0.path().join("node-9001");
        crate::owner_file_access::init_private_directory(&state).unwrap();
        let path = state.join("identity.ed25519");
        crate::owner_file_access::publish_new_private(&path, b"incomplete").unwrap();
        let legacy = temp.0.path().join("legacy.key");
        assert!(NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, temp.0.path()).is_err());
        assert_eq!(fs::read(path).unwrap(), b"incomplete");
        assert!(!legacy.exists());
    }

    #[test]
    fn publication_never_replaces_existing_identity() {
        let temp = TestDirectory::new();
        let path = temp.0.path().join("identity.ed25519");
        let first = SigningKey::generate(&mut OsRng);
        let second = SigningKey::generate(&mut OsRng);
        persist_new_key(&path, &first).unwrap();
        assert!(persist_new_key(&path, &second).is_err());
        assert_eq!(read_signing_key(&path).unwrap().to_bytes(), first.to_bytes());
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
            "9001", &temp.0.path().join("legacy.key"), temp.0.path()).is_err());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        assert_eq!(fs::read(&path).unwrap(), [5;32]);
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
