use ed25519_dalek::SigningKey;
use libp2p::identity::{ed25519 as libp2p_ed25519, Keypair};
use rand::rngs::OsRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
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
        fs::create_dir_all(state_root)?;
        let state_root_metadata = fs::symlink_metadata(state_root)?;
        if state_root_metadata.file_type().is_symlink() || !state_root_metadata.is_dir() {
            return Err("Node state root must be a regular directory, not a symlink".into());
        }
        let state_root = fs::canonicalize(state_root)?;
        let state_dir = state_root.join(format!("node-{instance_id}"));
        match fs::create_dir(&state_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let state_dir_metadata = fs::symlink_metadata(&state_dir)?;
        if state_dir_metadata.file_type().is_symlink() || !state_dir_metadata.is_dir() {
            return Err("Node state directory must be a regular directory, not a symlink".into());
        }
        crate::host_offer_store::set_private_directory_permissions(&state_dir)?;
        let state_dir = fs::canonicalize(state_dir)?;
        let key_path = state_dir.join("identity.ed25519");

        match fs::symlink_metadata(&key_path) {
            Ok(_) => {
                let signing_key = read_signing_key(&key_path)?;
                println!("Загружен ключ идентичности узла из {:?}", key_path);
                Ok(Self { signing_key })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(legacy_path) {
                    Ok(_) => {
                        let signing_key = read_signing_key(legacy_path)?;
                        let signing_key = match persist_new_key(&key_path, &signing_key) {
                            Ok(()) => signing_key,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::AlreadyExists =>
                            {
                                let existing = read_signing_key(&key_path)?;
                                if existing.to_bytes() != signing_key.to_bytes() {
                                    return Err(
                                        "Conflicting node identity appeared during legacy migration"
                                            .into(),
                                    );
                                }
                                existing
                            }
                            Err(error) => return Err(error.into()),
                        };
                        crate::host_offer_store::sync_state_directory(&state_dir)
                            .map_err(std::io::Error::other)?;
                        eprintln!(
                            "[IDENTITY] Ключ перенесён в приватный каталог состояния: {:?}. Старый файл {:?} оставлен на месте; удалите его вручную после проверки резервной копии.",
                            key_path, legacy_path
                        );
                        Ok(Self { signing_key })
                    }
                    Err(legacy_error)
                        if legacy_error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        let mut csprng = OsRng;
                        let generated = SigningKey::generate(&mut csprng);
                        let signing_key = match persist_new_key(&key_path, &generated) {
                            Ok(()) => generated,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::AlreadyExists =>
                            {
                                read_signing_key(&key_path)?
                            }
                            Err(error) => return Err(error.into()),
                        };
                        crate::host_offer_store::sync_state_directory(&state_dir)
                            .map_err(std::io::Error::other)?;
                        println!("Создан ключ идентичности узла в {:?}", key_path);
                        Ok(Self { signing_key })
                    }
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn to_libp2p_keypair(&self) -> Result<Keypair, Box<dyn std::error::Error + Send + Sync>> {
        let mut keypair_bytes = self.signing_key.to_keypair_bytes();
        let kp = libp2p_ed25519::Keypair::try_from_bytes(&mut keypair_bytes)?;
        Ok(Keypair::from(kp))
    }
}

fn read_signing_key(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error + Send + Sync>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "Node identity must be a regular file, not a symlink: {:?}",
            path
        )
        .into());
    }
    if metadata.len() != 32 {
        return Err(format!("Invalid node identity length at {:?} (expected 32 bytes)", path).into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    let bytes = fs::read(path)?;
    let key_bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Invalid node identity length (expected 32 bytes)")?;
    Ok(SigningKey::from_bytes(&key_bytes))
}

fn persist_new_key(path: &Path, signing_key: &SigningKey) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    crate::host_offer_store::set_private_file_options(&mut options);
    let mut file = options.open(path)?;
    file.write_all(&signing_key.to_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after UNIX epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "decentralhost-identity-test-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create isolated test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn generated_identity_is_persisted_and_reused() {
        let temp = TestDirectory::new();
        let legacy = temp.0.join("legacy.key");

        let first = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, &temp.0)
            .expect("generate identity");
        let second = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, &temp.0)
            .expect("reload identity");

        assert_eq!(first.signing_key.to_bytes(), second.signing_key.to_bytes());
        assert_eq!(
            fs::metadata(temp.0.join("node-9001").join("identity.ed25519"))
                .expect("identity file exists")
                .len(),
            32
        );
    }

    #[test]
    fn legacy_identity_is_migrated_without_changing_key_or_deleting_source() {
        let temp = TestDirectory::new();
        let legacy = temp.0.join("node_9001.key");
        let expected = [0x5a; 32];
        fs::write(&legacy, expected).expect("write legacy identity");

        let migrated = NodeIdentity::load_or_generate_in_state_directory("9001", &legacy, &temp.0)
            .expect("migrate legacy identity");

        assert_eq!(migrated.signing_key.to_bytes(), expected);
        assert_eq!(fs::read(&legacy).expect("legacy key remains"), expected);
        assert_eq!(
            fs::read(temp.0.join("node-9001").join("identity.ed25519"))
                .expect("migrated key exists"),
            expected
        );
    }

    #[test]
    fn rejects_invalid_instance_id_before_creating_node_directory() {
        let temp = TestDirectory::new();
        let legacy = temp.0.join("legacy.key");

        let result = NodeIdentity::load_or_generate_in_state_directory("../escape", &legacy, &temp.0);

        assert!(result.is_err());
        assert!(!temp.0.join("node-../escape").exists());
        assert_eq!(fs::read_dir(&temp.0).expect("read state root").count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_node_directory_without_changing_target_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temp = TestDirectory::new();
        let target = temp.0.join("target");
        fs::create_dir(&target).expect("create symlink target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
            .expect("set target permissions");
        symlink(&target, temp.0.join("node-9001")).expect("create node directory symlink");

        let result = NodeIdentity::load_or_generate_in_state_directory(
            "9001",
            &temp.0.join("legacy.key"),
            &temp.0,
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
