//! Durable, local restore intent. Published before any destination
//! directory is created and retained as an identity pin after recovery.
//! Offline operations only: same-account races, deletion/rollback of all
//! metadata and physical power-loss durability are not covered.
use crate::identity::{self, NodeIdentity};
use ed25519_dalek::SigningKey;
use libp2p::PeerId;
use std::io::Read;
use std::path::{Path, PathBuf};

type Error = Box<dyn std::error::Error + Send + Sync>;
const MAGIC: &[u8; 6] = b"DHNR\x00\x01";
const MAX: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Dpapi = 1,
    SystemHost = 2,
    SystemTpm = 3,
    UserHost = 4,
    UserTpm = 5,
}

impl Mode {
    fn parse(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Dpapi),
            2 => Ok(Self::SystemHost),
            3 => Ok(Self::SystemTpm),
            4 => Ok(Self::UserHost),
            5 => Ok(Self::UserTpm),
            _ => Err("unknown restore protection mode".into()),
        }
    }

    fn local(self) -> bool {
        #[cfg(windows)]
        {
            self == Self::Dpapi
        }
        #[cfg(target_os = "linux")]
        {
            self != Self::Dpapi
        }
    }
}

pub(super) struct Intent {
    pub(super) expected: PeerId,
    mode: Mode,
    backup_hash: [u8; 32],
}

fn path(root: &Path, instance: &str) -> Result<PathBuf, Error> {
    identity::validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("restore root must be absolute".into());
    }
    Ok(root.join(format!("restore-node-{instance}.dhnr")))
}

fn encode(instance: &str, intent: &Intent) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(intent.mode as u8);
    bytes.extend_from_slice(&intent.backup_hash);
    bytes.push(instance.len() as u8);
    bytes.extend_from_slice(instance.as_bytes());
    bytes.extend_from_slice(intent.expected.to_string().as_bytes());
    bytes
}

pub(super) fn read(root: &Path, instance: &str) -> Result<Option<Intent>, Error> {
    let path = path(root, instance)?;
    if !identity::exists_checked(&path)? {
        return Ok(None);
    }
    let file = crate::owner_file_access::open_regular(&path, true)?;
    let mut bytes = Vec::new();
    file.take((MAX + 1) as u64).read_to_end(&mut bytes)?;
    let start = 40;
    let end = start + instance.len();
    if bytes.len() <= end
        || bytes.len() > MAX
        || !bytes.starts_with(MAGIC)
        || bytes.get(39).copied() != Some(instance.len() as u8)
        || bytes.get(start..end) != Some(instance.as_bytes())
    {
        return Err("invalid or cross-instance node restore intent".into());
    }
    let mode = Mode::parse(bytes[6])?;
    if !mode.local() {
        return Err("restore intent belongs to another OS".into());
    }
    let backup_hash = bytes[7..39]
        .try_into()
        .map_err(|_| "invalid restore hash")?;
    let expected = std::str::from_utf8(&bytes[end..])?.parse()?;
    let intent = Intent {
        expected,
        mode,
        backup_hash,
    };
    if encode(instance, &intent) != bytes {
        return Err("noncanonical restore intent".into());
    }
    Ok(Some(intent))
}

/// Either publish the first intent, or verify exact retry context.
/// No creation of a node directory occurs here.
pub(super) fn reserve(
    root: &Path,
    instance: &str,
    record: &[u8],
    expected: &PeerId,
    mode: Mode,
    legacy: &Path,
) -> Result<(), Error> {
    let destination = path(root, instance)?;
    if !mode.local() {
        return Err("restore protection mode is not supported on this OS".into());
    }
    if identity::exists_checked(legacy)? {
        return Err("legacy key exists; restore refused".into());
    }
    let wanted = Intent {
        expected: expected.clone(),
        mode,
        backup_hash: *blake3::hash(record).as_bytes(),
    };
    if let Some(old) = read(root, instance)? {
        if encode(instance, &old) != encode(instance, &wanted) {
            return Err(
                "restore retry requires original backup, trusted PeerId and protection mode".into(),
            );
        }
        return Ok(());
    }
    if identity::exists_checked(&root.join(format!("node-{instance}")))? {
        return Err("restore requires an unused destination instance".into());
    }
    identity::ensure_state_root(root)?;
    crate::owner_file_access::publish_new_private(&destination, &encode(instance, &wanted))?;
    let actual = read(root, instance)?.ok_or("restore intent missing after publication")?;
    if encode(instance, &actual) != encode(instance, &wanted) {
        return Err("restore intent verification failed".into());
    }
    Ok(())
}

pub(super) fn verify_key(key: &SigningKey, expected: &PeerId) -> Result<(), Error> {
    let identity = NodeIdentity {
        signing_key: key.clone(),
    };
    if &PeerId::from(identity.to_libp2p_keypair()?.public()) != expected {
        return Err("restored key conflicts with durable expected PeerId".into());
    }
    Ok(())
}

/// Startup with an intent must use only the protected backend. Never call
/// a load-or-generate function here, even when the node directory is absent.
pub(super) fn load(root: &Path, instance: &str, intent: &Intent) -> Result<SigningKey, Error> {
    let directory = root.join(format!("node-{instance}"));
    #[cfg(windows)]
    let key = identity::read_dpapi(instance, &directory.join(identity::DPAPI_FILE))?;
    #[cfg(target_os = "linux")]
    let key = {
        let backend = std::env::var_os("DH_NODE_IDENTITY_BACKEND");
        let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
        crate::identity_systemd::load_if_bound(
            instance,
            &directory,
            backend.as_deref(),
            creds.as_deref().map(Path::new),
        )?
        .ok_or("restored node requires bound systemd credential; no raw fallback")?
    };
    verify_key(&key, &intent.expected)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode() -> Mode {
        #[cfg(windows)]
        {
            Mode::Dpapi
        }
        #[cfg(target_os = "linux")]
        {
            Mode::SystemHost
        }
    }
    fn peer() -> PeerId {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        PeerId::from(
            NodeIdentity { signing_key: key }
                .to_libp2p_keypair()
                .unwrap()
                .public(),
        )
    }

    #[test]
    fn intent_precedes_directory_and_blocks_missing_key_startup() {
        let root = crate::owner_file_access::private_test_dir();
        let legacy = root.path().join("legacy.key");
        let expected = peer();
        reserve(root.path(), "9001", b"backup", &expected, mode(), &legacy).unwrap();
        let intent = read(root.path(), "9001").unwrap().unwrap();
        assert_eq!(intent.expected, expected);
        assert!(load(root.path(), "9001", &intent).is_err());
        assert!(!root.path().join("node-9001").exists());
        reserve(root.path(), "9001", b"backup", &expected, mode(), &legacy).unwrap();
        assert!(reserve(root.path(), "9001", b"other", &expected, mode(), &legacy).is_err());
        assert!(reserve(root.path(), "9001", b"backup", &peer(), mode(), &legacy).is_err());
        let directory = root.path().join("node-9001");
        crate::owner_file_access::init_private_directory(&directory).unwrap();
        crate::owner_file_access::publish_new_private(
            &directory.join("identity.ed25519"),
            &[9; 32],
        )
        .unwrap();
        assert!(load(root.path(), "9001", &intent).is_err());
    }

    #[test]
    fn corrupt_or_copied_intent_is_not_treated_as_absent() {
        let root = crate::owner_file_access::private_test_dir();
        let expected = peer();
        let legacy = root.path().join("legacy.key");
        reserve(root.path(), "9001", b"backup", &expected, mode(), &legacy).unwrap();
        let bytes = std::fs::read(path(root.path(), "9001").unwrap()).unwrap();
        crate::owner_file_access::publish_new_private(&path(root.path(), "9002").unwrap(), &bytes)
            .unwrap();
        assert!(read(root.path(), "9002").is_err());
        crate::owner_file_access::publish_new_private(
            &path(root.path(), "9003").unwrap(),
            b"broken",
        )
        .unwrap();
        assert!(read(root.path(), "9003").is_err());
        assert!(read(root.path(), "9004").unwrap().is_none());
    }
}
