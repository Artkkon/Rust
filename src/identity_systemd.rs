//! Service-managed Linux identity. systemd decrypts the credential;
//! the node consumes it and checks a durable local PeerId binding.
use crate::identity::{self, NodeIdentity};
use ed25519_dalek::SigningKey;
use libp2p::PeerId;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error + Send + Sync>;
const PIN: &str = "identity.systemd-peer";
pub(super) const PREPARED: &str = "identity.systemd.cred";
const MAGIC: &[u8] = b"DHSI\x00\x01";
const MAX_PIN: usize = 256;
pub(super) const USAGE: &str =
    "bind-node-identity-systemd <instance-id> --expect-peer-id <trusted-peer-id>";

pub(super) fn peer(key: &SigningKey) -> Result<PeerId, Error> {
    let identity = NodeIdentity {
        signing_key: key.clone(),
    };
    Ok(PeerId::from(identity.to_libp2p_keypair()?.public()))
}

fn credential(instance: &str, directory: Option<&Path>) -> Result<SigningKey, Error> {
    identity::validate_instance_id(instance)?;
    let dir = directory.ok_or("CREDENTIALS_DIRECTORY is absent; no raw identity fallback")?;
    let path = dir.join(format!("decentralhost-node-{instance}"));
    let file = crate::owner_file_linux::open_service_credential(&path)?;
    let mut seed = Zeroizing::new(Vec::with_capacity(33));
    file.take(33).read_to_end(&mut seed)?;
    if seed.len() != 32 {
        return Err("service credential must contain exactly 32 seed bytes".into());
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&bytes))
}

fn pin_bytes(instance: &str, expected: &PeerId) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(instance.len() as u8);
    out.extend_from_slice(instance.as_bytes());
    out.extend_from_slice(expected.to_string().as_bytes());
    out
}

pub(super) fn read_pin(instance: &str, directory: &Path) -> Result<PeerId, Error> {
    let file = crate::owner_file_access::open_regular(&directory.join(PIN), true)?;
    let mut bytes = Vec::new();
    file.take((MAX_PIN + 1) as u64).read_to_end(&mut bytes)?;
    let n = MAGIC.len();
    if bytes.len() > MAX_PIN
        || !bytes.starts_with(MAGIC)
        || bytes.get(n).copied() != Some(instance.len() as u8)
        || bytes.get(n + 1..n + 1 + instance.len()) != Some(instance.as_bytes())
    {
        return Err("invalid or cross-instance systemd identity pin".into());
    }
    let expected: PeerId = std::str::from_utf8(&bytes[n + 1 + instance.len()..])?.parse()?;
    if bytes != pin_bytes(instance, &expected) {
        return Err("noncanonical identity pin".into());
    }
    Ok(expected)
}

pub(super) fn load_if_bound(
    instance: &str,
    directory: &Path,
    backend: Option<&OsStr>,
    credentials: Option<&Path>,
) -> Result<Option<SigningKey>, Error> {
    identity::validate_instance_id(instance)?;
    let bound = identity::exists_checked(&directory.join(PIN))?;
    match backend {
        None => (),
        Some(value) if value == OsStr::new("systemd-credential") => (),
        _ => return Err("unsupported Linux DH_NODE_IDENTITY_BACKEND".into()),
    }
    let prepared = identity::exists_checked(&directory.join(PREPARED))?;
    if !bound && !prepared && backend.is_none() && credentials.is_none() {
        return Ok(None);
    }
    if !bound {
        return Err(
            "systemd identity is not bound; run bind-node-identity-systemd with a trusted PeerId"
                .into(),
        );
    }
    let expected = read_pin(instance, directory)?;
    let key = credential(instance, credentials)?;
    if peer(&key)? != expected {
        return Err("service credential PeerId does not match local pin".into());
    }
    Ok(Some(key))
}

fn bind(
    root: &Path,
    instance: &str,
    credentials: Option<&Path>,
    legacy: &Path,
    expected: &PeerId,
) -> Result<(), Error> {
    identity::validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("node state root must be absolute".into());
    }
    let directory = root.join(format!("node-{instance}"));
    let key = credential(instance, credentials)?;
    if let Some(intent) = crate::identity_restore_intent::read(root, instance)? {
        if &intent.expected != expected {
            return Err("systemd binding conflicts with durable restore PeerId".into());
        }
        if !identity::exists_checked(&directory.join(PREPARED))? {
            return Err("restore credential has not yet been prepared".into());
        }
    }
    if &peer(&key)? != expected {
        return Err("credential does not match independently trusted PeerId".into());
    }
    if identity::exists_checked(&directory.join(PIN))? {
        if &read_pin(instance, &directory)? != expected {
            return Err("existing identity binding differs".into());
        }
        return Ok(());
    }
    let raw = directory.join("identity.ed25519");
    for path in [raw.as_path(), legacy] {
        if identity::exists_checked(path)? && &peer(&identity::read_signing_key(path)?)? != expected
        {
            return Err("existing raw identity conflicts with expected PeerId".into());
        }
    }
    identity::ensure_state_root(root)?;
    if !identity::exists_checked(&directory)? {
        crate::owner_file_access::init_private_directory(&directory)?;
    }
    crate::owner_file_access::publish_new_private(
        &directory.join(PIN),
        &pin_bytes(instance, expected),
    )?;
    if &read_pin(instance, &directory)? != expected {
        return Err("published identity binding did not verify".into());
    }
    Ok(())
}

pub(super) fn run_bind(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let instance = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or(USAGE)?;
    identity::validate_instance_id(&instance)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-peer-id")) {
        return Err(USAGE.into());
    }
    let expected: PeerId = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or(USAGE)?
        .parse()?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let root = crate::host_offer_store::node_state_directory()?;
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY");
    let legacy = std::path::PathBuf::from(format!("node_{instance}.key"));
    bind(
        &root,
        &instance,
        credentials.as_deref().map(Path::new),
        &legacy,
        &expected,
    )?;
    println!("Systemd credential bound to PeerId {expected}; raw originals preserved.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn fixture(directory: &Path, instance: &str, key: &SigningKey) -> std::path::PathBuf {
        let path = directory.join(format!("decentralhost-node-{instance}"));
        let seed = Zeroizing::new(key.to_bytes());
        crate::owner_file_access::publish_new_private(&path, &seed[..]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        path
    }

    #[test]
    fn binding_is_pinned_and_missing_credentials_never_fall_back() {
        let root = crate::owner_file_access::private_test_dir();
        let credentials = crate::owner_file_access::private_test_dir();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let expected = peer(&key).unwrap();
        let wrong = peer(&SigningKey::generate(&mut rand_crypto::rng())).unwrap();
        let path = fixture(credentials.path(), "9001", &key);
        let directory = root.path().join("node-9001");
        let legacy = root.path().join("legacy.key");
        assert!(bind(
            root.path(),
            "9001",
            Some(credentials.path()),
            &legacy,
            &wrong
        )
        .is_err());
        assert!(!directory.exists());
        bind(
            root.path(),
            "9001",
            Some(credentials.path()),
            &legacy,
            &expected,
        )
        .unwrap();
        bind(
            root.path(),
            "9001",
            Some(credentials.path()),
            &legacy,
            &expected,
        )
        .unwrap();
        let loaded = load_if_bound("9001", &directory, None, Some(credentials.path()))
            .unwrap()
            .unwrap();
        assert_eq!(peer(&loaded).unwrap(), expected);
        let seed = Zeroizing::new(key.to_bytes());
        crate::owner_file_access::publish_new_private(
            &directory.join("identity.ed25519"),
            &seed[..],
        )
        .unwrap();
        assert!(load_if_bound("9001", &directory, None, None).is_err());
        fs::remove_file(path).unwrap();
        fixture(
            credentials.path(),
            "9001",
            &SigningKey::generate(&mut rand_crypto::rng()),
        );
        assert!(load_if_bound("9001", &directory, None, Some(credentials.path())).is_err());
        assert!(directory.join("identity.ed25519").exists());
    }

    #[test]
    fn rejects_writable_linked_and_unbound_credentials() {
        let root = crate::owner_file_access::private_test_dir();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let path = fixture(root.path(), "9001", &key);
        assert!(load_if_bound(
            "9001",
            root.path(),
            Some(OsStr::new("systemd-credential")),
            None
        )
        .is_err());
        assert!(load_if_bound("9001", root.path(), None, None)
            .unwrap()
            .is_none());
        assert!(credential("9001", Some(root.path())).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(credential("9001", Some(root.path())).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::hard_link(&path, root.path().join("alias")).unwrap();
        assert!(credential("9001", Some(root.path())).is_err());
        fs::remove_file(root.path().join("alias")).unwrap();
        fs::rename(&path, root.path().join("target")).unwrap();
        std::os::unix::fs::symlink(root.path().join("target"), &path).unwrap();
        assert!(credential("9001", Some(root.path())).is_err());
    }
}
