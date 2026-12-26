//! Persistent DHRP laboratory receiver identity. Reuse existing protected
//! node custody, never generate or fall back while opening a receiver.
use crate::identity::{self, NodeIdentity};
use libp2p::{identity::Keypair, PeerId};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

fn validate(instance: &str) -> Result<(), Error> {
    identity::validate_instance_id(instance)?;
    let suffix = instance
        .strip_prefix("dhrp-lab-")
        .ok_or("receiver requires a dedicated dhrp-lab- instance")?;
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("invalid laboratory identity suffix".into());
    }
    Ok(())
}

pub(super) fn take_pin(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<(String, PeerId), Error> {
    let instance = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing laboratory instance")?;
    validate(&instance)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-peer-id")) {
        return Err("persistent laboratory receiver requires --expect-peer-id".into());
    }
    let text = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing independent receiver PeerId")?;
    let peer: PeerId = text.parse()?;
    if peer.to_string() != text {
        return Err("noncanonical receiver PeerId".into());
    }
    Ok((instance, peer))
}

fn checked_key(identity: NodeIdentity, expected: &PeerId) -> Result<Keypair, Error> {
    let key = identity.to_libp2p_keypair()?;
    if &key.public().to_peer_id() != expected {
        return Err("persistent laboratory identity differs from trusted PeerId".into());
    }
    Ok(key)
}

fn load_at(root: &Path, instance: &str, expected: &PeerId) -> Result<Keypair, Error> {
    validate(instance)?;
    if !root.is_absolute() {
        return Err("laboratory state root must be absolute".into());
    }
    #[cfg(target_os = "linux")]
    {
        // Require an explicit existing systemd binding even if a private
        // raw legacy file happens to be present. The existing loader then
        // checks the service credential and any durable restore intent.
        let directory = root.join(format!("node-{instance}"));
        let pin = crate::identity_systemd::read_pin(instance, &directory)?;
        if &pin != expected {
            return Err("systemd binding differs from independent laboratory PeerId".into());
        }
    }
    let signing_key = crate::identity_backup::existing(root, instance)?;
    checked_key(NodeIdentity { signing_key }, expected)
}

pub(super) fn load(
    instance: &str,
    expected: &PeerId,
) -> Result<(Keypair, crate::process_lock::ProcessLock), Error> {
    let root = crate::host_offer_store::node_state_directory()?;
    let key = load_at(&root, instance, expected)?;
    let lock = crate::process_lock::ProcessLock::acquire(
        &root.join(format!("node-{instance}")).join("dhrp-lab.lock"),
    )?;
    Ok((key, lock))
}

pub(super) fn check(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let (instance, expected) = take_pin(&mut args)?;
    if args.next().is_some() {
        return Err("unexpected laboratory identity check argument".into());
    }
    let root = crate::host_offer_store::node_state_directory()?;
    load_at(&root, &instance, &expected)?;
    println!("Protected laboratory identity verified: {expected}");
    Ok(())
}

#[cfg(windows)]
fn init_at(root: &Path, instance: &str, legacy: &Path) -> Result<PeerId, Error> {
    validate(instance)?;
    if !root.is_absolute() {
        return Err("laboratory state root must be absolute".into());
    }
    let directory = root.join(format!("node-{instance}"));
    if identity::exists_checked(&directory)?
        || identity::exists_checked(legacy)?
        || crate::identity_restore_intent::read(root, instance)?.is_some()
    {
        return Err(
            "new laboratory identity requires an unused instance; preserve existing files".into(),
        );
    }
    identity::ensure_state_root(root)?;
    crate::owner_file_access::init_private_directory(&directory)?;
    let signing_key = ed25519_dalek::SigningKey::generate(&mut rand_crypto::rng());
    let peer = NodeIdentity {
        signing_key: signing_key.clone(),
    }
    .to_libp2p_keypair()?
    .public()
    .to_peer_id();
    identity::publish_dpapi(
        instance,
        &directory.join(identity::DPAPI_FILE),
        &signing_key,
    )?;
    load_at(root, instance, &peer)?;
    Ok(peer)
}

pub(super) fn init(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let instance = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing new laboratory instance")?;
    validate(&instance)?;
    if args.next().is_some() {
        return Err("unexpected laboratory identity init argument".into());
    }
    #[cfg(windows)]
    {
        let root = crate::host_offer_store::node_state_directory()?;
        let legacy = std::path::PathBuf::from(format!("node_{instance}.key"));
        let peer = init_at(&root, &instance, &legacy)?;
        println!("New DPAPI laboratory identity: {peer}");
        println!("Keep this PeerId as an independent pin. No listener started.");
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        Err("Linux: prepare-node-identity-systemd with a new dhrp-lab- instance, then bind with the reported PeerId; no raw identity generation".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn only_dedicated_canonical_instances_and_explicit_peer_pins() {
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        for name in [
            "9001",
            "../escape",
            "dhrp-lab-",
            "dhrp-lab-Test",
            "dhrp-lab-a_b",
        ] {
            let mut args = [
                name.to_owned(),
                "--expect-peer-id".to_owned(),
                peer.to_string(),
            ]
            .into_iter()
            .map(OsString::from);
            assert!(take_pin(&mut args).is_err());
        }
        let mut args = [OsString::from("dhrp-lab-test")].into_iter();
        assert!(take_pin(&mut args).is_err());
        let mut args = [
            "dhrp-lab-test".to_owned(),
            "--expect-peer-id".to_owned(),
            peer.to_string(),
        ]
        .into_iter()
        .map(OsString::from);
        assert_eq!(
            take_pin(&mut args).unwrap(),
            ("dhrp-lab-test".to_owned(), peer)
        );
    }

    #[test]
    fn missing_identity_and_wrong_peer_never_generate_replacement() {
        let root = crate::owner_file_access::private_test_dir();
        let signing_key = SigningKey::generate(&mut rand_crypto::rng());
        let peer = NodeIdentity {
            signing_key: signing_key.clone(),
        }
        .to_libp2p_keypair()
        .unwrap()
        .public()
        .to_peer_id();
        let wrong = Keypair::generate_ed25519().public().to_peer_id();
        assert!(checked_key(
            NodeIdentity {
                signing_key: signing_key.clone()
            },
            &wrong
        )
        .is_err());
        assert_eq!(
            checked_key(NodeIdentity { signing_key }, &peer)
                .unwrap()
                .public()
                .to_peer_id(),
            peer
        );
        assert!(load_at(root.path(), "dhrp-lab-test", &peer).is_err());
        assert!(!root.path().join("node-dhrp-lab-test").exists());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_identity_reopens_with_same_peer_and_no_overwrite() {
        let root = crate::owner_file_access::private_test_dir();
        let legacy = root.path().join("legacy.key");
        let instance = "dhrp-lab-test";
        let peer = init_at(root.path(), instance, &legacy).unwrap();
        let path = root
            .path()
            .join("node-dhrp-lab-test")
            .join(identity::DPAPI_FILE);
        let saved = std::fs::read(&path).unwrap();
        for _ in 0..2 {
            assert_eq!(
                load_at(root.path(), instance, &peer)
                    .unwrap()
                    .public()
                    .to_peer_id(),
                peer
            );
        }
        assert!(init_at(root.path(), instance, &legacy).is_err());
        assert!(load_at(
            root.path(),
            instance,
            &Keypair::generate_ed25519().public().to_peer_id()
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert!(!root
            .path()
            .join("node-dhrp-lab-test")
            .join("identity.ed25519")
            .exists());
        std::fs::remove_file(path).unwrap();
        assert!(load_at(root.path(), instance, &peer).is_err());
        assert!(init_at(root.path(), instance, &legacy).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn raw_key_and_missing_service_credential_are_not_fallbacks() {
        let root = crate::owner_file_access::private_test_dir();
        let directory = root.path().join("node-dhrp-lab-test");
        crate::owner_file_access::init_private_directory(&directory).unwrap();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let peer = NodeIdentity {
            signing_key: key.clone(),
        }
        .to_libp2p_keypair()
        .unwrap()
        .public()
        .to_peer_id();
        let raw = directory.join("identity.ed25519");
        let seed = zeroize::Zeroizing::new(key.to_bytes());
        crate::owner_file_access::publish_new_private(&raw, &seed[..]).unwrap();
        assert!(load_at(root.path(), "dhrp-lab-test", &peer).is_err());
        // Construct the existing canonical systemd pin only for this fixture.
        let mut pin = b"DHSI\x00\x01".to_vec();
        pin.push("dhrp-lab-test".len() as u8);
        pin.extend_from_slice(b"dhrp-lab-test");
        pin.extend_from_slice(peer.to_string().as_bytes());
        crate::owner_file_access::publish_new_private(
            &directory.join("identity.systemd-peer"),
            &pin,
        )
        .unwrap();
        assert!(load_at(
            root.path(),
            "dhrp-lab-test",
            &Keypair::generate_ed25519().public().to_peer_id()
        )
        .is_err());
        // A missing service credential in the explicit loader cannot fall back.
        assert!(
            crate::identity_systemd::load_if_bound("dhrp-lab-test", &directory, None, None)
                .is_err()
        );
        assert_eq!(std::fs::read(&raw).unwrap().as_slice(), &seed[..]);
    }
}
