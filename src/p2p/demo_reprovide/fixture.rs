//! Disposable synthetic inputs for two independent CLI processes.
//! No operator-supplied path, no real node state and no listener.
use super::{
    grant, literal_peer, save_reference, Error, NodeIdentity, Reference, SealedWorkload,
    WorkloadNamespace,
};
use crate::owner_file_access::{init_private_directory, publish_new_private};
use libp2p::PeerId;
use std::{
    ffi::OsString,
    io::{Read, Write},
};
use zeroize::Zeroizing;

const USAGE: &str = "demo-quic-fixture host|client <port> or demo-quic-fixture publisher <port> --client <peer> --workload <id-hex>";

pub(super) enum Role {
    Host,
    Client,
    Publisher { client: PeerId, workload: String },
}

pub(super) struct Prepared {
    pub(super) tmp: tempfile::TempDir,
    pub(super) peer: PeerId,
    pub(super) publisher: Option<String>,
}

pub(super) fn state_directory(root: &std::path::Path) -> std::path::PathBuf {
    #[cfg(windows)]
    let state = root.join("DecentralHost").join("node-state");
    #[cfg(target_os = "linux")]
    let state = root.join("decentralhost").join("node");
    state
}

pub(super) fn prepare(role: Role, instance: &str) -> Result<Prepared, Error> {
    let port: u16 = instance.parse().map_err(|_| USAGE)?;
    if port < 1024 || port.to_string() != instance {
        return Err(USAGE.into());
    }
    #[cfg(windows)]
    let tmp = {
        // The global temp tree can have untrusted writable ancestors.
        // Use the per-user base and keep the regular parent and owner checks.
        let base = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("absolute application data directory required")?;
        tempfile::Builder::new()
            .prefix("dh-quic-")
            .tempdir_in(base)?
    };
    #[cfg(target_os = "linux")]
    let tmp = {
        use std::os::unix::fs::PermissionsExt;
        // Never depend on the launching shell's umask. The whole chain is
        // audited before the private state directory can be created.
        tempfile::Builder::new()
            .prefix("dh-quic-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?
    };
    let root = tmp.path().join("lab");
    init_private_directory(&root)?;
    let state = state_directory(&root);
    let identity =
        NodeIdentity::load_or_generate_in_state_directory(instance, &root.join("unused"), &state)?;
    let peer = identity.to_libp2p_keypair()?.public().to_peer_id();
    let mut publisher = None;
    if !matches!(role, Role::Client) {
        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        let w = SealedWorkload::seal_for_tenant(&key, b"synthetic-quic", &vec![7u8; 65536], 256)?;
        let file = root.join(SealedWorkload::stored_path(
            &w.blind_slot_id,
            WorkloadNamespace::Demo,
        )?);
        init_private_directory(&root.join("vault_slots"))?;
        init_private_directory(&root.join("vault_slots/demo"))?;
        if let Role::Publisher { client, workload } = role {
            // The test sender authorizes its own synthetic input only. Never
            // expose a signing API for arbitrary files or use the node key.
            let signer = ed25519_dalek::SigningKey::generate(&mut rand_crypto::rng());
            let public = hex::encode(signer.verifying_key().to_bytes());
            let policy = grant::Policy::new(peer, client, &workload, &public)?;
            let signed = policy.issue(&Reference::from_workload(&w)?, &signer, grant::now()?)?;
            publish_new_private(&root.join("read.dhqr"), &signed)?;
            publisher = Some(public);
        } else {
            save_reference(&root.join("approved.pin"), &w)?;
        }
        publish_new_private(&file, &serde_json::to_vec(&w)?)?;
    }
    Ok(Prepared {
        tmp,
        peer,
        publisher,
    })
}

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let mut next = || args.next().and_then(|s| s.into_string().ok()).ok_or(USAGE);
    let name = next()?;
    let instance = next()?;
    let role = match name.as_str() {
        "host" => Role::Host,
        "client" => Role::Client,
        "publisher" => {
            if next()? != "--client" {
                return Err(USAGE.into());
            }
            let client = literal_peer(&next()?).map_err(|_| USAGE)?;
            if next()? != "--workload" {
                return Err(USAGE.into());
            }
            Role::Publisher {
                client,
                workload: next()?,
            }
        }
        _ => return Err(USAGE.into()),
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let Prepared {
        tmp,
        peer,
        publisher,
    } = prepare(role, &instance)?;
    if let Some(public) = publisher {
        println!("PUBLISHER {public}");
    }
    println!(
        "FIXTURE {} {}",
        peer,
        tmp.path()
            .join("lab")
            .to_str()
            .ok_or("non-UTF8 temporary path")?
    );
    std::io::stdout().flush()?;
    // The local coordinator holds stdin open until the real CLI exits.
    let _ = std::io::stdin().read(&mut [0u8; 1])?;
    tmp.close()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_instances_before_creating_state() {
        for value in ["0", "443", "123456", "01111", "../node"] {
            assert!(prepare(Role::Client, value).is_err());
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn temporary_parent_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let item = prepare(Role::Client, "49327").unwrap();
        assert_eq!(
            item.tmp.path().metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[test]
    fn publisher_signs_only_the_synthetic_copy_and_does_not_create_a_manual_pin() {
        let client = prepare(Role::Client, "49326").unwrap();
        let name = hex::encode([9; 32]);
        let host = prepare(
            Role::Publisher {
                client: client.peer,
                workload: name.clone(),
            },
            "49325",
        )
        .unwrap();
        let root = host.tmp.path().join("lab");
        assert!(!root.join("approved.pin").exists());
        assert!(!client.tmp.path().join("lab/approved.pin").exists());
        let policy = grant::Policy::new(
            host.peer,
            client.peer,
            &name,
            host.publisher.as_ref().unwrap(),
        )
        .unwrap();
        let auth = policy
            .read(&root.join("read.dhqr"), grant::now().unwrap())
            .unwrap();
        let r = &auth.reference;
        super::super::Snapshot::load(&root, &r.slot, r.digest, Some(r.discovery), client.peer)
            .unwrap();
    }
    #[test]
    fn two_disposable_instances_share_only_the_sender_reference() {
        let Prepared {
            tmp: h, peer: host, ..
        } = prepare(Role::Host, "49325").unwrap();
        let Prepared {
            tmp: c,
            peer: client,
            ..
        } = prepare(Role::Client, "49325").unwrap();
        assert_ne!(host, client);
        let root = h.path().join("lab");
        let pin = super::super::Reference::read(&root.join("approved.pin")).unwrap();
        let copy =
            super::super::Snapshot::load(&root, &pin.slot, pin.digest, Some(pin.discovery), client)
                .unwrap();
        assert!(pin.matches(&copy.workload));
        assert!(!c.path().join("lab/vault_slots").exists());
        h.close().unwrap();
        assert!(!root.exists());
    }
}
