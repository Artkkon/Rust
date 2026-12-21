//! Disposable synthetic inputs for two independent CLI processes.
//! No operator-supplied path, no real node state and no listener.
use super::{save_reference, Error, NodeIdentity, SealedWorkload, WorkloadNamespace};
use crate::owner_file_access::{init_private_directory, publish_new_private};
use std::{
    ffi::OsString,
    io::{Read, Write},
};
use zeroize::Zeroizing;

const USAGE: &str = "demo-quic-fixture host|client <port>";

fn prepare(host: bool, instance: &str) -> Result<(tempfile::TempDir, libp2p::PeerId), Error> {
    let port: u16 = instance.parse().map_err(|_| USAGE)?;
    if port < 1024 || port.to_string() != instance {
        return Err(USAGE.into());
    }
    let tmp = tempfile::Builder::new().prefix("dh-quic-").tempdir()?;
    let root = tmp.path().join("lab");
    init_private_directory(&root)?;
    #[cfg(windows)]
    let state = root.join("DecentralHost").join("node-state");
    #[cfg(target_os = "linux")]
    let state = root.join("decentralhost").join("node");
    let identity =
        NodeIdentity::load_or_generate_in_state_directory(instance, &root.join("unused"), &state)?;
    let peer = identity.to_libp2p_keypair()?.public().to_peer_id();
    if host {
        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        let w = SealedWorkload::seal_for_tenant(&key, b"synthetic-quic", &vec![7u8; 65536], 256)?;
        let file = root.join(SealedWorkload::stored_path(
            &w.blind_slot_id,
            WorkloadNamespace::Demo,
        )?);
        init_private_directory(&root.join("vault_slots"))?;
        init_private_directory(&root.join("vault_slots/demo"))?;
        save_reference(&root.join("approved.pin"), &w)?;
        publish_new_private(&file, &serde_json::to_vec(&w)?)?;
    }
    Ok((tmp, peer))
}

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let host = match args.next().as_deref().and_then(|v| v.to_str()) {
        Some("host") => true,
        Some("client") => false,
        _ => return Err(USAGE.into()),
    };
    let instance = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let (tmp, peer) = prepare(host, instance.to_str().ok_or(USAGE)?)?;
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
            assert!(prepare(false, value).is_err());
        }
    }
    #[test]
    fn two_disposable_instances_share_only_the_sender_reference() {
        let (h, host) = prepare(true, "49325").unwrap();
        let (c, client) = prepare(false, "49325").unwrap();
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
