//! Owner-only entry point. User interaction and key derivation finish before dialing.
use crate::{
    demo_payload_auth::Operation,
    demo_payload_transport::{hex_field, transfer, Approval},
    tenant_identity::WorkloadId,
};
use libp2p::{identity::Keypair, PeerId};
use std::{
    ffi::OsString,
    io::{self, BufRead, Read},
    path::PathBuf,
};

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let descriptor = PathBuf::from(args.next().ok_or("missing descriptor")?);
    let mut next = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing DHPF owner argument")
    };
    let fingerprint = hex_field(&next()?)?;
    let port = next()?.parse().map_err(|_| "invalid DHPF port")?;
    let approval = Approval::parse(&mut args)?;
    let file = PathBuf::from(args.next().ok_or("missing private DHDR path")?);
    if args.next().is_some() || port == 0 {
        return Err("invalid DHPF transfer arguments");
    }
    let input = match approval.operation {
        Operation::Store => Some(crate::owner_data::read_private_bounded(
            &file,
            approval.len as usize,
        )?),
        Operation::Fetch => None,
    };
    let descriptor = crate::owner_vault::load_descriptor(&descriptor, &fingerprint)?;
    let signer = {
        let (phrase, passphrase) = crate::recovery_input()?;
        descriptor.derive_workload_authority(
            &phrase,
            &passphrase,
            WorkloadId::from_bytes(approval.workload),
            approval.epoch,
        )?
    };
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
    println!("DHPF client PeerId {local}");
    println!(
        "DHPF workload authority {}",
        hex::encode(signer.public_key())
    );
    eprintln!("Start the one-shot host and enter its independently verified PeerId:");
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(128)
        .read_line(&mut line)
        .map_err(|_| "cannot read host pin")?;
    if line.len() >= 128 {
        return Err("host pin too long");
    }
    let host: PeerId = line
        .trim()
        .parse()
        .map_err(|_| "invalid trusted host PeerId")?;
    let scope = approval.scope(local, host);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start DHPF owner runtime")?;
    let response = runtime
        .block_on(transfer(
            &key,
            port,
            scope,
            input.as_ref().map(|b| b.as_slice()),
            move |challenge| Ok(signer.sign_demo_payload(challenge)?.to_bytes()),
        ))
        .map_err(|e| {
            eprintln!("DHPF transfer: {e}");
            "DHPF transfer failed"
        })?;
    if let Some(record) = response {
        crate::owner_file_access::publish_new_private(&file, &record)?;
    }
    println!("DHPF transfer complete");
    Ok(())
}
