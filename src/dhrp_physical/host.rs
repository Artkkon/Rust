//! Explicit two-target experiment, compiled only into the node test binary.
//! Each listener accepts just one pinned source and one pinned Noise peer.
#[path = "common.rs"]
mod common;
use crate::{
    demo_payload_transport::{self as transport, bounded, Listener, EXCHANGE},
    replica_fetch_server, replica_journal,
    replica_lab::{self, MultiTicket},
    replica_lab_node,
    replica_server::{self, Policy},
};
use common::{Result, Run};
use libp2p::identity::Keypair;
use std::{io, time::Duration};

fn snapshot(policy: &Policy, ticket: &MultiTicket) -> Result<Vec<u8>> {
    let a = policy.approval;
    let head = replica_journal::load(
        &policy.root,
        &policy.genesis,
        &policy.membership,
        &a.operation_hash,
    )?;
    if head.sequence() != 1 || head.hash() != &a.operation_hash {
        return Err("unexpected journal head");
    }
    // Local verification under the original ticket, never a remote export.
    let bytes = replica_journal::repair_snapshot(&policy.root, ticket)?;
    a.check_record(&bytes)
        .map_err(|_| "journal DHDR mismatch")?;
    Ok(bytes)
}

async fn upload(listener: Listener, key: &Keypair, policy: Policy) -> io::Result<()> {
    let conn = bounded(
        Duration::from_secs(300),
        listener.accept(policy.approval.sender),
    )
    .await?;
    bounded(
        EXCHANGE,
        conn.exchange_replica(|mut stream, remote, local| async move {
            replica_server::serve(&mut stream, policy, remote, local, key, replica_lab::clock).await
        }),
    )
    .await
}

async fn run() -> Result<()> {
    let second = match common::setting("DH_DHRP_SLOT")?.as_str() {
        "1" => false,
        "2" => true,
        _ => return Err("expected slot 1 or 2"),
    };
    let bind = common::ip("DH_DHRP_BIND")?;
    let source = common::ip("DH_DHRP_SOURCE")?;
    if bind == source && !bind.is_loopback() {
        return Err("private receiver and source must differ");
    }
    let port = common::port("DH_DHRP_PORT")?;
    let dir = Run::create(if second { "host2" } else { "host1" })?;
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
    let listen = || Listener::bind_at(&key, port, bind, source);
    let initial = listen().await.map_err(|_| "initial listener failed")?;
    dir.publish("ready.peer", local.to_string())?;
    // Only the operator's separate approval releases the already-bound listener.
    let pin = transport::hex_field::<32>(&dir.input("approve.pin").await?)?;
    let roster_pin = transport::hex_field::<32>(&dir.input("roster.pin").await?)?;
    let ticket = MultiTicket::parse(&dir.input("ticket").await?, &pin)?;
    let (membership, _) = ticket.verified()?;
    if ticket.fields().membership_hash != roster_pin || membership.members().len() != 2 {
        return Err("two-member roster pin mismatch");
    }
    let journal = dir.0.join("journal");
    // Require a separate pinned client before creating the second journal.
    let alternate = if second {
        let client = common::peer(&dir.input("fetch.peer").await?)?;
        if client == ticket.fields().approval.sender
            || membership.members().iter().any(|m| m.peer == client)
        {
            return Err("fetch needs a fresh client identity");
        }
        let fetch = replica_lab_node::prepare_multi_fetch(
            journal.clone(),
            &ticket,
            &pin,
            &roster_pin,
            local,
            client,
        )?;
        Some((client, fetch))
    } else {
        None
    };
    let mut policy = replica_lab_node::prepare_multi_receive(journal, &ticket, local)?;
    let a = policy.approval;
    let hash = hex::encode(a.operation_hash);
    dir.publish("upload.ready", hex::encode(pin))?;
    upload(initial, &key, policy.clone())
        .await
        .map_err(|_| "initial DHRP upload failed")?;
    let stored = snapshot(&policy, &ticket)?;
    println!("LAB COMMIT sequence=1 DHDR verified");
    if let Some((client, fetch)) = alternate {
        // Use the committed head. A stale local pin, expired grant or arbitrary
        // connection error cannot stand in for rejection of a duplicate operation.
        policy.current = a.operation_hash;
        let replay = listen().await.map_err(|_| "replay listener failed")?;
        dir.publish("replay.ready", format!("replay-{hash}"))?;
        match upload(replay, &key, policy.clone()).await {
            Err(e)
                if e.kind() == io::ErrorKind::InvalidData
                    && e.to_string()
                        == "replica operation differs from approved next state or transfer" => {}
            _ => return Err("missing live operation replay rejection"),
        }
        if snapshot(&policy, &ticket)? != stored {
            return Err("replay changed committed ciphertext");
        }
        println!("LAB REPLAY rejected sequence=1 unchanged");
        let listener = listen().await.map_err(|_| "fetch listener failed")?;
        dir.publish("fetch.ready", format!("fetch-{hash}"))?;
        let conn = bounded(Duration::from_secs(300), listener.accept(client))
            .await
            .map_err(|_| "fetch peer failed")?;
        bounded(
            EXCHANGE,
            conn.exchange_replica_fetch(|mut stream, remote, local| async move {
                replica_fetch_server::serve(&mut stream, fetch, remote, local).await
            }),
        )
        .await
        .map_err(|_| "DHRF response failed")?;
        if snapshot(&policy, &ticket)? != stored {
            return Err("fetch changed committed ciphertext");
        }
        println!("LAB DHRF sent sequence=1 unchanged");
    }
    dir.publish("complete", hash)
}

#[tokio::test]
#[ignore = "manual three-process DHRP laboratory, see DecentralHost-Handoff.md"]
async fn receiver() -> Result<()> {
    common::limited(run()).await
}
