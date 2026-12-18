//! Test-only signed result after one CLI decision. No retries or deployment.
use super::super::{cli, publish_new_private, Ticket};
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::identity::PublicKey;
use std::path::Path;

mod stage;
mod status;

const PROTOCOL: &str = "/decentralhost/lab/local-review/2.0.0";
const DOMAIN: &[u8] = b"DecentralHost/LocalReview/decision/v1\0";
const SIZE: usize = 65;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Accepted = 1,
    Rejected = 2,
}

fn transcript(client: PeerId, target: &str, ticket: &[u8; LEN], decision: Decision) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.push(decision as u8);
    m.extend(Sha256::digest(client.to_bytes()));
    m.extend(Sha256::digest(target.as_bytes()));
    m.extend(Sha256::digest(ticket));
    m
}

fn sign(
    host: &Keypair,
    client: PeerId,
    target: &str,
    ticket: &[u8; LEN],
    decision: Decision,
) -> io::Result<[u8; SIZE]> {
    let sig = host
        .sign(&transcript(client, target, ticket, decision))
        .map_err(io::Error::other)?;
    let mut result = [0; SIZE];
    result[0] = decision as u8;
    result[1..].copy_from_slice(&sig);
    Ok(result)
}

async fn verify(
    s: &mut (impl AsyncRead + Unpin),
    host: PeerId,
    client: PeerId,
    target: &str,
    ticket: &[u8; LEN],
) -> io::Result<Decision> {
    let mut frame = [0; SIZE];
    s.read_exact(&mut frame).await?;
    expect_eof(s).await?;
    let decision = match frame[0] {
        1 => Decision::Accepted,
        2 => Decision::Rejected,
        _ => return Err(invalid("unknown decision code")),
    };
    let public = PublicKey::try_decode_protobuf(host.as_ref().digest())
        .map_err(|_| invalid("expected inline receiver"))?;
    if public.to_peer_id() != host {
        return Err(invalid("wrong result signer"));
    }
    let raw = public
        .try_into_ed25519()
        .map_err(|_| invalid("expected Ed25519 receiver"))?
        .to_bytes();
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| invalid("invalid result key"))?;
    if key.is_weak() {
        return Err(invalid("weak result key"));
    }
    let sig =
        Signature::from_slice(&frame[1..]).map_err(|_| invalid("invalid result signature"))?;
    key.verify_strict(&transcript(client, target, ticket, decision), &sig)
        .map_err(|_| invalid("unverified decision"))?;
    Ok(decision)
}

// Synthetic CLI oracle. A launch failure, ambiguous recording error or
// unexpected output must never be converted into a signed rejection.
fn decide(root: &Path, peer: &str, nonce: &str, ticket: &[u8; LEN]) -> io::Result<Decision> {
    let marker = root.join(format!("{}-{}.dhlc-used", hex::encode([7; 32]), nonce));
    publish_new_private(&root.join("received.dhlc"), ticket).map_err(invalid)?;
    let out = cli(root, peer, "offers.json")
        .args([
            "--challenge",
            "request.json",
            "--consume-local",
            "received.dhlc",
            "--consent-store",
        ])
        .arg(root)
        .output()?;
    if out.status.success()
        && out.stderr.is_empty()
        && out.stdout.trim_ascii()
            == b"Local review consumed once. No deployment, payment or execution."
        && std::fs::read(&marker)? == Ticket::decode(ticket).map_err(invalid)?.grant.digest
    {
        return Ok(Decision::Accepted);
    }
    if out.status.code() == Some(1)
        && out.stdout.is_empty()
        && out.stderr.trim_ascii() == b"invalid device confirmation"
        && !marker.try_exists()?
    {
        return Ok(Decision::Rejected);
    }
    Err(invalid("inconclusive local decision"))
}

fn scenario() -> String {
    let name = std::env::var("DH_RESULT_CASE").unwrap();
    assert!(matches!(
        name.as_str(),
        "accept"
            | "reject"
            | "lost"
            | "status-accept"
            | "status-reject"
            | "stage"
            | "stage-corrupt"
    ));
    name
}

#[tokio::test]
#[ignore = "manual M2-RESULT owner with private address and explicit case"]
async fn result_owner() {
    let case = scenario();
    let dir = private_test_dir();
    package(dir.path());
    let owner = Keypair::generate_ed25519();
    let authority = signer();
    publish(
        "client.txt",
        &format!(
            "{} {}",
            owner.public().to_peer_id(),
            hex::encode(authority.public_key())
        ),
    );
    let host: PeerId = receive("peer.txt").parse().unwrap();
    if case.starts_with("stage") {
        let ok = stage::send(dir.path(), &owner, host, case == "stage-corrupt")
            .await
            .unwrap();
        assert_eq!(ok, case == "stage");
        if !ok {
            println!("PASS stage refused, no review");
            return;
        }
        println!("PASS stage digests confirmed");
    }
    let corrupt = matches!(case.as_str(), "reject" | "status-reject");
    let result = bounded(EXCHANGE, async {
        dial_at(&owner, ip("DH_DIRECT_HOST"), port(), host)
            .await?
            .exchange_protocol(PROTOCOL, |mut s, remote, local| async move {
                let target = read_request(&mut s).await?;
                let copy = target.clone();
                let mut ticket = tokio::task::spawn_blocking(move || {
                    approve(dir.path(), &remote.to_string(), &authority, &copy)
                })
                .await
                .map_err(io::Error::other)?;
                if corrupt {
                    ticket[LEN - 1] ^= 1;
                }
                s.write_all(&ticket).await?;
                s.close().await?;
                println!("ticket sent once");
                let outcome = match verify(&mut s, remote, local, &target, &ticket).await {
                    Ok(decision) => Some(decision),
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => None,
                    Err(e) => return Err(e),
                };
                Ok((outcome, target, ticket))
            })
            .await
    })
    .await;
    match result {
        Ok((Some(decision), _, _)) => {
            println!("VERIFIED {decision:?}");
            assert!(matches!(
                (case.as_str(), decision),
                ("accept" | "stage", Decision::Accepted) | ("reject", Decision::Rejected)
            ));
        }
        Ok((None, target, ticket)) => {
            println!("UNKNOWN no ticket retry (incomplete result)");
            if case == "lost" {
                return;
            }
            assert!(case.starts_with("status-"));
            let decision = status::fetch(&owner, host, &target, &ticket)
                .await
                .expect("UNKNOWN status unavailable");
            println!("RECOVERED {decision:?}");
            assert_eq!(
                decision,
                if corrupt {
                    Decision::Rejected
                } else {
                    Decision::Accepted
                }
            );
        }
        Err(e) => panic!("UNKNOWN no retry ({e})"),
    }
}

#[tokio::test]
#[ignore = "manual M2-RESULT receiver with private addresses and explicit case"]
async fn result_receiver() {
    let case = scenario();
    let dir = private_test_dir();
    let host = Keypair::generate_ed25519();
    let peer = host.public().to_peer_id().to_string();
    let pins = receive("client.txt");
    let (client, authority) = pins.split_once(' ').unwrap();
    let expected: PeerId = client.parse().unwrap();
    let (dir, ready) = if case.starts_with("stage") {
        match stage::receive_package(dir, &host, expected).await.unwrap() {
            Some((dir, listener)) => {
                assert_eq!(case, "stage");
                (dir, Some(listener))
            }
            None => {
                assert_eq!(case, "stage-corrupt");
                println!("PASS no challenge issued");
                return;
            }
        }
    } else {
        package(dir.path());
        (dir, None)
    };
    let (target, nonce, _) = prepare(dir.path(), &host, fixed(authority).unwrap());
    let recover = case.starts_with("status-");
    let lost = case == "lost" || recover;
    let marker = dir
        .path()
        .join(format!("{}-{}.dhlc-used", hex::encode([7; 32]), nonce));
    let (decision, pending, _guard) = bounded(EXCHANGE, async {
        let listener = if let Some(listener) = ready {
            listener
        } else {
            let listener =
                Listener::bind_at(&host, port(), ip("DH_DIRECT_HOST"), ip("DH_DIRECT_CLIENT"))
                    .await?;
            publish("peer.txt", &peer);
            listener
        };
        listener
            .accept(expected)
            .await?
            .exchange_protocol(PROTOCOL, |mut s, remote, _| async move {
                let ticket = read_ticket(&mut s, &target).await?;
                // Keep the private fixture alive until the stream closes.
                let (decision, _dir) = tokio::task::spawn_blocking(move || {
                    let result = decide(dir.path(), &peer, &nonce, &ticket);
                    (result, dir)
                })
                .await
                .map_err(io::Error::other)?;
                let decision = decision?;
                println!(
                    "LOCAL {decision:?} marker={}",
                    u8::from(decision == Decision::Accepted)
                );
                let frame = sign(&host, remote, &target, &ticket, decision)?;
                let pending = if recover {
                    Some(status::Pending::bind(&host, remote, &target, &ticket, frame).await?)
                } else {
                    None
                };
                if !lost {
                    s.write_all(&frame).await?;
                } else {
                    println!("result withheld after decision");
                }
                s.close().await?;
                Ok((decision, pending, _dir))
            })
            .await
    })
    .await
    .unwrap();
    if let Some(server) = pending {
        let snapshot = || match std::fs::read(&marker) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => panic!("cannot inspect marker: {e}"),
        };
        let before = snapshot();
        assert_eq!(before.is_some(), decision == Decision::Accepted);
        server.serve().await.unwrap();
        assert_eq!(snapshot(), before);
        println!("PASS saved response only, marker unchanged");
    }
    assert_eq!(
        decision,
        if matches!(case.as_str(), "reject" | "status-reject") {
            Decision::Rejected
        } else {
            Decision::Accepted
        }
    );
}

#[tokio::test]
async fn decision_is_bound_to_both_peers_request_and_ticket() {
    use futures::io::Cursor;
    let host = Keypair::generate_ed25519();
    let pin = host.public().to_peer_id();
    let other = Keypair::generate_ed25519().public().to_peer_id();
    let client = Keypair::generate_ed25519().public().to_peer_id();
    let ticket = [1; LEN];
    for status in [Decision::Accepted, Decision::Rejected] {
        let frame = sign(&host, client, "request", &ticket, status).unwrap();
        assert_eq!(
            verify(&mut Cursor::new(frame), pin, client, "request", &ticket)
                .await
                .unwrap(),
            status
        );
        for (h, c, request, bytes) in [
            (other, client, "request", ticket),
            (pin, other, "request", ticket),
            (pin, client, "another", ticket),
            (pin, client, "request", [2; LEN]),
        ] {
            assert!(verify(&mut Cursor::new(frame), h, c, request, &bytes)
                .await
                .is_err());
        }
        let mut swapped = frame;
        swapped[0] ^= 3;
        let mut bad = frame;
        bad[64] ^= 1;
        let mut unknown = frame;
        unknown[0] = 0;
        for data in [
            swapped.to_vec(),
            bad.to_vec(),
            unknown.to_vec(),
            frame[..SIZE - 1].to_vec(),
            [&frame[..], &[0]].concat(),
            Sha256::digest(ticket).to_vec(),
            vec![],
        ] {
            assert!(
                verify(&mut Cursor::new(data), pin, client, "request", &ticket)
                    .await
                    .is_err()
            );
        }
    }
}

#[tokio::test]
async fn an_unfinished_response_never_confirms() {
    use crate::demo_payload_session::test_io::Duplex;
    let host = Keypair::generate_ed25519();
    let pin = host.public().to_peer_id();
    let client = PeerId::random();
    let frame = sign(&host, client, "request", &[1; LEN], Decision::Accepted).unwrap();
    let (a, b) = tokio::io::duplex(128);
    let mut b = Duplex(b);
    b.write_all(&frame).await.unwrap();
    let result = bounded(
        std::time::Duration::from_millis(100),
        verify(&mut Duplex(a), pin, client, "request", &[1; LEN]),
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
