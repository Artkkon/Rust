//! Test-only one-shot transport. Only bootstrap pins use the exchange directory.
use super::{
    approve, check_ticket, fixed, package, prepare, private_test_dir, publish, receive, signer,
};
use crate::{
    demo_payload_session::{expect_eof, invalid},
    demo_payload_transport::{bounded, dial_at, parse_lan_ip, Listener, EXCHANGE},
    local_consent::LEN,
};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{identity::Keypair, PeerId};
use sha2::{Digest, Sha256};
use std::{io, net::Ipv4Addr};

mod result;

const PROTOCOL: &str = "/decentralhost/lab/local-review/1.0.0";
const MAX: usize = 1024;

fn ip(name: &str) -> Ipv4Addr {
    parse_lan_ip(&std::env::var(name).unwrap()).unwrap()
}
fn port() -> u16 {
    std::env::var("DH_DIRECT_PORT").unwrap().parse().unwrap()
}

async fn read_request(s: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut prefix = [0; 2];
    s.read_exact(&mut prefix).await?;
    let n = usize::from(u16::from_be_bytes(prefix));
    if !(1..=MAX).contains(&n) {
        return Err(invalid("invalid challenge length"));
    }
    let mut data = vec![0; n];
    s.read_exact(&mut data).await?;
    String::from_utf8(data).map_err(|_| invalid("invalid challenge encoding"))
}

async fn read_ticket<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    target: &str,
) -> io::Result<[u8; LEN]> {
    if !(1..=MAX).contains(&target.len()) {
        return Err(invalid("invalid challenge length"));
    }
    s.write_all(&(target.len() as u16).to_be_bytes()).await?;
    s.write_all(target.as_bytes()).await?;
    s.flush().await?;
    let mut ticket = [0; LEN];
    s.read_exact(&mut ticket).await?;
    expect_eof(s).await?;
    // Locked Yamux may report RST as EOF. Check the write half before any decision.
    // Same check as demo_payload_server::expect_request_end.
    s.write(&[]).await?;
    Ok(ticket)
}

async fn receive_ticket<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    target: &str,
) -> io::Result<[u8; LEN]> {
    let ticket = read_ticket(s, target).await?;
    // This acknowledges bytes only. The receiver checks the ticket separately.
    s.write_all(&Sha256::digest(ticket)).await?;
    s.close().await?;
    Ok(ticket)
}

async fn send_ticket<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    ticket: [u8; LEN],
) -> io::Result<()> {
    s.write_all(&ticket).await?;
    s.close().await?;
    let mut ack = [0; 32];
    s.read_exact(&mut ack).await?;
    expect_eof(s).await?;
    if ack != <[u8; 32]>::from(Sha256::digest(ticket)) {
        return Err(invalid("unexpected ticket digest"));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "manual M2-DIRECT owner with explicit private receiver IP"]
async fn direct_owner() {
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
    bounded(EXCHANGE, async {
        dial_at(&owner, ip("DH_DIRECT_HOST"), port(), host)
            .await?
            .exchange_protocol(PROTOCOL, |mut s, remote, _| async move {
                let target = read_request(&mut s).await?;
                let ticket = tokio::task::spawn_blocking(move || {
                    approve(dir.path(), &remote.to_string(), &authority, &target)
                })
                .await
                .map_err(io::Error::other)?;
                send_ticket(&mut s, ticket).await
            })
            .await
    })
    .await
    .unwrap();
    println!("PASS direct ticket digest confirmed");
}

#[tokio::test]
#[ignore = "manual M2-DIRECT receiver with explicit private bind and source IP"]
async fn direct_receiver() {
    let dir = private_test_dir();
    package(dir.path());
    let host = Keypair::generate_ed25519();
    let peer = host.public().to_peer_id().to_string();
    let pins = receive("client.txt");
    let (client, authority) = pins.split_once(' ').unwrap();
    let expected: PeerId = client.parse().unwrap();
    let (target, nonce, other) = prepare(dir.path(), &host, fixed(authority).unwrap());
    let ticket = bounded(EXCHANGE, async {
        let listener =
            Listener::bind_at(&host, port(), ip("DH_DIRECT_HOST"), ip("DH_DIRECT_CLIENT")).await?;
        publish("peer.txt", &peer);
        listener
            .accept(expected)
            .await?
            .exchange_protocol(PROTOCOL, |mut s, _, _| async move {
                receive_ticket(&mut s, &target).await
            })
            .await
    })
    .await
    .unwrap();
    println!("PASS direct ticket received");
    check_ticket(dir.path(), &peer, &other, &nonce, ticket.to_vec());
}

#[tokio::test]
async fn loopback_exchange() {
    let host = Keypair::generate_ed25519();
    let owner = Keypair::generate_ed25519();
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let server = async {
        listener
            .accept(owner.public().to_peer_id())
            .await?
            .exchange_protocol(PROTOCOL, |mut s, _, _| async move {
                receive_ticket(&mut s, "request").await
            })
            .await
    };
    let client = async {
        dial_at(
            &owner,
            Ipv4Addr::LOCALHOST,
            port,
            host.public().to_peer_id(),
        )
        .await?
        .exchange_protocol(PROTOCOL, |mut s, _, _| async move {
            assert_eq!(read_request(&mut s).await?, "request");
            send_ticket(&mut s, [42; LEN]).await
        })
        .await
    };
    let (a, b) = tokio::join!(bounded(EXCHANGE, server), bounded(EXCHANGE, client));
    assert_eq!(a.unwrap(), [42; LEN]);
    b.unwrap();
}

#[tokio::test]
async fn wrong_noise_client_never_gets_challenge() {
    let host = Keypair::generate_ed25519();
    let client = Keypair::generate_ed25519();
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let (server, _) = tokio::join!(
        bounded(EXCHANGE, listener.accept(PeerId::random())),
        bounded(
            EXCHANGE,
            dial_at(
                &client,
                Ipv4Addr::LOCALHOST,
                port,
                host.public().to_peer_id()
            )
        )
    );
    assert_eq!(
        server.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn wrong_noise_receiver_never_gets_ticket() {
    let host = Keypair::generate_ed25519();
    let client = Keypair::generate_ed25519();
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let (_, dial) = tokio::join!(
        bounded(EXCHANGE, listener.accept(client.public().to_peer_id())),
        bounded(
            EXCHANGE,
            dial_at(&client, Ipv4Addr::LOCALHOST, port, PeerId::random())
        )
    );
    assert_eq!(dial.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn invalid_frames_and_missing_ack_fail() {
    use crate::demo_payload_session::test_io::Duplex;
    use futures::io::Cursor;
    for bytes in [vec![0, 0], vec![4, 1], vec![0, 2, 1], vec![0, 1, 255]] {
        assert!(read_request(&mut Cursor::new(bytes)).await.is_err());
    }
    for n in [LEN - 1, LEN + 1] {
        let (a, b) = tokio::io::duplex(1024);
        let mut b = Duplex(b);
        b.write_all(&vec![1; n]).await.unwrap();
        b.close().await.unwrap();
        assert!(receive_ticket(&mut Duplex(a), "request").await.is_err());
    }
    for n in [31, 32, 33] {
        let (a, b) = tokio::io::duplex(1024);
        let mut b = Duplex(b);
        b.write_all(&vec![1; n]).await.unwrap();
        b.close().await.unwrap();
        assert!(send_ticket(&mut Duplex(a), [1; LEN]).await.is_err());
    }
    let (a, _open) = tokio::io::duplex(1024);
    let result = bounded(
        std::time::Duration::from_millis(100),
        send_ticket(&mut Duplex(a), [1; LEN]),
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
