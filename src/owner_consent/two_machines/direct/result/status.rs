//! One read of a previously signed decision. No ticket, signing key, CLI or
//! writable application state is passed to the status handler.
use super::*;

const STATUS: &str = "/decentralhost/lab/local-review/status/1.0.0";

fn status_port() -> u16 {
    let n = std::env::var("DH_STATUS_PORT").unwrap().parse().unwrap();
    assert!(n != 0 && n != port());
    n
}

fn query(target: &str, ticket: &[u8; LEN]) -> [u8; 64] {
    let mut q = [0; 64];
    q[..32].copy_from_slice(&Sha256::digest(target.as_bytes()));
    q[32..].copy_from_slice(&Sha256::digest(ticket));
    q
}

struct Saved {
    client: PeerId,
    expected: [u8; 64],
    frame: [u8; SIZE],
}

impl Saved {
    async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        s: &mut S,
        remote: PeerId,
    ) -> io::Result<()> {
        if self.client != remote {
            return Err(invalid("status unavailable"));
        }
        let mut q = [0; 64];
        s.read_exact(&mut q).await?;
        expect_eof(s).await?;
        if q != self.expected {
            return Err(invalid("status unavailable"));
        }
        s.write_all(&self.frame).await?;
        s.close().await
    }
}

pub(super) struct Pending(Listener, Saved);

impl Pending {
    pub(super) async fn bind(
        host: &Keypair,
        client: PeerId,
        target: &str,
        ticket: &[u8; LEN],
        frame: [u8; SIZE],
    ) -> io::Result<Self> {
        let listener = Listener::bind_at(
            host,
            status_port(),
            ip("DH_DIRECT_HOST"),
            ip("DH_DIRECT_CLIENT"),
        )
        .await?;
        Ok(Self(
            listener,
            Saved {
                client,
                expected: query(target, ticket),
                frame,
            },
        ))
    }

    pub(super) async fn serve(self) -> io::Result<()> {
        let Self(listener, saved) = self;
        bounded(EXCHANGE, async {
            listener
                .accept(saved.client)
                .await?
                .exchange_protocol(STATUS, |mut s, remote, _| async move {
                    saved.reply(&mut s, remote).await
                })
                .await
        })
        .await
    }
}

pub(super) async fn fetch(
    owner: &Keypair,
    host: PeerId,
    target: &str,
    ticket: &[u8; LEN],
) -> io::Result<Decision> {
    request(
        owner,
        host,
        ip("DH_DIRECT_HOST"),
        status_port(),
        target,
        ticket,
    )
    .await
}

async fn request(
    owner: &Keypair,
    host: PeerId,
    addr: Ipv4Addr,
    n: u16,
    target: &str,
    ticket: &[u8; LEN],
) -> io::Result<Decision> {
    bounded(EXCHANGE, async {
        dial_at(owner, addr, n, host)
            .await?
            .exchange_protocol(STATUS, |mut s, remote, local| async move {
                s.write_all(&query(target, ticket)).await?;
                s.close().await?;
                verify(&mut s, remote, local, target, ticket).await
            })
            .await
    })
    .await
}

#[tokio::test]
async fn recover_both_decisions_over_fresh_noise() {
    let host = Keypair::generate_ed25519();
    let owner = Keypair::generate_ed25519();
    let client = owner.public().to_peer_id();
    let ticket = [23; LEN];
    for decision in [Decision::Accepted, Decision::Rejected] {
        let frame = sign(&host, client, "request", &ticket, decision).unwrap();
        let listener = Listener::bind(&host, 0).await.unwrap();
        let n = listener.port;
        let server = Pending(
            listener,
            Saved {
                client,
                expected: query("request", &ticket),
                frame,
            },
        );
        let (a, b) = tokio::join!(
            server.serve(),
            request(
                &owner,
                host.public().to_peer_id(),
                Ipv4Addr::LOCALHOST,
                n,
                "request",
                &ticket
            )
        );
        a.unwrap();
        assert_eq!(b.unwrap(), decision);
    }
}

#[tokio::test]
async fn no_result_for_wrong_peer_or_inexact_query() {
    use crate::demo_payload_session::test_io::Duplex;
    let client = PeerId::random();
    let q = query("original", &[1; LEN]);
    let frame = [5; SIZE];
    for (peer, data) in [
        (PeerId::random(), q.to_vec()),
        (client, query("other", &[1; LEN]).to_vec()),
        (client, query("original", &[2; LEN]).to_vec()),
        (client, [&q[32..], &q[..32]].concat()),
        (client, q[..63].to_vec()),
        (client, [&q[..], &[0]].concat()),
        (client, vec![1; LEN]),
        (client, q.to_vec()),
    ] {
        let (a, b) = tokio::io::duplex(512);
        let mut b = Duplex(b);
        b.write_all(&data).await.unwrap();
        b.close().await.unwrap();
        let saved = Saved {
            client,
            expected: q,
            frame,
        };
        let result = saved.reply(&mut Duplex(a), peer).await;
        let mut bytes = Vec::new();
        b.read_to_end(&mut bytes).await.unwrap();
        if peer == client && data == q {
            result.unwrap();
            assert_eq!(bytes, frame);
        } else {
            assert!(result.is_err());
            assert!(bytes.is_empty());
        }
    }
}

#[tokio::test]
async fn wrong_noise_key_cannot_read_even_with_both_hashes() {
    let host = Keypair::generate_ed25519();
    let owner = Keypair::generate_ed25519();
    let impostor = Keypair::generate_ed25519();
    let client = owner.public().to_peer_id();
    let ticket = [42; LEN];
    let frame = sign(&host, client, "request", &ticket, Decision::Accepted).unwrap();
    let listener = Listener::bind(&host, 0).await.unwrap();
    let n = listener.port;
    let server = Pending(
        listener,
        Saved {
            client,
            expected: query("request", &ticket),
            frame,
        },
    );
    let (a, b) = tokio::join!(
        server.serve(),
        request(
            &impostor,
            host.public().to_peer_id(),
            Ipv4Addr::LOCALHOST,
            n,
            "request",
            &ticket
        )
    );
    assert_eq!(a.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(b.is_err());
}

#[tokio::test]
async fn unfinished_query_discloses_nothing() {
    use crate::demo_payload_session::test_io::Duplex;
    let client = PeerId::random();
    let expected = query("request", &[9; LEN]);
    let saved = Saved {
        client,
        expected,
        frame: [5; SIZE],
    };
    let (a, b) = tokio::io::duplex(128);
    let mut b = Duplex(b);
    b.write_all(&expected).await.unwrap();
    let result = bounded(
        std::time::Duration::from_millis(100),
        saved.reply(&mut Duplex(a), client),
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    let mut data = Vec::new();
    b.read_to_end(&mut data).await.unwrap();
    assert!(data.is_empty());
}
