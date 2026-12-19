//! One-shot loopback or explicit private IPv4 recovery of the public fixed demo. Both sides supply
//! independently retained scope and pins. No ticket, path or execution request
//! is accepted from the network.
use super::super::worker_lab::RESPONSE;
use super::{Scope, VerifyingKey, outcome};
use crate::{
    demo_payload_session::{expect_eof, invalid},
    demo_payload_transport::{EXCHANGE, Listener, bounded, dial},
};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{PeerId, identity::Keypair};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{io, path::Path};

pub(super) mod lan;

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/1.0.0";
const QUERY_SIZE: usize = 64;

fn context(scope: &Scope, authority: &VerifyingKey, client: PeerId) -> io::Result<[u8; 32]> {
    let demo: [u8; 32] = Sha256::digest(super::super::build_demo_wasm_app()).into();
    if scope.peer == client
        || scope.profile != 1
        || scope.resources != [1000, 512, 0, 0]
        || scope.wasm != demo
        || authority.is_weak()
    {
        return Err(invalid("unsupported result context"));
    }
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeQuery/v1\0");
    hash.update(outcome::binding(scope, authority).map_err(invalid)?);
    hash.update(client.to_bytes());
    Ok(hash.finalize().into())
}

struct Saved {
    client: PeerId,
    context: [u8; 32],
    bytes: Vec<u8>,
}

impl Saved {
    fn snapshot(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        if host.public().to_peer_id() != expected.peer {
            return Err(invalid("result host differs from scope"));
        }
        let context = context(expected, authority, client)?;
        let bytes = outcome::lookup_reply(root, expected, authority)
            .ok_or_else(|| invalid("no verified local response"))?;
        Ok(Self {
            client,
            context,
            bytes,
        })
    }

    async fn reply(
        self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        remote: PeerId,
    ) -> io::Result<()> {
        if remote != self.client {
            return Err(invalid("unexpected result client"));
        }
        let mut request = [0; QUERY_SIZE];
        stream.read_exact(&mut request).await?;
        expect_eof(stream).await?;
        if request[..32] != self.context || request[32..] == [0; 32] {
            return Err(invalid("unexpected result query"));
        }
        stream.write_all(&request).await?;
        stream.write_all(&self.bytes).await?;
        stream.close().await
    }
}

pub(super) struct Pending(Listener, Saved, &'static str);

impl Pending {
    // Read once before binding. The stream handler has no access to the store.
    pub(super) async fn bind(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        let saved = Saved::snapshot(root, host, client, expected, authority)?;
        let listener = bounded(EXCHANGE, Listener::bind(host, 0)).await?;
        Ok(Self(listener, saved, PROTOCOL))
    }

    pub(super) fn port(&self) -> u16 {
        self.0.port
    }

    pub(super) async fn serve(self) -> io::Result<()> {
        let Self(listener, saved, protocol) = self;
        bounded(EXCHANGE, async {
            listener
                .accept(saved.client)
                .await?
                .exchange_protocol(protocol, |mut stream, remote, _| async move {
                    saved.reply(&mut stream, remote).await
                })
                .await
        })
        .await
    }
}

async fn receive(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: [u8; QUERY_SIZE],
) -> io::Result<Vec<u8>> {
    stream.write_all(&request).await?;
    stream.close().await?;
    let mut echo = [0; QUERY_SIZE];
    stream.read_exact(&mut echo).await?;
    if echo != request {
        return Err(invalid("result query mismatch"));
    }
    let mut bytes = vec![0; RESPONSE.len()];
    stream.read_exact(&mut bytes).await?;
    expect_eof(stream).await?;
    if bytes != RESPONSE {
        return Err(invalid("unexpected fixed response"));
    }
    Ok(bytes)
}

// A fresh challenge correlates this exchange only. It cannot establish when
// the original demo ran, or whether the client received a previous delivery.
fn query(context: [u8; 32]) -> io::Result<[u8; QUERY_SIZE]> {
    let mut request = [0; QUERY_SIZE];
    request[..32].copy_from_slice(&context);
    rand::rngs::OsRng
        .try_fill_bytes(&mut request[32..])
        .map_err(|_| invalid("cannot generate result challenge"))?;
    if request[32..] == [0; 32] {
        return Err(invalid("invalid result request"));
    }
    Ok(request)
}

pub(super) async fn fetch(
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    if port == 0 {
        return Err(invalid("invalid result port"));
    }
    let request = query(context(expected, authority, client.public().to_peer_id())?)?;
    bounded(EXCHANGE, async {
        dial(client, port, expected.peer)
            .await?
            .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                receive(&mut stream, request).await
            })
            .await
    })
    .await
}
#[cfg(test)]
mod independent_delivery {
    use super::super::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[tokio::test]
    async fn pinned_snapshot_and_rebind() {
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let (mut scope, authority, _) = restart_fixture();
        scope.peer = host.public().to_peer_id();
        scope.wasm = Sha256::digest(super::super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
        let policy = LabHostPolicy {
            approved: true,
            backend_supported: true,
            privacy_satisfied: true,
            maximum_resources: scope.resources,
        };
        let root = replay_fixture();
        let worker = crate::owner_file_access::private_test_dir();
        let registry = LabRegistry::default();
        assert_eq!(
            run_fixed_demo(
                root.path(),
                worker.path(),
                &scope,
                &scope,
                &authority,
                &sig,
                || Ok(100),
                &policy,
                |id| registry.claim(id)
            ),
            Ok(super::super::super::worker_lab::Outcome::Completed)
        );
        let peer = client.public().to_peer_id();
        let pending = Pending::bind(root.path(), &host, peer, &scope, &authority)
            .await
            .unwrap();
        let port = pending.port();
        let (served, fetched) =
            tokio::join!(pending.serve(), fetch(&client, port, &scope, &authority));
        served.unwrap();
        assert_eq!(fetched.unwrap(), RESPONSE);
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
        assert_records(root.path(), 1);
        assert_eq!(
            outcome::lookup_reply(root.path(), &scope, &authority).unwrap(),
            RESPONSE
        );
        let wrong = Keypair::generate_ed25519();
        assert!(
            Pending::bind(root.path(), &wrong, peer, &scope, &authority)
                .await
                .is_err()
        );
        let pending = Pending::bind(root.path(), &host, peer, &scope, &authority)
            .await
            .unwrap();
        let port = pending.port();
        let mut foreign = scope.clone();
        foreign.manifest[0] ^= 1;
        assert_eq!(
            consumption_id(&foreign, &authority),
            consumption_id(&scope, &authority)
        );
        assert!(
            Pending::bind(root.path(), &host, peer, &foreign, &authority)
                .await
                .is_err()
        );
        let other_authority = SigningKey::from_bytes(&[13; 32]).verifying_key();
        assert!(
            Pending::bind(root.path(), &host, peer, &scope, &other_authority)
                .await
                .is_err()
        );
        let response = root
            .path()
            .join(format!(
                "outcome-{}",
                hex::encode(consumption_id(&scope, &authority))
            ))
            .join("response");
        let report = response.with_file_name("report");
        let report_bytes = std::fs::read(&report).unwrap();
        let response_bytes = std::fs::read(&response).unwrap();
        std::fs::remove_file(&report).unwrap();
        assert!(
            Pending::bind(root.path(), &host, peer, &scope, &authority)
                .await
                .is_err()
        );
        crate::owner_file_access::publish_new_private(&report, &report_bytes).unwrap();
        std::fs::remove_file(&response).unwrap();
        assert!(
            Pending::bind(root.path(), &host, peer, &scope, &authority)
                .await
                .is_err()
        );
        crate::owner_file_access::publish_new_private(&response, &response_bytes).unwrap();
        std::fs::write(&response, b"corrupt").unwrap();
        let (served, fetched) =
            tokio::join!(pending.serve(), fetch(&client, port, &scope, &authority));
        served.unwrap();
        assert_eq!(fetched.unwrap(), RESPONSE);
        assert!(
            Pending::bind(root.path(), &host, peer, &scope, &authority)
                .await
                .is_err()
        );
        assert_records(root.path(), 1);
    }

    #[tokio::test]
    async fn malformed_requests_rejected() {
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let other = Keypair::generate_ed25519().public().to_peer_id();
        let mut valid = vec![7; 64];
        valid[..32].fill(3);
        let mut zero = valid.clone();
        zero[32..].fill(0);
        let mut wrong = valid.clone();
        wrong[0] ^= 1;
        let mut long = valid.clone();
        long.push(1);
        for (request, remote) in [
            (valid[..63].to_vec(), client),
            (long, client),
            (zero, client),
            (wrong, client),
            (valid.clone(), other),
        ] {
            let saved = Saved {
                client,
                context: [3; 32],
                bytes: RESPONSE.to_vec(),
            };
            let mut stream = futures::io::Cursor::new(request.clone());
            assert!(saved.reply(&mut stream, remote).await.is_err());
            assert_eq!(stream.into_inner(), request);
        }
    }

    #[tokio::test]
    async fn malformed_responses_rejected() {
        let request = [7; QUERY_SIZE];
        let mut valid = request.to_vec();
        valid.extend_from_slice(RESPONSE);
        let mut echo = valid.clone();
        echo[0] ^= 1;
        let mut changed = valid.clone();
        changed[QUERY_SIZE] ^= 1;
        let mut long = valid.clone();
        long.push(1);
        for response in [echo, changed, long, valid[..valid.len() - 1].to_vec()] {
            let mut data = vec![0; QUERY_SIZE];
            data.extend(response);
            let mut stream = futures::io::Cursor::new(data);
            assert!(receive(&mut stream, request).await.is_err());
        }
        let mut data = vec![0; QUERY_SIZE];
        data.extend(valid);
        let mut stream = futures::io::Cursor::new(data);
        assert_eq!(receive(&mut stream, request).await.unwrap(), RESPONSE);
    }

    #[tokio::test]
    async fn pinned_transport_rejects_wrong_peers_and_disconnect() {
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let wrong = Keypair::generate_ed25519();
        let peer = client.public().to_peer_id();
        let host_peer = host.public().to_peer_id();
        let listener = Listener::bind(&host, 0).await.unwrap();
        let port = listener.port;
        let (server, remote) = tokio::join!(
            bounded(EXCHANGE, listener.accept(peer)),
            bounded(EXCHANGE, dial(&wrong, port, host_peer))
        );
        assert!(server.is_err());
        drop(remote);
        let listener = Listener::bind(&host, 0).await.unwrap();
        let port = listener.port;
        let (server, remote) = tokio::join!(
            bounded(EXCHANGE, listener.accept(peer)),
            bounded(EXCHANGE, dial(&client, port, wrong.public().to_peer_id()))
        );
        assert!(remote.is_err());
        drop(server);
        let listener = Listener::bind(&host, 0).await.unwrap();
        let port = listener.port;
        let (server, remote) = tokio::join!(
            bounded(EXCHANGE, listener.accept(peer)),
            bounded(EXCHANGE, dial(&client, port, host_peer))
        );
        let server = server.unwrap();
        drop(remote.unwrap());
        let result = bounded(
            EXCHANGE,
            server.exchange_protocol(PROTOCOL, |mut stream, remote, _| async move {
                Saved {
                    client: peer,
                    context: [3; 32],
                    bytes: RESPONSE.to_vec(),
                }
                .reply(&mut stream, remote)
                .await
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn missing_eof_never_returns_success() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        struct Stall(futures::io::Cursor<Vec<u8>>);
        impl AsyncRead for Stall {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.0).poll_read(cx, buf) {
                    Poll::Ready(Ok(0)) => Poll::Pending,
                    other => other,
                }
            }
        }
        impl AsyncWrite for Stall {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let request = [7; QUERY_SIZE];
        let mut bytes = request.to_vec();
        bytes.extend_from_slice(RESPONSE);
        let mut stream = Stall(futures::io::Cursor::new(bytes));
        assert!(
            bounded(
                std::time::Duration::from_millis(100),
                receive(&mut stream, request)
            )
            .await
            .is_err()
        );
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let mut stream = Stall(futures::io::Cursor::new(request.to_vec()));
        let saved = Saved {
            client,
            context: [7; 32],
            bytes: RESPONSE.to_vec(),
        };
        assert!(
            bounded(
                std::time::Duration::from_millis(100),
                saved.reply(&mut stream, client)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn second_stream_cannot_complete() {
        use futures::future::poll_fn;
        use libp2p::{
            core::{
                Endpoint, Transport,
                muxing::StreamMuxer,
                transport::{DialOpts, PortUse},
                upgrade,
            },
            noise, tcp, yamux,
        };
        use std::pin::Pin;
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let peer = client.public().to_peer_id();
        let listener = Listener::bind(&host, 0).await.unwrap();
        let addr = format!("/ip4/127.0.0.1/tcp/{}", listener.port)
            .parse()
            .unwrap();
        let mut config = yamux::Config::default();
        config.set_max_num_streams(4);
        let mut transport = tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(upgrade::Version::V1)
            .authenticate(noise::Config::new(&client).unwrap())
            .multiplex(config)
            .boxed();
        let dial = transport
            .dial(
                addr,
                DialOpts {
                    role: Endpoint::Dialer,
                    port_use: PortUse::New,
                },
            )
            .unwrap();
        let (server, remote) = tokio::join!(
            bounded(EXCHANGE, listener.accept(peer)),
            bounded(EXCHANGE, dial)
        );
        let server = server.unwrap();
        let (remote_peer, mut mux) = remote.unwrap();
        assert_eq!(remote_peer, host.public().to_peer_id());
        let server = bounded(
            EXCHANGE,
            server.exchange_protocol(PROTOCOL, |mut stream, remote, _| async move {
                Saved {
                    client: peer,
                    context: [3; 32],
                    bytes: RESPONSE.to_vec(),
                }
                .reply(&mut stream, remote)
                .await
            }),
        );
        let attacker = async {
            let first = poll_fn(|cx| Pin::new(&mut mux).poll_outbound(cx))
                .await
                .unwrap();
            let negotiate = multistream_select::dialer_select_proto(
                first,
                [PROTOCOL],
                multistream_select::Version::V1,
            );
            let (_, mut first) = tokio::select! {
                result = negotiate => result.unwrap(),
                result = poll_fn(|cx| Pin::new(&mut mux).poll_inbound(cx)) => panic!("mux ended during negotiation: {:?}", result.err()),
            };
            println!("first protocol negotiated");
            let mut second = poll_fn(|cx| Pin::new(&mut mux).poll_outbound(cx))
                .await
                .unwrap();
            let send = async {
                first.write_all(&[3; 64]).await?;
                first.flush().await?;
                second.write_all(b"second").await?;
                second.flush().await?;
                Ok::<_, io::Error>(())
            };
            tokio::select! {
                result = send => { result.unwrap(); }
                result = poll_fn(|cx| Pin::new(&mut mux).poll_inbound(cx)) => { panic!("mux ended before both writes: {:?}", result.err()); }
            }
            println!("both stream writes queued");
            poll_fn(|cx| Pin::new(&mut mux).poll_inbound(cx)).await
        };
        let (result, _) = tokio::join!(
            server,
            tokio::time::timeout(std::time::Duration::from_secs(3), attacker)
        );
        let err = result.unwrap_err();
        println!("server error: {err:?}");
        assert_ne!(err.kind(), io::ErrorKind::TimedOut);
    }
}
