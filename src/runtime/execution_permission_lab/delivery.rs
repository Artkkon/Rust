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

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/2.0.0";
const QUERY_SIZE: usize = 64;

// The pinned peer acknowledged this frame in the current Noise session.
// This carries no durable or transferable evidence.
#[derive(Debug)]
pub(super) struct Acknowledged(());

fn challenge() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| invalid("cannot generate result challenge"))?;
    if bytes == [0; 32] {
        return Err(invalid("empty result challenge"));
    }
    Ok(bytes)
}

// The query covers both peer pins, the scope and (for LAN) the route.
// The fresh host challenge follows the public bytes so an old receipt or a
// client that only knows the fixed fixture cannot pre-send the acknowledgement.
fn receipt(request: &[u8; QUERY_SIZE], bytes: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeAck/v2\0");
    hash.update(request);
    hash.update(bytes);
    hash.update(nonce);
    hash.finalize().into()
}

fn confirmation(ack: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeConfirmed/v2\0");
    hash.update(ack);
    hash.finalize().into()
}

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
    ) -> io::Result<Acknowledged> {
        if remote != self.client {
            return Err(invalid("unexpected result client"));
        }
        let mut request = [0; QUERY_SIZE];
        stream.read_exact(&mut request).await?;
        if request[..32] != self.context || request[32..] == [0; 32] {
            return Err(invalid("unexpected result query"));
        }
        let nonce = challenge()?;
        stream.write_all(&request).await?;
        stream.write_all(&self.bytes).await?;
        stream.write_all(&nonce).await?;
        stream.flush().await?;

        let mut ack = [0; 32];
        stream.read_exact(&mut ack).await?;
        if ack != receipt(&request, &self.bytes, &nonce) {
            return Err(invalid("result acknowledgement mismatch"));
        }
        expect_eof(stream).await?;
        stream.write_all(&confirmation(&ack)).await?;
        stream.close().await?;
        Ok(Acknowledged(()))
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

    pub(super) async fn serve(self) -> io::Result<Acknowledged> {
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
    stream.flush().await?;
    let mut echo = [0; QUERY_SIZE];
    stream.read_exact(&mut echo).await?;
    if echo != request {
        return Err(invalid("result query mismatch"));
    }
    let mut bytes = vec![0; RESPONSE.len()];
    stream.read_exact(&mut bytes).await?;
    if bytes != RESPONSE {
        return Err(invalid("unexpected fixed response"));
    }
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce).await?;
    if nonce == [0; 32] {
        return Err(invalid("missing host challenge"));
    }
    let ack = receipt(&request, &bytes, &nonce);
    stream.write_all(&ack).await?;
    stream.close().await?;

    // Keep driving the mux until the host has consumed the acknowledgement.
    let mut confirmed = [0; 32];
    stream.read_exact(&mut confirmed).await?;
    if confirmed != confirmation(&ack) {
        return Err(invalid("result confirmation mismatch"));
    }
    expect_eof(stream).await?;
    Ok(bytes)
}

// A fresh challenge correlates this exchange only. It cannot establish when
// the original demo ran, or whether the client received a previous delivery.
fn query(context: [u8; 32]) -> io::Result<[u8; QUERY_SIZE]> {
    let mut request = [0; QUERY_SIZE];
    request[..32].copy_from_slice(&context);
    request[32..].copy_from_slice(&challenge()?);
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
}

#[cfg(test)]
mod independent_ack {
    use super::*;
    use futures::io::Cursor;

    #[tokio::test]
    async fn host_rejects_missing_or_invalid_ack() {
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let request = query([7; 32]).unwrap();
        for suffix in [
            vec![],
            vec![0; 31],
            vec![0; 32],
            receipt(&request, RESPONSE, &[9; 32]).to_vec(),
        ] {
            let mut input = request.to_vec();
            input.extend(suffix);
            // Cursor writes overwrite at the read position; use a separate read/write pair.
            let mut stream = futures::io::BufReader::new(Cursor::new(input));
            let _ = &mut stream;
            let saved = Saved {
                client,
                context: [7; 32],
                bytes: RESPONSE.to_vec(),
            };
            let mut stream = Split {
                read: stream.into_inner(),
                written: Vec::new(),
            };
            assert!(saved.reply(&mut stream, client).await.is_err());
            assert_eq!(stream.written.len(), QUERY_SIZE + RESPONSE.len() + 32);
        }
    }

    struct Split {
        read: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl AsyncRead for Split {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Split {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn client_requires_exact_confirmation_and_eof() {
        let request = query([7; 32]).unwrap();
        let nonce = [9; 32];
        let ack = receipt(&request, RESPONSE, &nonce);
        let confirmed = confirmation(&ack);
        for suffix in [
            vec![],
            confirmed[..31].to_vec(),
            vec![0; 32],
            [confirmed.as_slice(), &[1]].concat(),
            confirmed.to_vec(),
        ] {
            let valid = suffix == confirmed;
            let input = [request.as_slice(), RESPONSE, &nonce, &suffix].concat();
            let mut stream = Split {
                read: Cursor::new(input),
                written: Vec::new(),
            };
            let result = receive(&mut stream, request).await;
            if valid {
                assert_eq!(result.unwrap(), RESPONSE);
            } else {
                assert!(result.is_err());
            }
            assert_eq!(stream.written, [request.as_slice(), &ack].concat());
        }
    }
}

#[cfg(test)]
mod independent_ack_transport {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };

    #[tokio::test]
    async fn v1_negotiation_is_rejected() {
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let listener = Listener::bind(&host, 0).await.unwrap();
        let port = listener.port;
        let (server, client_result) = tokio::join!(
            bounded(Duration::from_secs(3), async {
                listener
                    .accept(client.public().to_peer_id())
                    .await?
                    .exchange_protocol(PROTOCOL, |_, _, _| async {
                        panic!("v2 handler reached by v1")
                    })
                    .await
            }),
            bounded(Duration::from_secs(3), async {
                dial(&client, port, host.public().to_peer_id())
                    .await?
                    .exchange_protocol("/decentralhost/lab/fixed-outcome/1.0.0", |_, _, _| async {
                        panic!("v1 handler reached")
                    })
                    .await
            })
        );
        let server: io::Result<()> = server;
        let client_result: io::Result<()> = client_result;
        assert!(server.is_err());
        assert!(client_result.is_err());
        assert_ne!(server.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_ne!(client_result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    struct Stall {
        input: futures::io::Cursor<Vec<u8>>,
    }
    impl AsyncRead for Stall {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.input).poll_read(cx, buf) {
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

    #[tokio::test]
    async fn client_never_succeeds_without_final_eof() {
        let request = query([7; 32]).unwrap();
        let nonce = [9; 32];
        let confirmed = confirmation(&receipt(&request, RESPONSE, &nonce));
        let mut stream = Stall {
            input: futures::io::Cursor::new(
                [request.as_slice(), RESPONSE, &nonce, &confirmed].concat(),
            ),
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(100), receive(&mut stream, request))
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod independent_host_order {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };

    struct Exchange {
        request: [u8; QUERY_SIZE],
        offset: usize,
        written: Vec<u8>,
        extra: bool,
        stall: bool,
    }
    impl AsyncRead for Exchange {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let input = if self.offset < QUERY_SIZE {
                self.request.to_vec()
            } else {
                let end = QUERY_SIZE + RESPONSE.len() + 32;
                assert!(
                    self.written.len() >= end,
                    "ack requested before response and nonce"
                );
                let nonce: [u8; 32] = self.written[end - 32..end].try_into().unwrap();
                let mut input = self.request.to_vec();
                input.extend(receipt(&self.request, RESPONSE, &nonce));
                if self.extra {
                    input.push(1);
                }
                input
            };
            let n = buf.len().min(input.len().saturating_sub(self.offset));
            if n == 0 && self.stall {
                return Poll::Pending;
            }
            buf[..n].copy_from_slice(&input[self.offset..self.offset + n]);
            self.offset += n;
            Poll::Ready(Ok(n))
        }
    }
    impl AsyncWrite for Exchange {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn host_requires_ack_eof_before_confirmation() {
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let end = QUERY_SIZE + RESPONSE.len() + 32;
        for (extra, stall) in [(false, false), (true, false), (false, true)] {
            let request = query([7; 32]).unwrap();
            let mut stream = Exchange {
                request,
                offset: 0,
                written: Vec::new(),
                extra,
                stall,
            };
            let saved = Saved {
                client,
                context: [7; 32],
                bytes: RESPONSE.to_vec(),
            };
            let result =
                tokio::time::timeout(Duration::from_millis(100), saved.reply(&mut stream, client))
                    .await;
            if stall {
                assert!(result.is_err());
                assert_eq!(stream.written.len(), end);
            } else if extra {
                assert!(result.unwrap().is_err());
                assert_eq!(stream.written.len(), end);
            } else {
                result.unwrap().unwrap();
                let nonce = stream.written[end - 32..end].try_into().unwrap();
                assert_eq!(
                    &stream.written[end..],
                    &confirmation(&receipt(&request, RESPONSE, &nonce))
                );
            }
        }
    }
}
