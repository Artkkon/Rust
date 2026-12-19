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

mod history;
pub(super) use history::History;
pub(super) mod lan;

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/2.0.0";
const QUERY_SIZE: usize = 64;

// The pinned peer acknowledged this frame in the current Noise session.
// The return value itself is neither a signed proof nor a delivery log.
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
        slot: history::Slot,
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
        // A disconnect here may leave evidence on the host even if the
        // client never sees the final confirmation.
        slot.record(request, nonce, ack).await?;
        stream.write_all(&confirmation(&ack)).await?;
        stream.close().await?;
        Ok(Acknowledged(()))
    }
}

// Read only the historical record for this retained context. The original
// worker and payload need not still be available.
pub(super) fn history(
    root: &Path,
    client: PeerId,
    expected: &Scope,
    authority: &VerifyingKey,
) -> History {
    let Ok(key) = context(expected, authority, client) else {
        return History::Unknown;
    };
    history::Slot::new(root, key).inspect()
}

pub(super) struct Pending(Listener, Saved, &'static str, history::Slot);

impl Pending {
    fn prepared(root: &Path, listener: Listener, saved: Saved, protocol: &'static str) -> Self {
        let slot = history::Slot::new(root, saved.context);
        Self(listener, saved, protocol, slot)
    }

    // Snapshot the payload once. Only a pre-bound receipt slot is writable.
    pub(super) async fn bind(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        let saved = Saved::snapshot(root, host, client, expected, authority)?;
        let listener = bounded(EXCHANGE, Listener::bind(host, 0)).await?;
        Ok(Self::prepared(root, listener, saved, PROTOCOL))
    }

    pub(super) fn port(&self) -> u16 {
        self.0.port
    }

    pub(super) async fn serve(self) -> io::Result<Acknowledged> {
        let Self(listener, saved, protocol, slot) = self;
        bounded(EXCHANGE, async {
            listener
                .accept(saved.client)
                .await?
                .exchange_protocol(protocol, |mut stream, remote, _| async move {
                    saved.reply(&mut stream, remote, slot).await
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
mod independent_history_exchange {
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
        fail_final: bool,
        invalid_ack: bool,
        root: std::path::PathBuf,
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
                let mut ack = receipt(&self.request, RESPONSE, &nonce);
                if self.invalid_ack {
                    ack[0] ^= 1;
                }
                input.extend(ack);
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
            if self.written.len() == QUERY_SIZE + RESPONSE.len() + 32 {
                assert_eq!(
                    history::Slot::new(&self.root, [7; 32]).inspect(),
                    History::AcknowledgedAtLeastOnce
                );
                if self.fail_final {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "test disconnect after record",
                    )));
                }
            }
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
        for (extra, stall, fail_final, invalid_ack) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let root = crate::owner_file_access::private_test_dir();
            let slot = history::Slot::new(root.path(), [7; 32]);
            assert_eq!(slot.inspect(), History::Unknown);
            let request = query([7; 32]).unwrap();
            let mut stream = Exchange {
                request,
                offset: 0,
                written: Vec::new(),
                extra,
                stall,
                fail_final,
                invalid_ack,
                root: root.path().to_path_buf(),
            };
            let saved = Saved {
                client,
                context: [7; 32],
                bytes: RESPONSE.to_vec(),
            };
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                saved.reply(&mut stream, client, slot),
            )
            .await;
            if stall {
                assert!(result.is_err());
                assert_eq!(stream.written.len(), end);
            } else if extra || invalid_ack || fail_final {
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
            assert_eq!(
                history::Slot::new(root.path(), [7; 32]).inspect(),
                if extra || stall || invalid_ack {
                    History::Unknown
                } else {
                    History::AcknowledgedAtLeastOnce
                }
            );
        }
    }
}

#[cfg(test)]
mod independent_history_network {
    use super::super::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    #[ignore = "subprocess helper"]
    fn read_history_child() {
        let root = std::env::var_os("DH_HISTORY_TEST_ROOT").unwrap();
        let host = std::env::var("DH_HISTORY_TEST_HOST")
            .unwrap()
            .parse()
            .unwrap();
        let client = std::env::var("DH_HISTORY_TEST_CLIENT")
            .unwrap()
            .parse()
            .unwrap();
        let (mut scope, authority, _) = restart_fixture();
        scope.peer = host;
        scope.wasm = Sha256::digest(super::super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let root = std::path::Path::new(&root);
        assert!(outcome::lookup_reply(root, &scope, &authority).is_none());
        for _ in 0..2 {
            assert_eq!(
                history(root, client, &scope, &authority),
                History::AcknowledgedAtLeastOnce
            );
        }
        println!("CHILD_HISTORY_READ_OK");
    }

    #[tokio::test]
    async fn history_survives_result_removal() {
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
        assert_eq!(
            history(root.path(), peer, &scope, &authority),
            History::Unknown
        );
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

        assert_eq!(
            history(root.path(), peer, &scope, &authority),
            History::AcknowledgedAtLeastOnce
        );
        let key = context(&scope, &authority, peer).unwrap();
        let path = root.path().join(format!("{}.dhack", hex::encode(key)));
        let bytes = std::fs::read(&path).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let pending = Pending::bind(root.path(), &host, peer, &scope, &authority)
            .await
            .unwrap();
        let port = pending.port();
        let (served, fetched) =
            tokio::join!(pending.serve(), fetch(&client, port, &scope, &authority));
        served.unwrap();
        assert_eq!(fetched.unwrap(), RESPONSE);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        let foreign = Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(
            history(root.path(), foreign, &scope, &authority),
            History::Unknown
        );
        let mut changed = scope.clone();
        changed.manifest[0] ^= 1;
        assert_eq!(
            history(root.path(), peer, &changed, &authority),
            History::Unknown
        );
        let other = SigningKey::from_bytes(&[13; 32]).verifying_key();
        assert_eq!(history(root.path(), peer, &scope, &other), History::Unknown);
        drop(worker);
        std::fs::remove_dir_all(root.path().join(format!(
            "outcome-{}",
            hex::encode(consumption_id(&scope, &authority))
        )))
        .unwrap();
        assert!(outcome::lookup_reply(root.path(), &scope, &authority).is_none());
        for _ in 0..2 {
            assert_eq!(
                history(root.path(), peer, &scope, &authority),
                History::AcknowledgedAtLeastOnce
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(
                std::fs::metadata(&path).unwrap().modified().unwrap(),
                modified
            );
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","runtime::execution_permission_lab::delivery::independent_history_network::read_history_child","--ignored","--nocapture"])
            .env("DH_HISTORY_TEST_ROOT",root.path())
            .env("DH_HISTORY_TEST_HOST",scope.peer.to_string())
            .env("DH_HISTORY_TEST_CLIENT",peer.to_string())
            .output().unwrap();
        assert!(child.status.success(), "{:?}", child);
        assert!(String::from_utf8_lossy(&child.stdout).contains("CHILD_HISTORY_READ_OK"));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert_records(root.path(), 1);
    }
}
