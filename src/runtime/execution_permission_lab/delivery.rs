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
mod inbox;
pub(super) use history::History;
use inbox::Inbox;
pub(super) use inbox::Recovery;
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
    inbox: Option<Inbox>,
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
    let inbox = match inbox {
        Some(slot) => Some(slot.save(&bytes).await?),
        None => None,
    };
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
    if let Some(slot) = inbox {
        slot.confirm(request, nonce, confirmed).await?;
    }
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
    fetch_into(None, client, port, expected, authority).await
}

pub(super) async fn fetch_saved(
    root: &Path,
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    fetch_into(Some(root), client, port, expected, authority).await
}

pub(super) fn recover(
    root: &Path,
    client: PeerId,
    expected: &Scope,
    authority: &VerifyingKey,
) -> Recovery {
    let Ok(key) = context(expected, authority, client) else {
        return Recovery::Unknown;
    };
    Inbox::new(root, key).recover()
}

async fn fetch_into(
    root: Option<&Path>,
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    if port == 0 {
        return Err(invalid("invalid result port"));
    }
    let key = context(expected, authority, client.public().to_peer_id())?;
    let inbox = root.map(|dir| Inbox::new(dir, key));
    let request = query(key)?;
    bounded(EXCHANGE, async {
        dial(client, port, expected.peer)
            .await?
            .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                receive(&mut stream, request, inbox).await
            })
            .await
    })
    .await
}

#[cfg(test)]
mod independent_client_storage {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    struct Stream<'a> {
        input: futures::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
        root: &'a Path,
        context: [u8; 32],
        saved: bool,
        stall: bool,
        fail_ack: bool,
    }
    impl AsyncRead for Stream<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.input).poll_read(cx, buf) {
                Poll::Ready(Ok(0)) if self.stall => Poll::Pending,
                other => other,
            }
        }
    }
    impl AsyncWrite for Stream<'_> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.written.len() == QUERY_SIZE {
                if self.saved {
                    assert!(matches!(
                        Inbox::new(self.root, self.context).recover(),
                        Recovery::Saved(_) | Recovery::ConfirmedAtLeastOnce(_)
                    ));
                } else {
                    assert_eq!(
                        Inbox::new(self.root, self.context).recover(),
                        Recovery::Unknown
                    );
                }
                if self.fail_ack {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "test disconnect before ACK",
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
    async fn save_precedes_ack_and_final_requires_eof() {
        let ctx = [7; 32];
        let q = query(ctx).unwrap();
        let n = [9; 32];
        let ack = receipt(&q, RESPONSE, &n);
        let f = confirmation(&ack);
        for mode in 0..10 {
            let root = crate::owner_file_access::private_test_dir();
            let slot = || Inbox::new(root.path(), ctx);
            let mut input = [q.as_slice(), RESPONSE, &n, &f].concat();
            match mode {
                1 => {
                    input[0] ^= 1;
                }
                2 => {
                    input[QUERY_SIZE] ^= 1;
                }
                3 => {
                    input[QUERY_SIZE + RESPONSE.len()..QUERY_SIZE + RESPONSE.len() + 32].fill(0);
                }
                4 => {
                    input.truncate(input.len() - 32);
                }
                5 => {
                    input.push(1);
                }
                6 => {
                    let last = input.len() - 1;
                    input[last] ^= 1;
                }
                9 => {
                    let path = root.path().join(format!("{}.dhreply", hex::encode(ctx)));
                    crate::owner_file_access::publish_new_private(&path, b"occupied").unwrap();
                }
                _ => {}
            }
            let mut stream = Stream {
                input: futures::io::Cursor::new(input),
                written: vec![],
                root: root.path(),
                context: ctx,
                saved: mode != 8,
                stall: mode == 7,
                fail_ack: false,
            };
            let result = bounded(
                std::time::Duration::from_secs(2),
                receive(&mut stream, q, if mode == 8 { None } else { Some(slot()) }),
            )
            .await;
            if mode == 0 || mode == 8 {
                assert_eq!(result.unwrap(), RESPONSE);
            } else {
                assert!(result.is_err(), "mode {mode}");
            }
            if matches!(mode, 1 | 2 | 3 | 9) {
                assert_eq!(stream.written, q);
                assert_eq!(slot().recover(), Recovery::Unknown);
            } else {
                assert_eq!(stream.written, [q.as_slice(), &ack].concat());
                let expected = match mode {
                    0 => Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec()),
                    8 => Recovery::Unknown,
                    _ => Recovery::Saved(RESPONSE.to_vec()),
                };
                assert_eq!(slot().recover(), expected, "mode {mode}");
            }
            if mode == 8 {
                assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
            }
        }
        let root = crate::owner_file_access::private_test_dir();
        let mut stream = Stream {
            input: futures::io::Cursor::new([q.as_slice(), RESPONSE, &n, &f].concat()),
            written: vec![],
            root: root.path(),
            context: ctx,
            saved: true,
            stall: false,
            fail_ack: true,
        };
        assert!(
            receive(&mut stream, q, Some(Inbox::new(root.path(), ctx)))
                .await
                .is_err()
        );
        assert_eq!(stream.written, q);
        assert_eq!(
            Inbox::new(root.path(), ctx).recover(),
            Recovery::Saved(RESPONSE.to_vec())
        );
    }
}

#[cfg(test)]
mod independent_recovery_network {
    use super::super::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    #[ignore = "subprocess helper"]
    fn read_recovery_child() {
        let root = std::env::var_os("DH_RECOVERY_TEST_ROOT").unwrap();
        let host = std::env::var("DH_RECOVERY_TEST_HOST")
            .unwrap()
            .parse()
            .unwrap();
        let client = std::env::var("DH_RECOVERY_TEST_CLIENT")
            .unwrap()
            .parse()
            .unwrap();
        let (mut scope, authority, _) = restart_fixture();
        scope.peer = host;
        scope.wasm = Sha256::digest(super::super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let root = std::path::Path::new(&root);
        for _ in 0..2 {
            assert_eq!(
                recover(root, client, &scope, &authority),
                Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec())
            );
        }
        println!("CHILD_RECOVERY_READ_OK");
    }

    #[tokio::test]
    async fn recovery_survives_host_removal() {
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
        let inbox = crate::owner_file_access::private_test_dir();
        assert_eq!(
            recover(inbox.path(), peer, &scope, &authority),
            Recovery::Unknown
        );
        let pending = Pending::bind(root.path(), &host, peer, &scope, &authority)
            .await
            .unwrap();
        let port = pending.port();
        let (served, fetched) =
            tokio::join!(pending.serve(), fetch(&client, port, &scope, &authority));
        served.unwrap();
        assert_eq!(fetched.unwrap(), RESPONSE);
        assert_eq!(std::fs::read_dir(inbox.path()).unwrap().count(), 0);
        let snapshot = || {
            let mut entries: Vec<_> = std::fs::read_dir(inbox.path())
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    (
                        p.clone(),
                        std::fs::read(&p).unwrap(),
                        std::fs::metadata(&p).unwrap().modified().unwrap(),
                    )
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        };
        let mut first = None;
        for _ in 0..2 {
            let pending = Pending::bind(root.path(), &host, peer, &scope, &authority)
                .await
                .unwrap();
            let port = pending.port();
            let (served, fetched) = tokio::join!(
                pending.serve(),
                fetch_saved(inbox.path(), &client, port, &scope, &authority)
            );
            served.unwrap();
            assert_eq!(fetched.unwrap(), RESPONSE);
            assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
            assert_eq!(
                recover(inbox.path(), peer, &scope, &authority),
                Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec())
            );
            let current = snapshot();
            assert_eq!(current.len(), 2);
            if let Some(ref previous) = first {
                assert_eq!(&current, previous);
            } else {
                first = Some(current);
            }
        }
        let foreign = Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(
            recover(inbox.path(), foreign, &scope, &authority),
            Recovery::Unknown
        );
        let mut changed = scope.clone();
        changed.manifest[0] ^= 1;
        assert_eq!(
            recover(inbox.path(), peer, &changed, &authority),
            Recovery::Unknown
        );
        assert_records(root.path(), 1);
        drop(worker);
        drop(root);
        let child=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","runtime::execution_permission_lab::delivery::independent_recovery_network::read_recovery_child","--ignored","--nocapture"])
            .env("DH_RECOVERY_TEST_ROOT",inbox.path())
            .env("DH_RECOVERY_TEST_HOST",scope.peer.to_string())
            .env("DH_RECOVERY_TEST_CLIENT",peer.to_string())
            .output().unwrap();
        assert!(child.status.success(), "{:?}", child);
        assert!(String::from_utf8_lossy(&child.stdout).contains("CHILD_RECOVERY_READ_OK"));
        assert_eq!(snapshot(), first.unwrap());
    }
}
