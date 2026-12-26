//! Node-only DHRF read adapter. No listener or CLI; all pins and the
//! journal location are local trusted configuration, never network input.
use crate::{
    demo_payload_session::{expect_eof, invalid},
    replica_fetch_auth::{Pending, Scope},
    replica_fetch_session::{self as wire, BEGIN, CHALLENGE, PROOF, RESPONSE},
    replica_journal,
    replica_membership::VerifiedMembership,
    replica_operation::Head,
};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use std::{io, path::PathBuf, time::Instant};
use tokio::sync::SemaphorePermit;

static SESSIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[derive(Clone)]
pub(super) struct Policy {
    pub(super) root: PathBuf,
    pub(super) genesis: Head,
    pub(super) membership: VerifiedMembership,
    pub(super) current: [u8; 32],
    pub(super) scope: Scope,
}

/// This session's deadline begins before the challenge is issued, hence
/// is no later than its authorization deadline. The worker retains the
/// permit on cancellation; successful reads retain it through response I/O.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: Policy,
    remote: PeerId,
    local: PeerId,
) -> io::Result<()> {
    serve_until(s, p, remote, local, wire::deadline()?).await
}

async fn serve_until<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: Policy,
    remote: PeerId,
    local: PeerId,
    end: Instant,
) -> io::Result<()> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(end), async {
        wire::live(end)?;
        p.scope.check_peers(&remote, &local).map_err(invalid)?;
        let permit = SESSIONS
            .try_acquire()
            .map_err(|_| invalid("DHRF server busy"))?;
        wire::read_magic(s, BEGIN).await?;
        wire::live(end)?;
        let pending = Pending::issue(p.scope.clone(), &remote, &local).map_err(invalid)?;
        wire::write_bounded(s, CHALLENGE, end).await?;
        wire::write_bounded(s, pending.challenge(), end).await?;
        s.flush().await?;
        wire::read_magic(s, PROOF).await?;
        let mut signature = [0; 64];
        s.read_exact(&mut signature).await?;
        let token = pending
            .authorize(&remote, &local, &signature)
            .map_err(invalid)?;
        expect_eof(s).await?;
        crate::demo_payload_session::check_write_half(s)
            .await
            .map_err(|_| invalid("DHRF request reset before completion"))?;
        wire::live(end)?;
        let (bytes, _permit) = read_job(permit, end, move || {
            replica_journal::fetch_authorized(&p.root, &p.genesis, &p.membership, &p.current, token)
                .map_err(invalid)
        })
        .await?;
        wire::live(end)?;
        wire::write_bounded(s, RESPONSE, end).await?;
        wire::write_bounded(s, &(bytes.len() as u32).to_be_bytes(), end).await?;
        wire::write_bounded(s, &bytes, end).await?;
        wire::live(end)?;
        s.close().await?;
        wire::live(end)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DHRF server timed out"))?
}

// Private worker boundary: only serve_until supplies production work, after
// proof and EOF verification. Move the permit into the blocking job rather
// than retaining it in the cancellable async caller.
async fn read_job(
    permit: SemaphorePermit<'static>,
    end: Instant,
    work: impl FnOnce() -> io::Result<Vec<u8>> + Send + 'static,
) -> io::Result<(Vec<u8>, SemaphorePermit<'static>)> {
    tokio::task::spawn_blocking(move || {
        wire::live(end)?;
        let bytes = work()?;
        wire::live(end)?;
        Ok((bytes, permit))
    })
    .await
    .map_err(|_| io::Error::other("DHRF read worker stopped"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        demo_payload_transport::{bounded, dial, Listener},
        replica_grant::{self, Permission},
        replica_lab::Ticket,
        replica_membership::{self, Context, Member},
        replica_operation::{self, Policy as PayloadPolicy, Transfer},
        replica_session::Approval,
    };
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;
    use std::time::Duration;

    static TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    struct Fixture {
        host: Keypair,
        client: Keypair,
        key: SigningKey,
        policy: Policy,
        record: Vec<u8>,
    }
    impl Fixture {
        fn new(root: PathBuf) -> Self {
            let host = Keypair::generate_ed25519();
            let client = Keypair::generate_ed25519();
            let receiver = host.public().to_peer_id();
            let sender = Keypair::generate_ed25519().public().to_peer_id();
            let key = SigningKey::generate(&mut rand_crypto::rng());
            let context = Context {
                workload: [7; 32],
                key_epoch: 1,
                replica_epoch: 1,
            };
            let roster = replica_membership::issue(
                &context,
                &[Member {
                    peer: receiver,
                    store: true,
                    catch_up: false,
                }],
                &key,
            )
            .unwrap();
            let membership_hash = *blake3::hash(&roster).as_bytes();
            let authority = key.verifying_key().to_bytes();
            let membership =
                VerifiedMembership::verify(&roster, context, &membership_hash, &authority).unwrap();
            let policy = PayloadPolicy {
                profile: 0,
                manifest: [2; 32],
                envelope: [3; 32],
            };
            let genesis = Head::initial(&membership, receiver, policy).unwrap();
            replica_journal::init(&root, &genesis).unwrap();
            let grant = replica_grant::issue(
                &membership
                    .grant_scope(&receiver, Permission::Store)
                    .unwrap(),
                100,
                250,
                &key,
            )
            .unwrap();
            // Synthetic DHDR framing: tests transport integrity, not AEAD.
            let len = 768 * 1024usize;
            let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16 + len];
            record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
            record[6..38].fill(7);
            record[38..46].copy_from_slice(&1u64.to_be_bytes());
            record[47..79].fill(2);
            record[79] = 1;
            record[88..120].fill(4);
            record[120..152].fill(3);
            let offset = crate::dhdr_format::HEADER_LEN;
            record[offset - 4..offset].copy_from_slice(&(len as u32).to_be_bytes());
            record[offset..].fill(0xa5);
            let input = Transfer {
                sender: &sender,
                permission: Permission::Store,
                grant: &grant,
                record: &record,
            };
            let op =
                replica_operation::issue(&genesis, &membership, &input, 110, 200, &key).unwrap();
            let next = replica_journal::append(
                &root,
                &genesis,
                &membership,
                genesis.hash(),
                &input,
                &receiver,
                &op,
                || Ok(150),
            )
            .unwrap();
            let current = *next.hash();
            let approval = Approval {
                sender,
                receiver,
                permission: Permission::Store,
                operation_hash: current,
                grant_hash: *blake3::hash(&grant).as_bytes(),
                record_hash: *blake3::hash(&record).as_bytes(),
                record_len: record.len() as u32,
                sequence: 1,
            };
            let ticket = Ticket {
                context,
                policy,
                authority,
                roster,
                membership_hash,
                approval,
            };
            let scope = Scope::from_ticket(
                &ticket,
                blake3::hash(ticket.text().as_bytes()).as_bytes(),
                client.public().to_peer_id(),
            )
            .unwrap();
            Self {
                host,
                client,
                key,
                policy: Policy {
                    root,
                    genesis,
                    membership,
                    current,
                    scope,
                },
                record,
            }
        }

        async fn run(
            &self,
            key: &Keypair,
            expected_host: PeerId,
            mode: u8,
        ) -> (io::Result<()>, io::Result<Vec<u8>>) {
            let listener = Listener::bind(&self.host, 0).await.unwrap();
            let port = listener.port;
            let p = self.policy.clone();
            let expected = self.client.public().to_peer_id();
            let server = async move {
                listener
                    .accept(expected)
                    .await?
                    .exchange_replica_fetch(|mut s, remote, local| async move {
                        serve(&mut s, p, remote, local).await
                    })
                    .await
            };
            let client = async {
                let conn = dial(key, port, expected_host).await?;
                if mode == 2 {
                    return conn
                        .exchange_replica(|_, _, _| async { Ok(Vec::new()) })
                        .await;
                }
                if mode == 3 {
                    return conn.exchange(|_, _, _| async { Ok(Vec::new()) }).await;
                }
                conn.exchange_replica_fetch(|mut s, remote, local| async move {
                    if mode == 4 {
                        s.write_all(b"DHRF\x00\x02").await?;
                        s.close().await?;
                        let mut bytes = Vec::new();
                        s.read_to_end(&mut bytes).await?;
                        return Ok(bytes);
                    }
                    wire::client(
                        &mut s,
                        self.policy.scope.clone(),
                        remote,
                        local,
                        |scope, challenge| {
                            if mode == 1 {
                                Ok([0; 64])
                            } else {
                                scope.sign(challenge, &self.key)
                            }
                        },
                    )
                    .await
                })
                .await
            };
            tokio::join!(
                bounded(Duration::from_secs(10), server),
                bounded(Duration::from_secs(10), client)
            )
        }
        fn saved(&self) -> Vec<u8> {
            std::fs::read(self.policy.root.join("0000000000000001.dhcj")).unwrap()
        }
    }

    #[tokio::test]
    async fn real_noise_yamux_fetch_exact_large_record_without_modifying_journal() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let before = f.saved();
        let (s, c) = f.run(&f.client, f.host.public().to_peer_id(), 0).await;
        s.unwrap();
        assert_eq!(c.unwrap(), f.record);
        assert_eq!(f.saved(), before);
        assert_eq!(
            replica_journal::load(
                &f.policy.root,
                &f.policy.genesis,
                &f.policy.membership,
                &f.policy.current
            )
            .unwrap()
            .sequence(),
            1
        );
    }

    #[tokio::test]
    async fn wrong_noise_peers_wrong_proof_and_other_protocols_rejected() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let before = f.saved();
        let host = f.host.public().to_peer_id();
        let (s, c) = f.run(&Keypair::generate_ed25519(), host, 0).await;
        assert!(s.is_err());
        assert!(c.is_err());
        let (s, c) = f
            .run(
                &f.client,
                Keypair::generate_ed25519().public().to_peer_id(),
                0,
            )
            .await;
        assert!(s.is_err());
        assert!(c.is_err());
        for mode in [1, 2, 3, 4] {
            let (s, c) = f.run(&f.client, host, mode).await;
            assert!(s.is_err());
            if mode == 4 {
                if let Ok(bytes) = c {
                    assert!(bytes.is_empty());
                }
            } else {
                assert!(c.is_err());
            }
        }
        assert_eq!(f.saved(), before);
    }

    #[tokio::test]
    async fn corrupted_journal_fails_even_with_valid_network_proof() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let mut damaged = f.saved();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(f.policy.root.join("0000000000000001.dhcj"), &damaged).unwrap();
        let (s, c) = f.run(&f.client, f.host.public().to_peer_id(), 0).await;
        assert!(s.is_err());
        assert!(c.is_err());
        assert_eq!(f.saved(), damaged);
    }

    // These clients deliberately violate the DHRF request grammar over
    // real pinned Noise/Yamux. Observe the first response byte rather than
    // merely accepting an error from a high-level client parser.
    #[derive(Clone, Copy)]
    enum Raw {
        Valid,
        Replay([u8; 64]),
        Extra,
        Truncated,
        NoProof,
    }

    async fn raw_roundtrip(f: &Fixture, mode: Raw) -> (io::Result<()>, io::Result<[u8; 64]>) {
        let listener = Listener::bind(&f.host, 0).await.unwrap();
        let port = listener.port;
        let client_id = f.client.public().to_peer_id();
        let host_id = f.host.public().to_peer_id();
        let p = f.policy.clone();
        let server = async move {
            listener
                .accept(client_id)
                .await?
                .exchange_replica_fetch(|mut stream, remote, local| async move {
                    serve(&mut stream, p, remote, local).await
                })
                .await
        };
        let client = async {
            dial(&f.client, port, host_id)
                .await?
                .exchange_replica_fetch(|mut stream, _, _| async move {
                    stream.write_all(BEGIN).await.unwrap();
                    stream.flush().await.unwrap();
                    wire::read_magic(&mut stream, CHALLENGE).await.unwrap();
                    let mut challenge = [0; 32];
                    stream.read_exact(&mut challenge).await.unwrap();
                    let proof = match mode {
                        Raw::Replay(old) => old,
                        _ => f.policy.scope.sign(&challenge, &f.key).unwrap(),
                    };
                    if !matches!(mode, Raw::NoProof) {
                        stream.write_all(PROOF).await.unwrap();
                        let n = if matches!(mode, Raw::Truncated) {
                            63
                        } else {
                            64
                        };
                        stream.write_all(&proof[..n]).await.unwrap();
                        if matches!(mode, Raw::Extra) {
                            stream.write_all(&[1]).await.unwrap();
                        }
                    }
                    // A rejecting server may close before the client's FIN is
                    // flushed. Still attempt to observe whether it sent data.
                    let closed = stream.close().await;
                    if matches!(mode, Raw::Valid) {
                        closed?;
                        assert_eq!(
                            wire::read_response(&mut stream, &f.policy.scope).await?,
                            f.record
                        );
                    } else {
                        let mut first = [0; 1];
                        match stream.read(&mut first).await {
                            Ok(0) | Err(_) => (),
                            Ok(_) => panic!("rejected request received response bytes"),
                        }
                    }
                    Ok(proof)
                })
                .await
        };
        tokio::join!(
            bounded(Duration::from_secs(10), server),
            bounded(Duration::from_secs(10), client)
        )
    }

    #[tokio::test]
    async fn proof_from_completed_noise_session_cannot_authorize_another() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let before = f.saved();
        let (s, c) = raw_roundtrip(&f, Raw::Valid).await;
        s.unwrap();
        let old = c.unwrap();
        let (s, _) = raw_roundtrip(&f, Raw::Replay(old)).await;
        assert_eq!(s.unwrap_err().to_string(), "invalid fetch authority proof");
        assert_eq!(f.saved(), before);
        // A fresh legitimate session is still possible.
        let (s, c) = f.run(&f.client, f.host.public().to_peer_id(), 0).await;
        s.unwrap();
        assert_eq!(c.unwrap(), f.record);
    }

    #[tokio::test]
    async fn malformed_requests_never_emit_a_response_header() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let before = f.saved();
        for mode in [Raw::Extra, Raw::Truncated, Raw::NoProof] {
            let (s, _) = raw_roundtrip(&f, mode).await;
            let error = s.unwrap_err();
            if matches!(mode, Raw::Extra) {
                assert_eq!(error.to_string(), "unexpected trailing demo session data");
            }
            assert_ne!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(f.saved(), before);
        }
    }

    #[tokio::test]
    async fn parallel_session_rejected_and_idle_session_releases_permit_at_deadline() {
        use crate::demo_payload_session::test_io::Duplex;
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let before = f.saved();
        let remote = f.client.public().to_peer_id();
        let local = f.host.public().to_peer_id();
        let (a, b) = tokio::io::duplex(128);
        let mut a = Duplex(a);
        let mut b = Duplex(b);
        let end = Instant::now() + Duration::from_secs(2);
        let first = async { serve_until(&mut b, f.policy.clone(), remote, local, end).await };
        let second = async {
            a.write_all(BEGIN).await.unwrap();
            a.flush().await.unwrap();
            wire::read_magic(&mut a, CHALLENGE).await.unwrap();
            let mut challenge = [0; 32];
            a.read_exact(&mut challenge).await.unwrap();
            let (c, _other) = tokio::io::duplex(128);
            let mut c = Duplex(c);
            let error = serve(&mut c, f.policy.clone(), remote, local)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "DHRF server busy");
            // Keep the first stream open without sending a proof. It must
            // terminate at its own deadline, not because of client EOF.
            assert_eq!(SESSIONS.available_permits(), 0);
            a
        };
        let (result, _open_stream) = tokio::join!(first, second);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(SESSIONS.available_permits(), 1);
        assert_eq!(f.saved(), before);
        let (s, c) = f.run(&f.client, local, 0).await;
        s.unwrap();
        assert_eq!(c.unwrap(), f.record);
    }

    #[tokio::test]
    async fn cancelled_waiter_cannot_release_running_worker_permit() {
        let _guard = TESTS.lock().await;
        let permit = SESSIONS.try_acquire().unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let end = wire::deadline().unwrap();
        let task = tokio::spawn(read_job(permit, end, move || {
            started_tx
                .send(())
                .map_err(|_| invalid("test waiter lost"))?;
            release_rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(io::Error::other)?;
            Ok(vec![1])
        }));
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(SESSIONS.try_acquire().is_err());
        release_tx.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(5), SESSIONS.acquire())
            .await
            .unwrap()
            .unwrap();
        let (bytes, retained) = read_job(permit, wire::deadline().unwrap(), || Ok(vec![2]))
            .await
            .unwrap();
        assert_eq!(bytes, vec![2]);
        assert!(SESSIONS.try_acquire().is_err());
        drop(retained);
        assert_eq!(SESSIONS.available_permits(), 1);
    }

    #[tokio::test]
    async fn alternate_multi_replica_fetch_without_first_replica_online() {
        use crate::replica_lab::MultiTicket;
        use crate::replica_lab_node::prepare_multi_fetch;
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let first = Keypair::generate_ed25519().public().to_peer_id();
        let host = Keypair::generate_ed25519();
        let receiver = host.public().to_peer_id();
        let client = Keypair::generate_ed25519();
        let client_id = client.public().to_peer_id();
        let sender = Keypair::generate_ed25519().public().to_peer_id();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let context = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = replica_membership::issue(
            &context,
            &[
                Member {
                    peer: first,
                    store: true,
                    catch_up: false,
                },
                Member {
                    peer: receiver,
                    store: true,
                    catch_up: false,
                },
            ],
            &key,
        )
        .unwrap();
        let membership_hash = *blake3::hash(&roster).as_bytes();
        let authority = key.verifying_key().to_bytes();
        let membership =
            VerifiedMembership::verify(&roster, context, &membership_hash, &authority).unwrap();
        let policy = PayloadPolicy {
            profile: 0,
            manifest: [2; 32],
            envelope: [3; 32],
        };
        let genesis = Head::initial(&membership, receiver, policy).unwrap();
        let root = dir.path().join("alternate");
        let grant = replica_grant::issue(
            &membership
                .grant_scope(&receiver, Permission::Store)
                .unwrap(),
            100,
            250,
            &key,
        )
        .unwrap();
        let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16];
        record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        record[6..38].fill(7);
        record[38..46].copy_from_slice(&1u64.to_be_bytes());
        record[47..79].fill(2);
        record[79] = 1;
        record[88..120].fill(4);
        record[120..152].fill(3);
        let input = Transfer {
            sender: &sender,
            permission: Permission::Store,
            grant: &grant,
            record: &record,
        };
        let op = replica_operation::issue(&genesis, &membership, &input, 110, 200, &key).unwrap();
        let approval = Approval {
            sender,
            receiver,
            permission: Permission::Store,
            operation_hash: *blake3::hash(&op).as_bytes(),
            grant_hash: *blake3::hash(&grant).as_bytes(),
            record_hash: *blake3::hash(&record).as_bytes(),
            record_len: record.len() as u32,
            sequence: 1,
        };
        let ticket = MultiTicket::new(Ticket {
            context,
            policy,
            authority,
            roster,
            membership_hash,
            approval,
        })
        .unwrap();
        let pin = *blake3::hash(ticket.text().as_bytes()).as_bytes();
        assert!(prepare_multi_fetch(
            root.clone(),
            &ticket,
            &pin,
            &membership_hash,
            first,
            client_id
        )
        .is_err());
        assert!(
            prepare_multi_fetch(root.clone(), &ticket, &pin, &[0; 32], receiver, client_id)
                .is_err()
        );
        let prepared = prepare_multi_fetch(
            root.clone(),
            &ticket,
            &pin,
            &membership_hash,
            receiver,
            client_id,
        )
        .unwrap();
        assert!(!root.exists());
        replica_journal::init(&root, &genesis).unwrap();
        replica_journal::append(
            &root,
            &genesis,
            &membership,
            genesis.hash(),
            &input,
            &receiver,
            &op,
            || Ok(150),
        )
        .unwrap();
        let f = Fixture {
            host,
            client,
            key,
            policy: prepared,
            record,
        };
        let before = f.saved();
        // Only the alternate host is listening. No contact with first.
        let (s, c) = f.run(&f.client, receiver, 0).await;
        s.unwrap();
        assert_eq!(c.unwrap(), f.record);
        assert_eq!(f.saved(), before);
        assert_eq!(
            replica_journal::load(
                &root,
                &f.policy.genesis,
                &f.policy.membership,
                &f.policy.current
            )
            .unwrap()
            .sequence(),
            1
        );
    }
}
