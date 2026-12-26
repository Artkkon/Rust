//! Node-side experimental upload adapter. No public listener or CLI.
use crate::demo_payload_session::{expect_eof, invalid, SESSION_LIMIT};
use crate::replica_journal;
use crate::replica_membership::VerifiedMembership;
use crate::replica_operation::{Head, Transfer};
use crate::replica_receipt;
use crate::replica_session::{Approval, READY};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{identity::Keypair, PeerId};
use std::{io, path::PathBuf};

static SESSIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[derive(Clone)]
pub(super) struct Policy {
    pub(super) root: PathBuf,
    pub(super) genesis: Head,
    pub(super) membership: VerifiedMembership,
    pub(super) current: [u8; 32],
    pub(super) approval: Approval,
}

/// All policy is supplied from local trusted state. The clock callback must
/// return current trusted Unix seconds. A cancelled blocking commit may
/// still finish; no retry or automatic pin recovery is attempted.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: Policy,
    remote: PeerId,
    local: PeerId,
    node_key: &Keypair,
    clock: fn() -> Result<u64, &'static str>,
) -> io::Result<()> {
    tokio::time::timeout(SESSION_LIMIT, async {
        let a = p.approval;
        a.validate()?;
        if remote != a.sender || local != a.receiver {
            return Err(invalid("replica upload server peer mismatch"));
        }
        let permit = SESSIONS
            .try_acquire()
            .map_err(|_| invalid("replica upload server busy"))?;
        let (op, grant) = crate::replica_session::read_control(s, &a).await?;
        let receipt_scope = a.receipt_scope(&op, &grant)?;
        replica_receipt::check_signer(&receipt_scope, node_key).map_err(invalid)?;
        p.membership
            .verify_grant(&grant, &local, a.permission, clock().map_err(invalid)?)
            .map_err(invalid)?;
        // The small exact operation/grant pins and the live grant are
        // checked before allocating the bounded payload. Full operation
        // verification and journal freshness are repeated at publication.
        s.write_all(READY).await?;
        s.flush().await?;
        let mut record = vec![0; a.record_len as usize];
        s.read_exact(&mut record).await?;
        a.check_record(&record)?;
        expect_eof(s).await?;
        crate::demo_payload_session::check_write_half(s)
            .await
            .map_err(|_| invalid("replica request stream reset before completion"))?;
        let next = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let input = Transfer {
                sender: &remote,
                permission: a.permission,
                grant: &grant,
                record: &record,
            };
            replica_journal::append(
                &p.root,
                &p.genesis,
                &p.membership,
                &p.current,
                &input,
                &local,
                &op,
                clock,
            )
            .map_err(invalid)
        })
        .await
        .map_err(|_| io::Error::other("replica commit worker stopped"))??;
        if next.sequence() != a.sequence || next.hash() != &a.operation_hash {
            return Err(invalid("replica committed head mismatch"));
        }
        let receipt = replica_receipt::issue(&receipt_scope, node_key).map_err(invalid)?;
        s.write_all(&receipt).await?;
        s.close().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "replica upload server timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_payload_transport::{bounded, dial, Listener};
    use crate::replica_grant::{self, Permission};
    use crate::replica_membership::{self, Context, Member};
    use crate::replica_operation::{self, Policy as PayloadPolicy};
    use ed25519_dalek::SigningKey;
    use std::time::Duration;

    // Serialize tests using the global experimental session permit.
    static TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    fn now() -> Result<u64, &'static str> {
        Ok(150)
    }
    struct Fixture {
        host: Keypair,
        sender: Keypair,
        policy: Policy,
        op: Vec<u8>,
        grant: Vec<u8>,
        record: Vec<u8>,
    }
    impl Fixture {
        fn new(root: PathBuf) -> Self {
            let host = Keypair::generate_ed25519();
            let sender = Keypair::generate_ed25519();
            let receiver = host.public().to_peer_id();
            let client = sender.public().to_peer_id();
            let key = SigningKey::generate(&mut rand_crypto::rng());
            let ctx = Context {
                workload: [7; 32],
                key_epoch: 1,
                replica_epoch: 1,
            };
            let bytes = replica_membership::issue(
                &ctx,
                &[Member {
                    peer: receiver,
                    store: true,
                    catch_up: false,
                }],
                &key,
            )
            .unwrap();
            let membership = VerifiedMembership::verify(
                &bytes,
                ctx,
                blake3::hash(&bytes).as_bytes(),
                key.verifying_key().as_bytes(),
            )
            .unwrap();
            let genesis = Head::initial(
                &membership,
                receiver,
                PayloadPolicy {
                    profile: 0,
                    manifest: [2; 32],
                    envelope: [3; 32],
                },
            )
            .unwrap();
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
            let len = 768 * 1024usize;
            let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16 + len];
            record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
            record[6..38].fill(7);
            record[38..46].copy_from_slice(&1u64.to_be_bytes());
            record[47..79].fill(2);
            record[79] = 1;
            record[88..120].fill(4);
            record[120..152].fill(3);
            let end = crate::dhdr_format::HEADER_LEN;
            record[end - 4..end].copy_from_slice(&(len as u32).to_be_bytes());
            let input = Transfer {
                sender: &client,
                permission: Permission::Store,
                grant: &grant,
                record: &record,
            };
            let op =
                replica_operation::issue(&genesis, &membership, &input, 110, 200, &key).unwrap();
            let approval = Approval {
                sender: client,
                receiver,
                permission: Permission::Store,
                operation_hash: *blake3::hash(&op).as_bytes(),
                grant_hash: *blake3::hash(&grant).as_bytes(),
                record_hash: *blake3::hash(&record).as_bytes(),
                record_len: record.len() as u32,
                sequence: 1,
            };
            let policy = Policy {
                root,
                current: *genesis.hash(),
                genesis,
                membership,
                approval,
            };
            Self {
                host,
                sender,
                policy,
                op,
                grant,
                record,
            }
        }
        async fn run(
            &self,
            key: &Keypair,
            mode: u8,
        ) -> (io::Result<()>, io::Result<[u8; replica_receipt::LEN]>) {
            let listener = Listener::bind(&self.host, 0).await.unwrap();
            let port = listener.port;
            let a = self.policy.approval;
            let p = self.policy.clone();
            let host = &self.host;
            let server = async move {
                listener
                    .accept(a.sender)
                    .await?
                    .exchange_replica(|mut s, remote, local| async move {
                        serve(&mut s, p, remote, local, host, now).await
                    })
                    .await
            };
            let client = async {
                let conn = dial(key, port, a.receiver).await?;
                if mode == 3 {
                    return conn
                        .exchange(|_, _, _| async { Ok([0; replica_receipt::LEN]) })
                        .await;
                }
                conn.exchange_replica(|mut s, remote, local| async move {
                    if mode == 0 {
                        crate::replica_session::client(
                            &mut s,
                            a,
                            remote,
                            local,
                            &self.op,
                            &self.grant,
                            &self.record,
                        )
                        .await
                    } else {
                        let mut record = self.record.clone();
                        if mode == 1 {
                            *record.last_mut().unwrap() ^= 1;
                        }
                        crate::replica_session::raw_upload(
                            &mut s,
                            a,
                            &self.op,
                            &self.grant,
                            &record,
                            mode == 2,
                        )
                        .await
                    }
                })
                .await
            };
            tokio::join!(
                bounded(Duration::from_secs(10), server),
                bounded(Duration::from_secs(10), client)
            )
        }
        fn empty(&self) {
            assert_eq!(
                replica_journal::load(
                    &self.policy.root,
                    &self.policy.genesis,
                    &self.policy.membership,
                    &self.policy.current
                )
                .unwrap()
                .sequence(),
                0
            );
        }
    }

    #[tokio::test]
    async fn real_noise_yamux_upload_and_replay_rejection() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let (s, c) = f.run(&f.sender, 0).await;
        s.unwrap();
        let receipt = c.unwrap();
        let scope = f.policy.approval.receipt_scope(&f.op, &f.grant).unwrap();
        replica_receipt::verify(&scope, &receipt).unwrap();
        let head = replica_journal::load(
            &f.policy.root,
            &f.policy.genesis,
            &f.policy.membership,
            &f.policy.approval.operation_hash,
        )
        .unwrap();
        assert_eq!(head.sequence(), 1);
        let saved = std::fs::read(f.policy.root.join("0000000000000001.dhcj")).unwrap();
        assert!(saved.ends_with(&f.record));
        let (s, c) = f.run(&f.sender, 0).await;
        assert!(s.is_err());
        assert!(c.is_err());
        assert_eq!(
            std::fs::read(f.policy.root.join("0000000000000001.dhcj")).unwrap(),
            saved
        );
    }

    #[tokio::test]
    async fn wrong_noise_sender_and_legacy_protocol_rejected() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let (s, c) = f.run(&Keypair::generate_ed25519(), 0).await;
        assert!(s.is_err());
        assert!(c.is_err());
        f.empty();
        let (s, c) = f.run(&f.sender, 3).await;
        assert!(s.is_err());
        assert!(c.is_err());
        f.empty();
    }

    #[tokio::test]
    async fn client_rejects_bad_receipt_even_from_pinned_noise_peer() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        let listener = Listener::bind(&f.host, 0).await.unwrap();
        let port = listener.port;
        let a = f.policy.approval;
        let server = async {
            listener
                .accept(a.sender)
                .await?
                .exchange_replica(|mut s, _, _| async move {
                    let (_op, _grant) = crate::replica_session::read_control(&mut s, &a).await?;
                    s.write_all(READY).await?;
                    s.flush().await?;
                    let mut record = vec![0; a.record_len as usize];
                    s.read_exact(&mut record).await?;
                    expect_eof(&mut s).await?;
                    s.write_all(&[0; replica_receipt::LEN]).await?;
                    s.close().await
                })
                .await
        };
        let fixture = &f;
        let client = async {
            dial(&fixture.sender, port, a.receiver)
                .await?
                .exchange_replica(|mut s, remote, local| async move {
                    crate::replica_session::client(
                        &mut s,
                        a,
                        remote,
                        local,
                        &fixture.op,
                        &fixture.grant,
                        &fixture.record,
                    )
                    .await
                })
                .await
        };
        let (_, c) = tokio::join!(
            bounded(Duration::from_secs(10), server),
            bounded(Duration::from_secs(10), client)
        );
        assert!(c.is_err());
        f.empty();
    }

    #[tokio::test]
    async fn tampered_ciphertext_and_trailing_data_never_publish() {
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let f = Fixture::new(dir.path().join("journal"));
        for mode in [1, 2] {
            let (s, c) = f.run(&f.sender, mode).await;
            assert!(s.is_err());
            assert!(c.is_err());
            f.empty();
        }
    }

    #[tokio::test]
    async fn two_multi_tickets_store_same_payload_in_separate_pinned_journals() {
        use crate::replica_lab::{MultiTicket, Ticket};
        use crate::replica_lab_node::prepare_multi_receive;
        let _guard = TESTS.lock().await;
        let dir = crate::owner_file_access::private_test_dir();
        let hosts = [Keypair::generate_ed25519(), Keypair::generate_ed25519()];
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let members: Vec<_> = hosts
            .iter()
            .map(|h| Member {
                peer: h.public().to_peer_id(),
                store: true,
                catch_up: false,
            })
            .collect();
        let ctx = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = replica_membership::issue(&ctx, &members, &key).unwrap();
        let hash = *blake3::hash(&roster).as_bytes();
        let authority = key.verifying_key().to_bytes();
        let membership = VerifiedMembership::verify(&roster, ctx, &hash, &authority).unwrap();
        let payload_policy = PayloadPolicy {
            profile: 0,
            manifest: [2; 32],
            envelope: [3; 32],
        };
        let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16];
        record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        record[6..38].fill(7);
        record[38..46].copy_from_slice(&1u64.to_be_bytes());
        record[47..79].fill(2);
        record[79] = 1;
        record[88..120].fill(4);
        record[120..152].fill(3);
        let mut receipts = Vec::new();
        let mut scopes = Vec::new();
        let mut heads = Vec::new();
        for (i, host) in hosts.into_iter().enumerate() {
            let sender = Keypair::generate_ed25519();
            let client = sender.public().to_peer_id();
            let receiver = host.public().to_peer_id();
            let genesis = Head::initial(&membership, receiver, payload_policy).unwrap();
            let grant = replica_grant::issue(
                &membership
                    .grant_scope(&receiver, Permission::Store)
                    .unwrap(),
                100,
                250,
                &key,
            )
            .unwrap();
            let input = Transfer {
                sender: &client,
                permission: Permission::Store,
                grant: &grant,
                record: &record,
            };
            let op =
                replica_operation::issue(&genesis, &membership, &input, 110, 200, &key).unwrap();
            let approval = Approval {
                sender: client,
                receiver,
                permission: Permission::Store,
                operation_hash: *blake3::hash(&op).as_bytes(),
                grant_hash: *blake3::hash(&grant).as_bytes(),
                record_hash: *blake3::hash(&record).as_bytes(),
                record_len: record.len() as u32,
                sequence: 1,
            };
            let ticket = MultiTicket::new(Ticket {
                context: ctx,
                policy: payload_policy,
                authority,
                roster: roster.clone(),
                membership_hash: hash,
                approval,
            })
            .unwrap();
            let text = ticket.text();
            let ticket =
                MultiTicket::parse(&text, blake3::hash(text.as_bytes()).as_bytes()).unwrap();
            let root = dir.path().join(format!("multi-{i}"));
            assert!(prepare_multi_receive(root.clone(), &ticket, members[1 - i].peer).is_err());
            assert!(!root.exists());
            let policy = prepare_multi_receive(root.clone(), &ticket, receiver).unwrap();
            assert!(prepare_multi_receive(root.clone(), &ticket, receiver).is_err());
            let fixture = Fixture {
                host,
                sender,
                policy,
                op,
                grant,
                record: record.clone(),
            };
            let (s, c) = fixture.run(&fixture.sender, 0).await;
            s.unwrap();
            let receipt = c.unwrap();
            let scope = ticket.receipt_scope();
            replica_receipt::verify(&scope, &receipt).unwrap();
            let p = &fixture.policy;
            let head =
                replica_journal::load(&p.root, &p.genesis, &p.membership, &approval.operation_hash)
                    .unwrap();
            assert_eq!(head.sequence(), 1);
            let saved = std::fs::read(root.join("0000000000000001.dhcj")).unwrap();
            assert!(saved.ends_with(&record));
            // An existing committed journal cannot be reset by a fresh
            // invocation with the same initial ticket.
            assert!(prepare_multi_receive(root.clone(), &ticket, receiver).is_err());
            assert_eq!(
                std::fs::read(root.join("0000000000000001.dhcj")).unwrap(),
                saved
            );
            receipts.push(receipt);
            scopes.push(scope);
            heads.push(*head.hash());
        }
        assert_ne!(heads[0], heads[1]);
        assert!(replica_receipt::verify(&scopes[0], &receipts[1]).is_err());
        assert!(replica_receipt::verify(&scopes[1], &receipts[0]).is_err());
    }
}
