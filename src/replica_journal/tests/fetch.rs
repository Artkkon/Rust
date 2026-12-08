use super::*;
use crate::replica_fetch_auth::{Pending, Scope};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    time::{Duration, Instant},
};

fn committed() -> (crate::owner_file_access::PrivateTestDir, PathBuf, Fixture) {
    let dir = crate::owner_file_access::private_test_dir();
    let root = dir.path().join("journal");
    let mut f = Fixture::new();
    // Nonempty DHDR generated with owner_data::seal and checked with owner_data::open.
    // Store only its public salt/nonce/length and ciphertext/tag; the disposable DEK is gone.
    f.record.truncate(crate::dhdr_format::CONTEXT_LEN);
    f.record.extend(
        hex::decode(concat!(
            "577f250dceb030f23554f5a350e813a70a36c0dd31d007007d321c836e2f7eba",
            "5e5e2ca830491cf2a59e247f00000019",
            "2e3a0270c48828f5e195a31d0568aa83d4b65211b6cb81afc28a7d678336b997a2642385078090fef4",
        ))
        .unwrap(),
    );
    f.operation =
        replica_operation::issue(&f.genesis, &f.roster, &f.input(), 110, 200, &f.key).unwrap();
    init(&root, &f.genesis).unwrap();
    f.append(&root, 150).unwrap();
    (dir, root, f)
}

fn contents(dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), fs::read(entry.path()).unwrap())
        })
        .collect()
}

#[test]
fn fresh_fetch_of_historical_store_preserves_journal_and_receipt() {
    let (dir, root, f) = committed();
    let ticket = f.ticket();
    let receipt_scope = ticket.receipt_scope();
    let replica = Keypair::ed25519_from_bytes([13; 32]).unwrap();
    let receipt = crate::replica_receipt::issue(&receipt_scope, &replica).unwrap();
    let saved = dir.path().join("saved.dhrc");
    publish_new_private(&saved, &receipt).unwrap();
    let before = contents(&root);

    // Historical Store was valid at 110 and expired at 250. It cannot grant live access.
    assert!(f
        .roster
        .verify_grant(&f.grant, &f.receiver, Permission::Store, 250)
        .is_err());
    assert_eq!(f.fetch(&root).unwrap(), f.record);
    assert_eq!(contents(&root), before);
    assert_eq!(fs::read(&saved).unwrap(), receipt);
    crate::replica_receipt::verify(&receipt_scope, &fs::read(saved).unwrap()).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn deadline_is_checked_before_io_after_replay_and_after_payload_validation() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let (_dir, root, f) = committed();
    let before = contents(&root);
    for (live_checks, destination) in [
        (0, root.join("missing")),
        (1, root.clone()),
        (2, root.clone()),
    ] {
        let mut token = f.authorize(&f.ticket());
        let calls = Arc::new(AtomicUsize::new(0));
        let clock_calls = Arc::clone(&calls);
        let start = Instant::now();
        token.use_test_clock(move || {
            if clock_calls.fetch_add(1, Ordering::SeqCst) < live_checks {
                start
            } else {
                start + Duration::from_secs(60)
            }
        });
        assert_eq!(
            fetch_authorized(
                &destination,
                &f.genesis,
                &f.roster,
                &f.committed_hash(),
                token
            ),
            Err("fetch authorization expired")
        );
        assert_eq!(calls.load(Ordering::SeqCst), live_checks + 1);
    }
    assert_eq!(contents(&root), before);
}

#[test]
fn fetch_consumes_noncloneable_token_and_old_proof_cannot_replace_it() {
    // A Clone impl would make the marker type ambiguous and fail to compile.
    trait AmbiguousIfClone<A> {
        fn witness() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    let _ = <Authorized as AmbiguousIfClone<_>>::witness;
    let consume: fn(
        &Path,
        &Head,
        &VerifiedMembership,
        &[u8; 32],
        Authorized,
    ) -> Result<Vec<u8>, &'static str> = fetch_authorized;
    let (_dir, root, f) = committed();
    let ticket = f.ticket();
    let client = Keypair::generate_ed25519().public().to_peer_id();
    let scope = Scope::from_ticket(
        &ticket,
        blake3::hash(ticket.text().as_bytes()).as_bytes(),
        client,
    )
    .unwrap();
    let request = Pending::issue(scope.clone(), &client, &f.receiver).unwrap();
    let proof = scope.sign(request.challenge(), &f.key).unwrap();
    let token = request.authorize(&client, &f.receiver, &proof).unwrap();
    assert_eq!(
        consume(&root, &f.genesis, &f.roster, &f.committed_hash(), token).unwrap(),
        f.record
    );
    let next = Pending::issue(scope, &client, &f.receiver).unwrap();
    assert!(next.authorize(&client, &f.receiver, &proof).is_err());
}

#[test]
fn journal_and_ticket_must_describe_the_same_replica_stream() {
    let (_dir, root, f) = committed();
    let ticket = f.ticket();
    let other_peer = Keypair::generate_ed25519().public().to_peer_id();
    let different_policy = Policy {
        manifest: [8; 32],
        ..ticket.policy
    };
    let wrong_genesis = Head::initial(&f.roster, f.receiver, different_policy).unwrap();
    assert!(fetch_authorized(
        &root,
        &wrong_genesis,
        &f.roster,
        &f.committed_hash(),
        f.authorize(&ticket)
    )
    .is_err());
    assert!(fetch_authorized(
        &root,
        &f.genesis,
        &f.roster,
        f.genesis.hash(),
        f.authorize(&ticket)
    )
    .is_err());

    // Each alternate roster has a valid signature and a self-consistent genesis.
    for (context, receiver, catch_up) in [
        (
            Context {
                workload: [8; 32],
                ..ticket.context
            },
            f.receiver,
            false,
        ),
        (
            Context {
                key_epoch: 2,
                ..ticket.context
            },
            f.receiver,
            false,
        ),
        (
            Context {
                replica_epoch: 2,
                ..ticket.context
            },
            f.receiver,
            false,
        ),
        (ticket.context, other_peer, false),
        (ticket.context, f.receiver, true),
    ] {
        let roster = replica_membership::issue(
            &context,
            &[Member {
                peer: receiver,
                store: true,
                catch_up,
            }],
            &f.key,
        )
        .unwrap();
        let membership = VerifiedMembership::verify(
            &roster,
            context,
            blake3::hash(&roster).as_bytes(),
            &ticket.authority,
        )
        .unwrap();
        let genesis = Head::initial(&membership, receiver, ticket.policy).unwrap();
        assert_eq!(
            fetch_authorized(
                &root,
                &genesis,
                &membership,
                &f.committed_hash(),
                f.authorize(&ticket)
            ),
            Err("journal context differs from fetch authorization")
        );
    }
}

#[test]
fn freshly_signed_but_contradictory_ticket_cannot_read_other_bytes_or_origin() {
    let (_dir, root, f) = committed();
    let approval = f.ticket().approval;
    for alternative in [
        crate::replica_session::Approval {
            record_hash: [9; 32],
            ..approval
        },
        crate::replica_session::Approval {
            record_len: approval.record_len + 1,
            ..approval
        },
        crate::replica_session::Approval {
            grant_hash: [9; 32],
            ..approval
        },
        crate::replica_session::Approval {
            sender: Keypair::generate_ed25519().public().to_peer_id(),
            ..approval
        },
    ] {
        let ticket = crate::replica_lab::Ticket {
            approval: alternative,
            ..f.ticket()
        };
        assert!(fetch_authorized(
            &root,
            &f.genesis,
            &f.roster,
            &f.committed_hash(),
            f.authorize(&ticket)
        )
        .is_err());
    }
}

#[test]
fn newer_commit_invalidates_old_ticket_even_when_the_payload_is_identical() {
    let (_dir, root, f) = committed();
    let mut ticket = f.ticket();
    let old_token = f.authorize(&ticket);
    let current = load(&root, &f.genesis, &f.roster, &f.committed_hash()).unwrap();
    let op = replica_operation::issue(&current, &f.roster, &f.input(), 151, 210, &f.key).unwrap();
    let next = append(
        &root,
        &f.genesis,
        &f.roster,
        current.hash(),
        &f.input(),
        &f.receiver,
        &op,
        || Ok(160),
    )
    .unwrap();
    assert!(fetch_authorized(&root, &f.genesis, &f.roster, current.hash(), old_token).is_err());
    assert!(fetch_authorized(
        &root,
        &f.genesis,
        &f.roster,
        next.hash(),
        f.authorize(&ticket)
    )
    .is_err());
    // Even an owner signature over the new DHOP hash cannot make sequence 2 into sequence 1.
    ticket.approval.operation_hash = *next.hash();
    assert_eq!(
        fetch_authorized(
            &root,
            &f.genesis,
            &f.roster,
            next.hash(),
            f.authorize(&ticket)
        ),
        Err("journal commit differs from approved storage ticket")
    );

    // The pinned second operation still matches disk. Its first predecessor
    // must pass historical signature verification before the final scope check.
    let file = path(&root, 1);
    let mut damaged = fs::read(&file).unwrap();
    damaged[HEADER + f.operation.len() - 1] ^= 1;
    fs::write(file, damaged).unwrap();
    assert_eq!(
        fetch_authorized(
            &root,
            &f.genesis,
            &f.roster,
            next.hash(),
            f.authorize(&ticket)
        ),
        Err("invalid replica operation signature")
    );
}

#[test]
fn signed_operation_grant_payload_and_entry_framing_are_rechecked() {
    let (_dir, root, f) = committed();
    let file = path(&root, 1);
    let saved = fs::read(&file).unwrap();
    let (op, grant, record) = decode(&saved).unwrap();
    for offset in [
        HEADER + op.len() - 1,
        HEADER + op.len() + grant.len() - 1,
        HEADER + op.len() + grant.len() + record.len() - 1,
    ] {
        let mut bad = saved.clone();
        bad[offset] ^= 1;
        fs::write(&file, bad).unwrap();
        assert!(f.fetch(&root).is_err());
    }
    fs::write(&file, &saved[..HEADER - 1]).unwrap();
    assert!(f.fetch(&root).is_err());
    fs::remove_file(file).unwrap();
    assert!(f.fetch(&root).is_err());
}

#[test]
fn missing_or_locked_journal_fails_without_creation_or_repair() {
    let (dir, root, f) = committed();
    let missing = dir.path().join("absent");
    assert!(f.fetch(&missing).is_err());
    assert!(!missing.exists());
    let guard = lock(&root, &f.genesis).unwrap();
    assert_eq!(f.fetch(&root), Err("replica journal locked or unsafe"));
    drop(guard);
    assert_eq!(f.fetch(&root).unwrap(), f.record);
    fs::remove_file(root.join(LOCK)).unwrap();
    assert_eq!(f.fetch(&root), Err("missing replica journal lock"));
    assert!(ProcessLock::acquire_existing(&root.join(LOCK)).is_err());
    assert!(!root.join(LOCK).exists());
}
