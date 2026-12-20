//! Ordered execution of synthetic, independently signed DHAX transactions.
#![forbid(unsafe_code)]
#[path = "abci_state/checkpoint_tests.rs"]
mod checkpoint_tests;
#[path = "../src/consensus/freshness.rs"]
mod freshness;
#[path = "abci_state/freshness_model.rs"]
mod freshness_model;
#[path = "abci_state/freshness_signatures.rs"]
mod freshness_signatures;
#[path = "abci_state/hash_tests.rs"]
mod hash_tests;
#[path = "abci_state/info_tests.rs"]
mod info_tests;
#[path = "abci_state/machine.rs"]
mod machine;
#[path = "abci_state/observer.rs"]
mod observer;
#[path = "abci_state/proposal_tests.rs"]
mod proposal_tests;
#[path = "abci_state/recovery.rs"]
mod recovery;
#[path = "abci_state/recovery_tests.rs"]
mod recovery_tests;
#[path = "../src/consensus/roles.rs"]
mod roles;
#[path = "abci_state/session_tests.rs"]
mod session_tests;
#[path = "../examples/abci/transport.rs"]
mod transport;
#[path = "../src/consensus/wire.rs"]
mod wire;
#[path = "../src/consensus/writer_lock.rs"]
mod writer_lock;

use ed25519_dalek::{Signer, SigningKey};
use machine::{Error, Machine, Status};
use roles::Pins;
use wire::{Action, Roster, Unverified};

type Id = [u8; 32];
const X: Id = [1; 32];
const Y: Id = [2; 32];
const LABELS: [Id; 5] = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];

fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
fn public(i: u8) -> Id {
    key(i).verifying_key().to_bytes()
}
fn validators() -> [Id; 5] {
    [50, 51, 52, 53, 54].map(public)
}
fn pins(slot: Id) -> Pins<'static> {
    let i = slot[0] * 4;
    Pins {
        chain: b"dh-state",
        group: [8; 32],
        slot,
        owner: public(i),
        current: public(i + 1),
        next: public(i + 2),
        cancel: public(i + 3),
    }
}

fn setup() -> Machine<'static> {
    let mut m = Machine::new(&validators(), &[(pins(X), LABELS), (pins(Y), LABELS)]).unwrap();
    for h in 1..10 {
        assert!(m.execute(h, &[]).unwrap().is_empty());
    }
    m
}

// Use a different operation ID and final label for each competing replacement.
fn request(slot: Id, id: u8) -> Unverified<'static> {
    let p = pins(slot);
    let action = if id == 9 {
        Action::Cancel { cancel: [0; 64] }
    } else {
        Action::Replace {
            next_epoch: 2,
            next: Roster {
                labels: [[1; 32], [2; 32], [3; 32], [4; 32], [id; 32]],
                authority: p.next,
            },
            owner: [0; 64],
            current: [0; 64],
            successor: [0; 64],
        }
    };
    Unverified {
        chain: p.chain,
        group: p.group,
        slot,
        key_epoch: 1,
        replica_epoch: 1,
        authorization_epoch: 1,
        previous: Roster {
            labels: LABELS,
            authority: p.current,
        },
        operation: [id; 32],
        first: 10,
        last: 11,
        action,
    }
}

fn signed(tx: Unverified<'_>) -> Vec<u8> {
    let mut bytes = tx.encode().unwrap();
    let i = tx.slot[0] * 4;
    let signers: &[(&str, u8)] = match tx.action {
        Action::Cancel { .. } => &[("cancel", i + 3)],
        Action::Replace { .. } => &[("owner", i), ("current", i + 1), ("next", i + 2)],
    };
    let end = bytes.len() - 64 * signers.len();
    let (body, signatures) = bytes.split_at_mut(end);
    for ((role, id), dst) in signers.iter().zip(signatures.chunks_mut(64)) {
        let mut msg = format!("DecentralHost/ABCI/lab/v1/{role}\0").into_bytes();
        msg.extend_from_slice(body);
        dst.copy_from_slice(&key(*id).sign(&msg).to_bytes());
    }
    bytes
}

#[test]
fn first_valid_replacement_wins_and_slots_are_independent() {
    let p = signed(request(X, 6));
    let q = signed(request(X, 7));
    let t = signed(request(Y, 6));
    let mut m = setup();
    assert_eq!(m.execute(10, &[&p, &p, &q, &t]).unwrap(), [0, 1, 1, 0]);
    let x = m.slot(&X).unwrap();
    assert_eq!(x.status, Status::Replaced([6; 32]));
    assert_eq!(x.labels[4], [6; 32]);
    assert_eq!(x.authority, pins(X).next);
    assert_eq!(
        (x.key_epoch, x.replica_epoch, x.authorization_epoch),
        (1, 2, 1)
    );
    assert_eq!(m.slot(&Y).unwrap().authority, pins(Y).next);
    assert_eq!(m.execute(11, &[&p, &q, &t]).unwrap(), [1, 1, 1]);
    assert_eq!(m.slot(&X), Some(x));
    let mut reverse = setup();
    assert_eq!(reverse.execute(10, &[&q, &p]).unwrap(), [0, 1]);
    assert_eq!(reverse.slot(&X).unwrap().labels[4], [7; 32]);
    assert_eq!(reverse.slot(&Y).unwrap().status, Status::Open);
}

#[test]
fn cancellation_is_terminal_and_not_retroactive() {
    let c = signed(request(X, 9));
    let p = signed(request(X, 6));
    let mut m = setup();
    let old = m.slot(&X).unwrap();
    assert_eq!(m.execute(10, &[&c, &p]).unwrap(), [0, 1]);
    assert_eq!(
        m.slot(&X).unwrap(),
        machine::Slot {
            authorization_epoch: 2,
            status: Status::Cancelled([9; 32]),
            ..old
        }
    );
    assert_eq!(m.execute(11, &[&c]).unwrap(), [1]);
    let mut reverse = setup();
    assert_eq!(reverse.execute(10, &[&p, &c]).unwrap(), [0, 1]);
    assert_eq!(reverse.slot(&X).unwrap().status, Status::Replaced([6; 32]));
}

#[test]
fn bad_signature_cannot_consume_slot() {
    let mut bad = signed(request(X, 6));
    *bad.last_mut().unwrap() ^= 1;
    let q = signed(request(X, 7));
    let mut m = setup();
    assert_eq!(m.execute(10, &[&bad, &q]).unwrap(), [1, 0]);
    assert_eq!(m.slot(&X).unwrap().status, Status::Replaced([7; 32]));
}

#[test]
fn valid_signatures_do_not_override_predecessor_or_window() {
    let mut m = setup();
    let before = m.slot(&X);
    let mut cases = Vec::new();
    for i in 0..6 {
        let mut tx = request(X, 9);
        match i {
            0 => tx.key_epoch = 2,
            1 => tx.replica_epoch = 2,
            2 => tx.authorization_epoch = 2,
            3 => tx.previous.labels[4] = [6; 32],
            4 => tx.first = 11,
            _ => {
                tx.first = 1;
                tx.last = 9;
            }
        }
        let bytes = signed(tx);
        roles::Roles::new(pins(X))
            .unwrap()
            .verify_signatures(&bytes)
            .unwrap();
        cases.push(bytes);
    }
    cases.push(signed(request([3; 32], 9)));
    let refs: Vec<_> = cases.iter().map(Vec::as_slice).collect();
    assert_eq!(m.execute(10, &refs).unwrap(), [1; 7]);
    assert_eq!(m.slot(&X), before);
    assert_eq!(m.execute(11, &[&cases[4]]).unwrap(), [0]);
}

#[test]
fn preview_never_changes_execution() {
    let p = signed(request(X, 6));
    let q = signed(request(X, 7));
    let mut m = setup();
    let mut independent = setup();
    assert!(m.accepts_proposal(10, &[&p]));
    assert!(!m.accepts_proposal(10, &[&p, &q]));
    assert_eq!(m.height(), 9);
    assert_eq!(m.slot(&X), independent.slot(&X));
    let txs: &[&[u8]] = &[&q, b"bad", &p];
    let direct = independent.execute(10, txs).unwrap();
    assert_eq!(direct, [0, 1, 1]);
    assert_eq!(m.execute(10, txs).unwrap(), direct);
    for slot in [X, Y] {
        assert_eq!(m.slot(&slot), independent.slot(&slot));
    }
}

#[test]
fn envelope_failure_does_not_publish_a_prefix() {
    let mut m = setup();
    let p = signed(request(X, 6));
    let before = m.slot(&X);
    for h in [0, 9, 11, u64::MAX] {
        assert_eq!(m.execute(h, &[&p]), Err(Error::Height));
    }
    assert_eq!(m.execute(10, &[&p, &[0; 744]]), Err(Error::Envelope));
    assert_eq!(m.execute(10, &[p.as_slice(); 65]), Err(Error::Envelope));
    assert_eq!(m.slot(&X), before);
    assert_eq!(m.height(), 9);
    assert_eq!(m.execute(10, &[&[0u8; 743][..]; 64]).unwrap(), [1; 64]);
    assert_eq!(m.height(), 10);
    assert_eq!(m.slot(&X), before);
}

#[test]
fn fixture_rejects_reuse_and_noncanonical_order() {
    let v = validators();
    let x = pins(X);
    let y = pins(Y);
    let bad = |a, b| Machine::new(&v, &[(a, LABELS), (b, LABELS)]).is_err();
    assert!(bad(x.clone(), x.clone()));
    assert!(bad(y.clone(), x.clone()));
    assert!(bad(
        x.clone(),
        Pins {
            cancel: x.owner,
            ..y.clone()
        }
    ));
    assert!(bad(
        x.clone(),
        Pins {
            next: v[0],
            ..y.clone()
        }
    ));
    assert!(bad(
        x.clone(),
        Pins {
            group: [6; 32],
            ..y.clone()
        }
    ));
    assert!(bad(
        x.clone(),
        Pins {
            chain: b"other",
            ..y
        }
    ));
    assert!(Machine::new(&v, &[]).is_err());
    assert!(Machine::new(&v, &vec![(x.clone(), LABELS); 65]).is_err());
    assert!(Machine::new(&v, &[(x, [[1; 32]; 5])]).is_err());
}

#[test]
fn cancel_requires_correct_group_and_signature_before_mutation() {
    let mut m = setup();
    let mut tx = request(X, 9);
    tx.group = [99; 32];
    let wrong_group = signed(tx);
    let valid = signed(request(X, 9));
    let mut bad = valid.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!m.accepts_proposal(10, &[&wrong_group]));
    assert_eq!(
        m.execute(10, &[&wrong_group, &bad, &valid]).unwrap(),
        [1, 1, 0]
    );
    assert_eq!(m.slot(&X).unwrap().status, Status::Cancelled([9; 32]));
}
