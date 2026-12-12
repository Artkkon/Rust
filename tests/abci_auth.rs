//! Offline synthetic keys only. No tenant, validator or replica credentials.
#![forbid(unsafe_code)]
#[path = "../src/consensus/roles.rs"]
mod roles;
#[path = "../src/consensus/wire.rs"]
mod wire;
use ed25519_dalek::{Signer, SigningKey};
use roles::{Error, Pins, Roles};
use wire::{Action, Roster, Unverified};

fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
fn public(i: u8) -> [u8; 32] {
    key(i).verifying_key().to_bytes()
}

fn fixture() -> Pins<'static> {
    Pins {
        chain: b"dh-lab",
        group: [7; 32],
        slot: [8; 32],
        owner: public(1),
        current: public(2),
        next: public(3),
        cancel: public(4),
    }
}

fn unsigned(p: &Pins<'static>, replace: bool) -> Unverified<'static> {
    let action = if replace {
        Action::Replace {
            next_epoch: 2,
            next: Roster {
                labels: [1, 2, 3, 4, 6].map(|i| [i; 32]),
                authority: p.next,
            },
            owner: [0; 64],
            current: [0; 64],
            successor: [0; 64],
        }
    } else {
        Action::Cancel { cancel: [0; 64] }
    };
    Unverified {
        chain: p.chain,
        group: p.group,
        slot: p.slot,
        key_epoch: 1,
        replica_epoch: 1,
        authorization_epoch: 1,
        previous: Roster {
            labels: [1, 2, 3, 4, 5].map(|i| [i; 32]),
            authority: p.current,
        },
        operation: [9; 32],
        first: 1,
        last: 10,
        action,
    }
}

// Independent literal transcripts, without using the verification helper.
fn sign(body: &[u8], prefix: &[u8], id: u8) -> [u8; 64] {
    key(id).sign(&[prefix, body].concat()).to_bytes()
}
fn signed(mut tx: Unverified<'_>) -> Vec<u8> {
    let bytes = tx.encode().unwrap();
    match &mut tx.action {
        Action::Replace {
            owner,
            current,
            successor,
            ..
        } => {
            let body = &bytes[..711 + tx.chain.len() - 192];
            *owner = sign(body, b"DecentralHost/ABCI/lab/v1/owner\0", 1);
            *current = sign(body, b"DecentralHost/ABCI/lab/v1/current\0", 2);
            *successor = sign(body, b"DecentralHost/ABCI/lab/v1/next\0", 3);
        }
        Action::Cancel { cancel } => {
            *cancel = sign(
                &bytes[..387 + tx.chain.len() - 64],
                b"DecentralHost/ABCI/lab/v1/cancel\0",
                4,
            );
        }
    }
    tx.encode().unwrap()
}

#[test]
fn accepts_both_role_sets() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    for replace in [false, true] {
        assert_eq!(
            roles.verify_signatures(&signed(unsigned(&p, replace))),
            Ok(())
        );
    }
}

#[test]
fn checks_each_signature_and_rejects_swaps() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    for replace in [false, true] {
        let bytes = signed(unsigned(&p, replace));
        let start = bytes.len() - if replace { 192 } else { 64 };
        for offset in (start..bytes.len()).step_by(64) {
            let mut bad = bytes.clone();
            bad[offset] ^= 1;
            assert_eq!(roles.verify_signatures(&bad), Err(Error::Signature));
            bad[offset..offset + 64].fill(0);
            assert_eq!(roles.verify_signatures(&bad), Err(Error::Signature));
        }
    }
    let mut b = signed(unsigned(&p, true));
    let end = b.len();
    b[end - 128..].rotate_left(64);
    assert_eq!(roles.verify_signatures(&b), Err(Error::Signature));
}

#[test]
fn role_and_domain_are_signed() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    for (id, prefix) in [
        (1, b"DecentralHost/ABCI/lab/v1/cancel\0".as_slice()),
        (4, b"DecentralHost/ABCI/lab/v1/owner\0"),
        (4, b"DecentralHost/ABCI/lab/v2/cancel\0"),
        (4, b"DecentralHost/ABCI/lab/v1/cancel"),
    ] {
        let mut b = signed(unsigned(&p, false));
        let end = b.len() - 64;
        let sig = sign(&b[..end], prefix, id);
        b[end..].copy_from_slice(&sig);
        assert_eq!(roles.verify_signatures(&b), Err(Error::Signature));
    }
}

#[test]
fn independently_pinned_scope() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    for replace in [false, true] {
        for other in [
            Pins {
                chain: b"foreign",
                ..p.clone()
            },
            Pins {
                group: [6; 32],
                ..p.clone()
            },
            Pins {
                slot: [7; 32],
                ..p.clone()
            },
        ] {
            let b = signed(unsigned(&other, replace));
            assert_eq!(roles.verify_signatures(&b), Err(Error::Scope));
        }
    }
}

#[test]
fn attacker_cannot_supply_a_successor_key() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    let other = Pins {
        next: public(5),
        ..p.clone()
    };
    let mut b = signed(unsigned(&other, true));
    let end = b.len();
    let sig = sign(&b[..end - 192], b"DecentralHost/ABCI/lab/v1/next\0", 5);
    b[end - 64..].copy_from_slice(&sig);
    assert_eq!(Roles::new(other).unwrap().verify_signatures(&b), Ok(()));
    assert_eq!(roles.verify_signatures(&b), Err(Error::Authority));
    let alternate = Pins {
        current: public(5),
        ..p
    };
    assert_eq!(
        roles.verify_signatures(&signed(unsigned(&alternate, false))),
        Err(Error::Authority)
    );
}

#[test]
fn rejects_duplicate_weak_and_noncanonical_keys() {
    let p = fixture();
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut alias = [255; 32];
    alias[0] = 0xee;
    alias[31] = 0x7f;
    for owner in [p.current, p.next, p.cancel, [0; 32], identity, alias] {
        assert_eq!(
            Roles::new(Pins { owner, ..p.clone() }).err(),
            Some(Error::Key)
        );
    }
}

#[test]
fn body_mutation_and_wrong_framing() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    for replace in [false, true] {
        let bytes = signed(unsigned(&p, replace));
        assert_eq!(
            roles.verify_signatures(&bytes[..bytes.len() - 1]),
            Err(Error::Format)
        );
        let mut tx = wire::decode(&bytes).unwrap();
        tx.last += 1;
        assert_eq!(
            roles.verify_signatures(&tx.encode().unwrap()),
            Err(Error::Signature)
        );
        tx.last -= 1;
        if let Action::Replace { next, .. } = &mut tx.action {
            next.labels[4] = [10; 32];
            assert_eq!(
                roles.verify_signatures(&tx.encode().unwrap()),
                Err(Error::Signature)
            );
        }
    }
}

#[test]
fn rejects_noncanonical_scalar_and_weak_r() {
    let p = fixture();
    let roles = Roles::new(p.clone()).unwrap();
    let bytes = signed(unsigned(&p, false));
    let end = bytes.len();
    let mut bad = bytes.clone();
    bad[end - 32..].fill(0xff);
    assert_eq!(roles.verify_signatures(&bad), Err(Error::Signature));
    let mut weak = bytes;
    weak[end - 64..end - 32].fill(0);
    weak[end - 64] = 1;
    assert_eq!(roles.verify_signatures(&weak), Err(Error::Signature));
}

#[path = "abci_auth/cli.rs"]
mod cli;
