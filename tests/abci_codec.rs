//! Standalone lab target. All signature and key bytes here are opaque placeholders.
#![forbid(unsafe_code)]
#[path = "../src/consensus/wire.rs"]
mod wire;
use wire::{decode, Action, Error, MAX_BYTES};

fn fixture(replace: bool, chain: &[u8]) -> Vec<u8> {
    let mut b = b"DHAX".to_vec();
    b.extend([1, if replace { 1 } else { 2 }, chain.len() as u8]);
    b.extend(chain);
    b.extend([11; 32]);
    b.extend([12; 32]);
    b.extend([0, 0, 1, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
    for label in [1, 2, 3, 4, 5, 21, 31] {
        b.extend([label; 32]);
    }
    b.extend(256u64.to_be_bytes());
    b.extend(287u64.to_be_bytes());
    if replace {
        b.extend([0, 0, 0, 4]);
        for label in [1, 2, 4, 5, 6, 22] {
            b.extend([label; 32]);
        }
        b.extend([41; 64]);
        b.extend([42; 64]);
        b.extend([43; 64]);
    } else {
        b.extend([44; 64]);
    }
    b
}

#[test]
fn independent_layout_and_round_trip() {
    assert_eq!(MAX_BYTES, 743);
    for n in 1..=32 {
        for replace in [false, true] {
            let chain = &b"Z-9abcdefghijklmnopqrstuvwxyz012"[..n];
            let b = fixture(replace, chain);
            assert_eq!(b.len(), n + if replace { 711 } else { 387 });
            let t = decode(&b).unwrap();
            assert_eq!(t.chain, chain);
            assert_eq!(
                (t.group, t.slot, t.operation),
                ([11; 32], [12; 32], [31; 32])
            );
            assert_eq!(
                (t.key_epoch, t.replica_epoch, t.authorization_epoch),
                (258, 3, 4)
            );
            assert_eq!((t.first, t.last), (256, 287));
            assert_eq!(t.previous.labels, [1, 2, 3, 4, 5].map(|i| [i; 32]));
            assert_eq!(t.previous.authority, [21; 32]);
            assert_eq!(t.encode().unwrap(), b);
            match t.action {
                Action::Replace {
                    next_epoch,
                    next,
                    owner,
                    current,
                    successor,
                } => {
                    assert!(replace);
                    assert_eq!(next_epoch, 4);
                    assert_eq!(next.labels, [1, 2, 4, 5, 6].map(|i| [i; 32]));
                    assert_eq!(next.authority, [22; 32]);
                    assert_eq!((owner, current, successor), ([41; 64], [42; 64], [43; 64]));
                }
                Action::Cancel { cancel } => {
                    assert!(!replace);
                    assert_eq!(cancel, [44; 64]);
                }
            }
        }
    }
}

#[test]
fn exact_lengths_and_discriminants() {
    for replace in [false, true] {
        let b = fixture(replace, &[b'x'; 32]);
        for end in 0..b.len() {
            assert!(decode(&b[..end]).is_err());
        }
        for (i, v) in [
            (0, 0),
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 2),
            (5, 0),
            (5, 3),
            (5, if replace { 2 } else { 1 }),
            (6, 31),
        ] {
            let mut bad = b.clone();
            bad[i] = v;
            assert!(decode(&bad).is_err());
        }
        let mut extra = b;
        extra.push(0);
        assert!(decode(&extra).is_err());
    }
    assert!(decode(&[0; 65536]).is_err());
}

#[test]
fn chain_alphabet_and_bounds() {
    for chain in [&b""[..], &[b'x'; 33], b"a_b", b"a b", b"\x00", b"\xff"] {
        assert!(decode(&fixture(false, chain)).is_err());
    }
}

// Absolute offsets below use a one-byte chain.
#[test]
fn reject_invalid_rosters_and_identifiers() {
    for (offset, value, why) in [
        (40, 0, Error::Identifier),
        (276, 0, Error::Identifier),
        (84, 0, Error::Roster),
        (116, 1, Error::Roster),
        (116, 4, Error::Roster),
        (328, 0, Error::Roster),
        (360, 1, Error::Roster),
        (360, 5, Error::Roster),
        (488, 21, Error::Successor),
    ] {
        let mut b = fixture(true, b"x");
        b[offset..offset + 32].fill(value);
        assert_eq!(decode(&b).err(), Some(why));
    }
    let mut b = fixture(true, b"x");
    b.copy_within(84..244, 328);
    assert_eq!(decode(&b).err(), Some(Error::Successor));
    let mut b = fixture(true, b"x");
    b[456..488].fill(8);
    b[424..456].fill(7);
    assert_eq!(decode(&b).err(), Some(Error::Successor));
}

#[test]
fn epochs_and_successor() {
    for offset in [72, 76, 80, 324] {
        for v in [0u32, 0x80000000, u32::MAX] {
            let mut b = fixture(true, b"x");
            b[offset..offset + 4].copy_from_slice(&v.to_be_bytes());
            assert_eq!(decode(&b).err(), Some(Error::Epoch));
        }
    }
    for (old, new, valid) in [
        (3u32, 3u32, false),
        (3, 5, false),
        (0x7ffffffe, 0x7fffffff, true),
        (0x7fffffff, 0x80000000, false),
    ] {
        let mut b = fixture(true, b"x");
        b[76..80].copy_from_slice(&old.to_be_bytes());
        b[324..328].copy_from_slice(&new.to_be_bytes());
        assert_eq!(decode(&b).is_ok(), valid);
    }
}

#[test]
fn height_window_is_inclusive() {
    let max = i64::MAX as u64;
    for (first, last, valid) in [
        (1u64, 1u64, true),
        (1, 32, true),
        (1, 33, false),
        (0, 1, false),
        (2, 1, false),
        (max, max, true),
        (max, max + 1, false),
        (u64::MAX, 0, false),
    ] {
        let mut b = fixture(false, b"x");
        b[308..316].copy_from_slice(&first.to_be_bytes());
        b[316..324].copy_from_slice(&last.to_be_bytes());
        assert_eq!(decode(&b).is_ok(), valid);
    }
}

#[test]
fn encoder_rechecks_changed_fields() {
    let b = fixture(false, b"x");
    let mut t = decode(&b).unwrap();
    t.operation = [0; 32];
    assert_eq!(t.encode().err(), Some(Error::Identifier));
    t.chain = &[b'x'; 257];
    assert_eq!(t.encode().err(), Some(Error::Length));
}

#[test]
fn structural_success_does_not_verify_signatures() {
    let mut b = fixture(true, b"x");
    b[520..].fill(0);
    assert_eq!(decode(&b).unwrap().encode().unwrap(), b);
}
