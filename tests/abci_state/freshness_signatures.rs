//! Synthetic keys only. No engine, RPC, tenant or validator credentials.
use super::freshness::{Attempt, Decision, Observation, Observer, Trust};
use ed25519_dalek::{Signer, SigningKey};
use std::time::Duration;

// Each synthetic signer starts with its own explicitly provisioned store.
impl Trust {
    fn fixture_reply(&self, query: &[u8], key: &SigningKey, local: Observation) -> Option<Vec<u8>> {
        let dir = tempfile::tempdir().unwrap();
        let observer = Observer::create(&dir.path().join("observer"), self, key, local).ok()?;
        observer.answer(query).ok()
    }
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
fn public(i: u8) -> [u8; 32] {
    key(i).verifying_key().to_bytes()
}
fn trust(epoch: u64) -> Trust {
    Trust::new(
        [1; 32],
        [2; 32],
        epoch,
        [3; 32],
        public(10),
        [11, 12, 13, 14, 15].map(public),
    )
    .unwrap()
}
fn head() -> Observation {
    Observation {
        height: 2,
        block: [4; 32],
        app: [5; 32],
        successor: [6; 32],
    }
}
fn start(t: &Trust) -> Attempt<'_> {
    t.begin(&key(10), head(), Duration::from_secs(60)).unwrap()
}
fn four(t: &Trust, a: &Attempt<'_>) -> Vec<Vec<u8>> {
    (11..15)
        .map(|i| t.fixture_reply(a.query(), &key(i), head()).unwrap())
        .collect()
}

#[test]
fn separate_pinned_keys_and_epoch_are_mandatory() {
    let valid = [11, 12, 13, 14, 15].map(public);
    for bad in [public(10), public(11), [0; 32], [255; 32]] {
        let mut keys = valid;
        keys[4] = bad;
        assert!(Trust::new([1; 32], [2; 32], 1, [3; 32], public(10), keys).is_none());
    }
    let t = trust(1);
    let a = start(&t);
    assert!(t.begin(&key(11), head(), Duration::from_secs(1)).is_none());
    assert!(t.fixture_reply(a.query(), &key(10), head()).is_none());
    assert!(trust(2)
        .fixture_reply(a.query(), &key(11), head())
        .is_none());
    assert!(t
        .begin(
            &key(10),
            Observation {
                height: 0,
                ..head()
            },
            Duration::from_secs(1)
        )
        .is_none());
}

#[test]
fn request_framing_and_signature_cover_every_field() {
    let t = trust(1);
    let a = start(&t);
    let q = a.query();
    assert_eq!(q.len(), 232);
    for i in [0, 32, 64, 72, 104, 136, 168, 231] {
        let mut bytes = q.to_vec();
        bytes[i] ^= 1;
        assert!(t.fixture_reply(&bytes, &key(11), head()).is_none());
    }
    assert!(t.fixture_reply(&q[..231], &key(11), head()).is_none());
    assert!(t
        .fixture_reply(&[q, &[0]].concat(), &key(11), head())
        .is_none());
    // A valid client signature under the response domain must still fail.
    let mut wrong = q[..168].to_vec();
    let sig = key(10).sign(&[b"DecentralHost/RecoveryLab/reply/v1\0".as_slice(), &wrong].concat());
    wrong.extend(sig.to_bytes());
    assert!(t.fixture_reply(&wrong, &key(11), head()).is_none());
}

#[test]
fn new_attempt_rejects_old_quorum_even_with_identical_pins() {
    let t = trust(1);
    let a = start(&t);
    let replies = four(&t, &a);
    assert_eq!(replies[0].len(), 201);
    let q = a.query().to_vec();
    assert_eq!(a.finish(&replies), Decision::Confirmed);
    let restored = trust(1);
    let b = start(&restored);
    assert_ne!(&q[32..64], &b.query()[32..64]);
    assert_eq!(b.finish(&replies), Decision::Insufficient);
}

#[test]
fn duplicate_forged_and_malformed_replies_do_not_supply_fourth_vote() {
    let t = trust(1);
    let a = start(&t);
    let mut r = four(&t, &a);
    let last = r.pop().unwrap();
    r.push(r[0].clone());
    for i in [0, 32, 41, 200] {
        let mut bad = last.clone();
        bad[i] ^= 1;
        r.push(bad);
    }
    r.push(last[..200].to_vec());
    r.push([last.as_slice(), &[0]].concat());
    assert_eq!(a.finish(&r), Decision::Insufficient);
}

#[test]
fn authenticated_veto_overrides_four_matches_in_either_order() {
    let t = trust(1);
    for (i, other) in [
        (
            15,
            Observation {
                height: 3,
                ..head()
            },
        ),
        (
            11,
            Observation {
                successor: [9; 32],
                ..head()
            },
        ),
    ] {
        let a = start(&t);
        let mut r = four(&t, &a);
        let veto = t.fixture_reply(a.query(), &key(i), other).unwrap();
        r.insert(if i == 15 { 4 } else { 0 }, veto);
        assert_eq!(a.finish(&r), Decision::Conflict);
    }
    let a = start(&t);
    let mut r = four(&t, &a);
    let mut forged = t
        .fixture_reply(
            a.query(),
            &key(15),
            Observation {
                height: 3,
                ..head()
            },
        )
        .unwrap();
    forged[200] ^= 1;
    r.push(forged);
    r.push(
        t.fixture_reply(
            a.query(),
            &key(15),
            Observation {
                height: 1,
                ..head()
            },
        )
        .unwrap(),
    );
    assert_eq!(a.finish(&r), Decision::Confirmed);
}

#[test]
fn expiry_and_oversized_batches_fail_closed() {
    let t = trust(1);
    assert!(t.begin(&key(10), head(), Duration::ZERO).is_none());
    let a = t.begin(&key(10), head(), Duration::from_millis(1)).unwrap();
    let r = four(&t, &a);
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(a.finish(&r), Decision::Expired);
    let a = start(&t);
    let mut r = four(&t, &a);
    r.resize(11, vec![]);
    assert_eq!(a.finish(&r), Decision::Overflow);
}

#[test]
fn same_challenge_different_signed_candidate_cannot_reuse_replies() {
    let t = trust(1);
    let attempt = start(&t);
    let mut alternate = attempt.query()[..168].to_vec();
    alternate[104] ^= 1; // AppHash only. The client and nonce stay the same.
    let sig = key(10).sign(
        &[
            b"DecentralHost/RecoveryLab/query/v1\0".as_slice(),
            &alternate,
        ]
        .concat(),
    );
    alternate.extend(sig.to_bytes());
    let replies: Vec<_> = (11..16)
        .map(|i| t.fixture_reply(&alternate, &key(i), head()).unwrap())
        .collect();
    assert_eq!(attempt.finish(&replies), Decision::Insufficient);
}

fn next_head() -> Observation {
    Observation {
        height: 3,
        block: head().successor,
        app: [7; 32],
        successor: [8; 32],
    }
}

#[test]
fn durable_observer_rejects_rewinds_forks_and_skips() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("observer");
    let t = trust(1);
    let signer = key(11);
    let open = || Observer::reopen(&root, &t, &signer);
    assert!(open().is_err());
    let observer = Observer::create(&root, &t, &signer, head()).unwrap();
    assert!(open().is_err());
    assert!(Observer::create(&root, &t, &signer, head()).is_err());
    drop(observer.advance(next_head()).unwrap());
    let read = || std::fs::read(root.join("observation.bin")).unwrap();
    let saved = read();
    assert_eq!(saved.len(), 201);
    drop(
        open()
            .unwrap()
            .advance_observed(next_head(), |_| panic!("duplicate write"))
            .unwrap(),
    );
    for candidate in [
        head(),
        Observation {
            app: [9; 32],
            ..next_head()
        },
        Observation {
            height: 4,
            block: [9; 32],
            successor: [10; 32],
            ..next_head()
        },
        Observation {
            height: 5,
            block: [8; 32],
            successor: [10; 32],
            ..next_head()
        },
    ] {
        assert!(open().unwrap().advance(candidate).is_err());
        assert_eq!(read(), saved);
    }
    assert!(Observer::reopen(&root, &trust(2), &signer).is_err());
    assert!(Observer::reopen(&root, &t, &key(12)).is_err());
}

#[test]
fn durable_observer_checks_disk_before_every_signature() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("observer");
    let file = root.join("observation.bin");
    let t = trust(1);
    let signer = key(11);
    let query = start(&t);
    let observer = Observer::create(&root, &t, &signer, head()).unwrap();
    let old = fs::read(&file).unwrap();
    let observer = observer.advance(next_head()).unwrap();
    let saved = fs::read(&file).unwrap();
    // Even an authentic prior image conflicts with the open handle.
    fs::write(&file, old).unwrap();
    assert!(observer.answer(query.query()).is_err());
    fs::write(&file, &saved).unwrap();
    let mut broken = saved.clone();
    broken[43] ^= 1;
    fs::write(&file, &broken).unwrap();
    assert!(observer.answer(query.query()).is_err());
    assert!(observer.advance(next_head()).is_err());
    for bytes in [
        broken,
        saved[..200].to_vec(),
        [saved.as_slice(), &[0]].concat(),
    ] {
        fs::write(&file, &bytes).unwrap();
        assert!(Observer::reopen(&root, &t, &signer).is_err());
        assert_eq!(fs::read(&file).unwrap(), bytes);
    }
    fs::remove_file(&file).unwrap();
    assert!(Observer::reopen(&root, &t, &signer).is_err());
    assert!(Observer::create(&root, &t, &signer, head()).is_err());
    assert!(!file.exists());
}

#[test]
fn durable_observer_process_exit_at_publication() {
    use std::{path::Path, process::Command};
    const STAGE: &str = "DH_OBSERVER_TEST_EXIT";
    let t = trust(1);
    let signer = key(15);
    if let Ok(stage) = std::env::var(STAGE) {
        let root = Path::new("observer");
        let observer = Observer::create(root, &t, &signer, head()).unwrap();
        let _updated = observer
            .advance_observed(next_head(), |published| {
                if published == (stage == "after") {
                    std::process::exit(81);
                }
            })
            .unwrap();
        panic!("exit point missed");
    }
    for stage in ["before", "after"] {
        let dir = tempfile::tempdir().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .current_dir(dir.path())
            .env(STAGE, stage)
            .args([
                "--exact",
                "freshness_signatures::durable_observer_process_exit_at_publication",
            ])
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(81), "{child:?}");
        let observer = Observer::reopen(&dir.path().join("observer"), &t, &signer).unwrap();
        let a = start(&t);
        let mut replies = four(&t, &a);
        replies.push(observer.answer(a.query()).unwrap());
        let expected = if stage == "after" {
            Decision::Conflict
        } else {
            Decision::Confirmed
        };
        assert_eq!(a.finish(&replies), expected);
        // Retry either completes the pending advance or recognizes it.
        let observer = observer.advance(next_head()).unwrap();
        let stale = start(&t);
        let veto = observer.answer(stale.query()).unwrap();
        assert_eq!(stale.finish(&[veto]), Decision::Conflict);
    }
}

#[test]
fn durable_observer_quorum_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let t = trust(1);
    for slot in 11..=15 {
        let signer = key(slot);
        let observer =
            Observer::create(&dir.path().join(slot.to_string()), &t, &signer, head()).unwrap();
        if slot != 15 {
            drop(observer.advance(next_head()).unwrap());
        }
    }
    for (candidate, expected) in [
        (head(), Decision::Conflict),
        (next_head(), Decision::Confirmed),
    ] {
        let a = t
            .begin(&key(10), candidate, Duration::from_secs(60))
            .unwrap();
        let replies: Vec<_> = (11..=15)
            .map(|slot| {
                Observer::reopen(&dir.path().join(slot.to_string()), &t, &key(slot))
                    .unwrap()
                    .answer(a.query())
                    .unwrap()
            })
            .collect();
        assert_eq!(a.finish(&replies), expected);
    }
}
