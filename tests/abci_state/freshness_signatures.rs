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

#[cfg(target_os = "linux")]
#[test]
fn observer_retained_descriptor_does_not_extend_writer_lifetime() {
    use std::io::{ErrorKind, Read};
    use std::process::{Command, Stdio};

    const HELPER: &str = "DH_TEST_OBSERVER_INHERITED_FD";
    if std::env::var_os(HELPER).is_some() {
        // Keep the duplicate on an unused descriptor until the parent closes
        // the control pipe. No sleeps, pre_exec hooks or scheduling assumptions.
        assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("observer");
    let trust = trust(1);
    let signer = key(11);
    let reopen = || Observer::reopen(&root, &trust, &signer);
    let observer = Observer::create(&root, &trust, &signer, head()).unwrap();
    let bytes = std::fs::read(root.join("observation.bin")).unwrap();
    // Deliberately retain the same open file description across exec, modelling
    // the shorter fork-to-exec window without needing to win a race.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "freshness_signatures::observer_retained_descriptor_does_not_extend_writer_lifetime",
        ])
        .env(HELPER, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(observer.duplicate_writer_for_test().unwrap()))
        .spawn()
        .unwrap();
    assert_eq!(reopen().err().unwrap().kind(), ErrorKind::WouldBlock);
    // Invalid transitions consume the writer, exactly as in the intermittent failure.
    assert!(observer
        .advance(Observation {
            height: 7,
            ..next_head()
        })
        .is_err());
    let reacquired = reopen();
    assert!(child.try_wait().unwrap().is_none());
    assert!(child.wait().unwrap().success());
    let next = reacquired.expect("writer retained after rejected advance");
    assert_eq!(reopen().err().unwrap().kind(), ErrorKind::WouldBlock);
    assert_eq!(std::fs::read(root.join("observation.bin")).unwrap(), bytes);
    drop(next);
    assert!(reopen().is_ok());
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
        // A crash cannot acknowledge a head that never reached the named file.
        let round = t
            .begin_storage(&key(10), next_head(), Duration::from_secs(60))
            .unwrap();
        assert_eq!(observer.receipt(round.query()).is_ok(), stage == "after");
        // Retry either completes the pending advance or recognizes it.
        let observer = observer.advance(next_head()).unwrap();
        assert!(observer.receipt(round.query()).is_ok());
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

fn storage(t: &Trust) -> super::freshness::StorageRound<'_> {
    t.begin_storage(&key(10), head(), Duration::from_secs(60))
        .unwrap()
}

fn receipts(t: &Trust, query: &[u8]) -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    [11, 12, 14, 15]
        .into_iter()
        .map(|i| {
            let path = dir.path().join(i.to_string());
            let signer = key(i);
            drop(Observer::create(&path, t, &signer, head()).unwrap());
            Observer::reopen(&path, t, &signer)
                .unwrap()
                .receipt(query)
                .unwrap()
        })
        .collect()
}

#[test]
fn storage_receipts_require_four_unique_pinned_operators() {
    let t = trust(1);
    let round = storage(&t);
    let query = round.query().to_vec();
    let mut batch = receipts(&t, &query);
    assert_eq!(query.len(), 232);
    assert!(batch.iter().all(|r| r.len() == 201));
    batch.push(batch[0].clone());
    batch.reverse();
    let quorum = round.finish(&batch).unwrap();
    assert_eq!(quorum.signers_for(&query), Some(0b11011));
    let retry = storage(&t);
    assert_eq!(quorum.signers_for(retry.query()), None);
    assert_eq!(retry.finish(&batch), Err(Decision::Insufficient));
    let duplicate = storage(&t);
    let one = receipts(&t, duplicate.query()).remove(0);
    assert_eq!(duplicate.finish(&vec![one; 4]), Err(Decision::Insufficient));
}

#[test]
fn storage_receipts_reject_substitutions_and_cross_domain_signatures() {
    let t = trust(1);
    let round = storage(&t);
    let mut batch = receipts(&t, round.query());
    let fourth = batch.pop().unwrap();
    for index in [0, 32, 41, 200] {
        let mut damaged = fourth.clone();
        damaged[index] ^= 1;
        batch.push(damaged);
    }
    // Same exact body and correct operator, but signed as a read reply.
    let mut wrong = fourth[..137].to_vec();
    let sig = key(15).sign(&[b"DecentralHost/RecoveryLab/reply/v1\0".as_slice(), &wrong].concat());
    wrong.extend(sig.to_bytes());
    batch.push(wrong);
    batch.push(fourth[..200].to_vec());
    batch.push([fourth.as_slice(), &[0]].concat());
    assert_eq!(round.finish(&batch), Err(Decision::Insufficient));
}

#[test]
fn storage_receipt_requires_current_record_and_cannot_advance_it() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("observer");
    let file = root.join("observation.bin");
    let t = trust(1);
    let signer = key(11);
    let observer = Observer::create(&root, &t, &signer, head()).unwrap();
    let saved = fs::read(&file).unwrap();
    let read = start(&t);
    let round = storage(&t);
    assert!(observer.answer(round.query()).is_err());
    assert!(observer.receipt(read.query()).is_err());
    assert!(observer.receipt(storage(&trust(2)).query()).is_err());
    let next = t
        .begin_storage(&key(10), next_head(), Duration::from_secs(60))
        .unwrap();
    assert!(observer.receipt(next.query()).is_err());
    let receipt = observer.receipt(round.query()).unwrap();
    assert_eq!(receipt, observer.receipt(round.query()).unwrap());
    assert_eq!(fs::read(&file).unwrap(), saved);
    assert_eq!(read.finish(&[receipt]), Decision::Insufficient);
    let observer = observer.advance(next_head()).unwrap();
    assert!(observer.receipt(round.query()).is_err());
    assert!(observer.receipt(next.query()).is_ok());
    fs::write(&file, &saved).unwrap();
    assert!(observer.receipt(next.query()).is_err());
    assert!(observer.receipt(round.query()).is_err());
    fs::remove_file(file).unwrap();
    assert!(observer.receipt(next.query()).is_err());
}

#[test]
fn storage_receipts_check_the_entire_batch_and_deadline() {
    let t = trust(1);
    let round = storage(&t);
    let mut batch = receipts(&t, round.query());
    // Simulate a pinned operator signing a conflicting successor.
    let mut conflict = batch[0][..137].to_vec();
    conflict[105] ^= 1;
    let sig = key(11).sign(
        &[
            b"DecentralHost/RecoveryLab/storage-receipt/v1\0".as_slice(),
            &conflict,
        ]
        .concat(),
    );
    conflict.extend(sig.to_bytes());
    batch.push(conflict);
    assert_eq!(round.finish(&batch), Err(Decision::Conflict));
    let round = storage(&t);
    let mut batch = receipts(&t, round.query());
    batch.resize(11, vec![]);
    assert_eq!(round.finish(&batch), Err(Decision::Overflow));
    let round = t
        .begin_storage(&key(10), head(), Duration::from_millis(1))
        .unwrap();
    let batch = receipts(&t, round.query());
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(round.finish(&batch), Err(Decision::Expired));
}

fn archived(t: &Trust, all: bool) -> (Vec<u8>, super::freshness::StorageQuorum) {
    let round = storage(t);
    let query = round.query().to_vec();
    let mut batch = receipts(t, &query);
    if all {
        let dir = tempfile::tempdir().unwrap();
        let signer = key(13);
        let observer = Observer::create(&dir.path().join("observer"), t, &signer, head()).unwrap();
        batch.push(observer.receipt(&query).unwrap());
    }
    batch.push(batch[0].clone());
    batch.push(vec![0; 201]);
    batch.reverse();
    (query, round.finish(&batch).unwrap())
}

#[test]
fn quorum_archive_round_trip_and_no_overwrite() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let t = trust(1);
    let path = dir.path().join("record");
    let (query, quorum) = archived(&t, false);
    let pin = quorum.archive_digest();
    quorum.save(&path).unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(original.len(), 1040);
    let restored = t.reopen_archive(&path, pin, head()).unwrap();
    assert_eq!(restored, quorum);
    assert_eq!(restored.signers_for(&query), Some(0b11011));
    assert_eq!(restored.signers_for(storage(&t).query()), None);
    assert!(t.reopen_archive(&path, pin, next_head()).is_err());
    assert!(trust(2).reopen_archive(&path, pin, head()).is_err());
    let (_, other) = archived(&t, false);
    assert!(other.save(&path).is_err());
    assert!(t
        .reopen_archive(&path, other.archive_digest(), head())
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn quorum_archive_reverifies_all_frames_even_with_recomputed_digest() {
    use sha2::{Digest, Sha256};
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let t = trust(1);
    let path = dir.path().join("record");
    let (query, quorum) = archived(&t, true);
    let pin = quorum.archive_digest();
    quorum.save(&path).unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(original.len(), 1241);
    assert_eq!(
        t.reopen_archive(&path, pin, head())
            .unwrap()
            .signers_for(&query),
        Some(31)
    );
    let reject = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        let digest = Sha256::digest(bytes).into();
        assert!(t.reopen_archive(&path, digest, head()).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    };
    for index in [0, 235, 236, 436, 1240] {
        let mut changed = original.clone();
        changed[index] ^= 1;
        reject(&changed);
    }
    reject(&original[..839]);
    reject(&original[..1240]);
    reject(&[original.as_slice(), &[0]].concat());
    let mut duplicate = original.clone();
    duplicate[1040..].copy_from_slice(&original[839..1040]);
    reject(&duplicate);
    let mut unordered = original.clone();
    unordered[236..638].rotate_left(201);
    reject(&unordered);
    let mut foreign = original.clone();
    let other = storage(&t);
    foreign[236..437].copy_from_slice(&receipts(&t, other.query())[0]);
    reject(&foreign);
    // Four signatures still verify. Only the independent pin detects omission.
    fs::write(&path, &original[..1040]).unwrap();
    assert!(t.reopen_archive(&path, pin, head()).is_err());
}

#[test]
fn quorum_archive_supervisor_exit() {
    use std::{fs, path::Path, process::Command};
    const STAGE: &str = "DH_TEST_ARCHIVE_EXIT";
    let t = trust(1);
    if let Ok(stage) = std::env::var(STAGE) {
        let (_, quorum) = archived(&t, false);
        let mut pin = fs::File::create_new("pin").unwrap();
        std::io::Write::write_all(&mut pin, &quorum.archive_digest()).unwrap();
        pin.sync_all().unwrap();
        quorum
            .save_observed(Path::new("record"), |published| {
                if published == (stage == "after") {
                    std::process::exit(83);
                }
            })
            .unwrap();
        panic!("exit point missed");
    }
    for stage in ["before", "after"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let out = Command::new(std::env::current_exe().unwrap())
            .current_dir(root)
            .env(STAGE, stage)
            .args([
                "--exact",
                "freshness_signatures::quorum_archive_supervisor_exit",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(83), "{out:?}");
        let pin = fs::read(root.join("pin")).unwrap().try_into().unwrap();
        let path = root.join("record");
        let recovered = t.reopen_archive(&path, pin, head());
        if stage == "before" {
            assert!(recovered.is_err());
            assert!(!path.exists());
        } else {
            assert_eq!(recovered.unwrap().archive_digest(), pin);
        }
    }
}

#[cfg(unix)]
#[test]
fn quorum_archive_rejects_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let t = trust(1);
    let (_, quorum) = archived(&t, false);
    let path = dir.path().join("record");
    let alias = dir.path().join("alias");
    quorum.save(&path).unwrap();
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(t
        .reopen_archive(&alias, quorum.archive_digest(), head())
        .is_err());
    assert!(quorum.save(&alias).is_err());
}

#[test]
fn live_pipe_binds_nonce_candidate_client_and_frame_limit() {
    let t = trust(1);
    let mut captured = Vec::new();
    let result = t.verify_live(head(), |nonce, _| {
        let q = t.sign_read(&key(10), head(), nonce);
        captured = q.clone();
        for i in 11..15 {
            captured.extend(t.fixture_reply(&q, &key(i), head()).unwrap());
        }
        Some(captured.clone())
    });
    assert_eq!(result, Some(Decision::Confirmed));
    assert_eq!(t.verify_live(head(), |_, _| Some(captured)), None);
    for fault in 0..4 {
        assert_eq!(
            t.verify_live(head(), |nonce, _| {
                let mut query = t.sign_read(&key(10), head(), nonce);
                match fault {
                    0 => query[231] ^= 1,
                    1 => {
                        query = t.sign_read(
                            &key(10),
                            Observation {
                                app: [8; 32],
                                ..head()
                            },
                            nonce,
                        )
                    }
                    2 => query.resize(super::freshness::MAX_BATCH + 201, 0),
                    _ => query.truncate(231),
                }
                Some(query)
            }),
            None
        );
    }
}
