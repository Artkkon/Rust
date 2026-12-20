use super::{
    machine::checkpoint::{Head, Store},
    pins, request, signed, validators, Machine, LABELS, X, Y,
};
use std::{fs, path::Path, process::Command};

fn fresh(root: &Path) -> Store<'static> {
    Store::create(root, &validators(), &[(pins(X), LABELS), (pins(Y), LABELS)]).unwrap()
}

fn open(root: &Path, head: Head) -> std::io::Result<Store<'static>> {
    Store::reopen(
        root,
        &validators(),
        &[(pins(X), LABELS), (pins(Y), LABELS)],
        head,
    )
}

fn tx(slot: [u8; 32], id: u8) -> Vec<u8> {
    let mut t = request(slot, id);
    t.first = 1;
    signed(t)
}

fn reference() -> Machine<'static> {
    Machine::new(&validators(), &[(pins(X), LABELS), (pins(Y), LABELS)]).unwrap()
}

#[test]
fn reopen_preserves_terminal_slots_and_replay_results() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let p = tx(X, 6);
    let c = tx(Y, 9);
    let (store, codes) = store.commit(1, [1; 32], &[&p, &c]).unwrap();
    assert_eq!(codes, [0, 0]);
    let head = store.head();
    drop(store);
    let store = open(&root, head).unwrap();
    let (store, codes) = store.commit(2, [2; 32], &[&c, &p]).unwrap();
    assert_eq!(codes, [1, 1]);
    let mut expected = reference();
    expected.execute(1, &[&p, &c]).unwrap();
    expected.execute(2, &[&c, &p]).unwrap();
    assert_eq!(store.head().app_hash, expected.app_hash());
}

#[test]
fn exclusive_writer_and_no_implicit_reset() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let head = store.head();
    assert!(open(&root, head).is_err());
    drop(store);
    assert!(open(&root, head).is_ok());
    fs::remove_file(root.join("state.dhac")).unwrap();
    assert!(open(&root, head).is_err());
    assert!(Store::create(&root, &validators(), &[(pins(X), LABELS)]).is_err());
    assert!(!root.join("state.dhac").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn checkpoint_retained_descriptor_does_not_extend_writer_lifetime() {
    use std::io::ErrorKind;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let head = store.head();
    let bytes = fs::read(root.join("state.dhac")).unwrap();
    let duplicate = store.duplicate_writer_for_test().unwrap();
    assert_eq!(
        open(&root, head).err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
    drop(store);
    let next = open(&root, head).expect("writer retained after checkpoint drop");
    drop(duplicate);
    assert_eq!(
        open(&root, head).err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(root.join("state.dhac")).unwrap(), bytes);
    drop(next);
    assert!(open(&root, head).is_ok());
}

#[test]
fn reject_torn_overlong_or_modified_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let head = fresh(&root).head();
    let file = root.join("state.dhac");
    let original = fs::read(&file).unwrap();
    for i in [
        0, 4, 5, 37, 69, 74, 106, 114, 115, 147, 159, 319, 351, 352, 652,
    ] {
        let mut bad = original.clone();
        bad[i] ^= 1;
        fs::write(&file, &bad).unwrap();
        assert!(open(&root, head).is_err(), "mutation at {i}");
        assert_eq!(fs::read(&file).unwrap(), bad);
    }
    for n in [0, 1, original.len() - 1, original.len() + 1, 17332] {
        let mut bad = original.clone();
        bad.resize(n, 0);
        fs::write(&file, bad).unwrap();
        assert!(open(&root, head).is_err());
    }
}

#[test]
fn reject_wrong_fixture_block_hash_and_complete_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let old = store.head();
    let file = root.join("state.dhac");
    let old_bytes = fs::read(&file).unwrap();
    let (store, _) = store.commit(1, [3; 32], &[]).unwrap();
    let head = store.head();
    drop(store);
    assert!(open(
        &root,
        Head {
            block: [4; 32],
            ..head
        }
    )
    .is_err());
    assert!(open(
        &root,
        Head {
            app_hash: [5; 32],
            ..head
        }
    )
    .is_err());
    assert!(open(&root, Head { height: 2, ..head }).is_err());
    let mut v = validators();
    v[0] = super::public(60);
    assert!(Store::reopen(&root, &v, &[(pins(X), LABELS), (pins(Y), LABELS)], head).is_err());
    fs::write(file, old_bytes).unwrap();
    assert!(open(&root, head).is_err());
    // An equally rolled-back external pin is outside the experiment's guarantees.
    assert!(open(&root, old).is_ok());
}

#[test]
fn stale_or_skipped_height_never_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let (store, _) = fresh(&root).commit(1, [1; 32], &[]).unwrap();
    let head = store.head();
    drop(store);
    for (h, id) in [(1, 2), (3, 2), (2, 0), (2, 1)] {
        assert!(open(&root, head).unwrap().commit(h, [id; 32], &[]).is_err());
    }
    assert!(open(&root, head).is_ok());
}

#[test]
fn refuse_overwriting_corruption_during_session() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let file = root.join("state.dhac");
    fs::write(&file, b"broken").unwrap();
    assert!(store.commit(1, [1; 32], &[]).is_err());
    assert_eq!(fs::read(file).unwrap(), b"broken");
}

fn crash(after: bool) {
    const CHILD: &str = "DHAX_CHECKPOINT_TEST_STAGE";
    let name = if after {
        "after_publish"
    } else {
        "before_publish"
    };
    if std::env::var(CHILD).as_deref() == Ok(name) {
        let store = fresh(Path::new("lab"));
        let _ = store
            .commit_observed(1, [1; 32], &[&tx(X, 6)], |published| {
                if published == after {
                    std::process::exit(86);
                }
            })
            .unwrap();
        panic!("exit point was skipped");
    }
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .current_dir(dir.path())
        .env(CHILD, name)
        .arg("--exact")
        .arg(format!("checkpoint_tests::{name}"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(86), "{result:?}");
    let root = dir.path().join("lab");
    let mut expected = reference();
    let p = tx(X, 6);
    if after {
        expected.execute(1, &[&p]).unwrap();
    }
    let head = Head {
        height: expected.height(),
        block: [u8::from(after); 32],
        app_hash: expected.app_hash(),
    };
    let store = open(&root, head).unwrap();
    let store = if after {
        store
    } else {
        expected.execute(1, &[&p]).unwrap();
        store.commit(1, [1; 32], &[&p]).unwrap().0
    };
    assert_eq!(store.head().app_hash, expected.app_hash());
    let (_, codes) = store.commit(2, [2; 32], &[&p]).unwrap();
    assert_eq!(codes, [1]);
}

#[test]
fn before_publish() {
    crash(false)
}
#[test]
fn after_publish() {
    crash(true)
}

#[test]
fn dhac_sequence_invalid_suffix_never_publishes_valid_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let initial = store.head();
    let valid = tx(X, 6);
    let candidate = store.preview_next([1; 32], &[&valid]).unwrap();
    // The second operation fails, but would yield the same state hash if ignored.
    let duplicate: &[&[u8]] = &[&valid, &valid];
    assert!(open(&root, initial)
        .unwrap()
        .advance(candidate, duplicate)
        .is_err());
    let reopened = open(&root, initial).unwrap();
    assert_eq!(reopened.advance(candidate, &[&valid]).unwrap(), candidate);
    assert_eq!(open(&root, candidate).unwrap().head(), candidate);
}

#[test]
fn dhac_reconcile_genesis_lock_and_exact_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = fresh(&root);
    let prior = store.head();
    let next = store.preview_next([11; 32], &[]).unwrap();
    let inspect = || {
        Store::reconcile(
            &root,
            &validators(),
            &[(pins(X), LABELS), (pins(Y), LABELS)],
            prior,
            next,
        )
    };
    assert_eq!(inspect().unwrap(), prior);
    let store = open(&root, prior).unwrap();
    assert!(inspect().is_err());
    store.advance(next, &[]).unwrap();
    assert!(open(&root, prior).is_err());
    assert_eq!(inspect().unwrap(), next);
}
