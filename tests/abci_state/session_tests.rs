use super::{
    machine::checkpoint::{
        session::{Error, Info, Session},
        Head, Store,
    },
    pins, public, request, signed, validators, Id, Machine, LABELS, X,
};
use std::{fs, path::Path};

fn create(root: &Path) -> Store<'static> {
    Store::create(root, &validators(), &[(pins(X), LABELS)]).unwrap()
}
fn reopen(root: &Path, head: Head) -> Session<'static> {
    Session::new(Store::reopen(root, &validators(), &[(pins(X), LABELS)], head).unwrap())
}
fn powers() -> [(Id, i64); 5] {
    validators().map(|k| (k, 1))
}
fn init(s: &mut Session<'_>) -> Result<Id, Error> {
    s.init_chain(b"dh-state", 1, &powers(), &[(pins(X), LABELS)])
}
fn ready(root: &Path) -> Session<'static> {
    let mut s = Session::new(create(root));
    init(&mut s).unwrap();
    s
}
fn replacement() -> Vec<u8> {
    let mut t = request(X, 6);
    t.first = 1;
    signed(t)
}

#[test]
fn init_chain_is_repeatable_only_at_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = create(&root);
    let initial = store.head();
    drop(store);
    let mut s = reopen(&root, initial);
    assert_eq!(init(&mut s), Ok(initial.app_hash));
    let mut v = powers();
    v.reverse();
    assert_eq!(
        s.init_chain(b"dh-state", 1, &v, &[(pins(X), LABELS)]),
        Ok(initial.app_hash)
    );
    s.finalize_block(1, &[1; 32], &[]).unwrap();
    s.commit().unwrap();
    assert_eq!(init(&mut s), Err(Error::Order));
    assert_eq!(s.info(), Err(Error::Halted));
}

#[test]
fn wrong_genesis_never_replaces_pins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let head = create(&root).head();
    for case in 0..6 {
        let mut s = reopen(&root, head);
        let mut v = powers();
        let mut p = pins(X);
        let mut h = 1;
        let mut chain: &[u8] = b"dh-state";
        match case {
            0 => v[0].1 = 2,
            1 => v[0].0 = public(70),
            2 => p.group = [22; 32],
            3 => p.next = public(60),
            4 => h = 0,
            _ => chain = b"foreign",
        }
        assert_eq!(
            s.init_chain(chain, h, &v, &[(p, LABELS)]),
            Err(Error::Genesis)
        );
        assert_eq!(init(&mut s), Err(Error::Halted));
    }
    assert_eq!(init(&mut reopen(&root, head)), Ok(head.app_hash));
}

#[test]
fn info_changes_only_after_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut s = ready(&root);
    let before = s.info().unwrap();
    let path = root.join("state.dhac");
    let disk = fs::read(&path).unwrap();
    let p = replacement();
    let out = s.finalize_block(1, &[7; 32], &[b"bad", &p, &p]).unwrap();
    assert_eq!(out.codes, [1, 0, 1]);
    let mut reference = Machine::new(&validators(), &[(pins(X), LABELS)]).unwrap();
    reference.execute(1, &[&p]).unwrap();
    assert_eq!(out.app_hash, reference.app_hash());
    assert_eq!(s.info().unwrap(), before);
    assert_eq!(fs::read(path).unwrap(), disk);
    assert_eq!(s.commit(), Ok(0));
    assert_eq!(
        s.info().unwrap(),
        Info {
            height: 1,
            app_hash: out.app_hash
        }
    );
}

#[test]
fn interrupted_finalize_replays_from_durable_height() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = create(&root);
    let head = store.head();
    let mut s = Session::new(store);
    init(&mut s).unwrap();
    let p = replacement();
    let pending = s.finalize_block(1, &[7; 32], &[&p]).unwrap();
    drop(s);
    let mut restarted = reopen(&root, head);
    init(&mut restarted).unwrap();
    assert_eq!(
        restarted.finalize_block(1, &[7; 32], &[&p]).unwrap(),
        pending
    );
    restarted.commit().unwrap();
    drop(restarted);
    let mut durable = reopen(
        &root,
        Head {
            height: 1,
            block: [7; 32],
            app_hash: pending.app_hash,
        },
    );
    assert_eq!(durable.info().unwrap().height, 1);
    let second = durable.finalize_block(2, &[8; 32], &[&p]).unwrap();
    assert_eq!(second.codes, [1]);
    durable.commit().unwrap();
    assert_eq!(durable.info().unwrap().height, 2);
}

#[test]
fn out_of_order_calls_halt_without_publishing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let head = create(&root).head();
    for case in 0..4 {
        let mut s = reopen(&root, head);
        if case != 0 {
            init(&mut s).unwrap();
        }
        if case >= 2 {
            s.finalize_block(1, &[1; 32], &[]).unwrap();
        }
        match case {
            0 | 2 => assert_eq!(s.finalize_block(1, &[2; 32], &[]), Err(Error::Order)),
            1 => assert_eq!(s.commit(), Err(Error::Order)),
            _ => assert_eq!(init(&mut s), Err(Error::Order)),
        }
        assert_eq!(s.commit(), Err(Error::Halted));
    }
    assert_eq!(reopen(&root, head).info().unwrap().height, 0);
}

#[test]
fn duplicate_commit_cannot_advance_height() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut s = ready(&root);
    let out = s.finalize_block(1, &[1; 32], &[]).unwrap();
    assert!(out.codes.is_empty());
    assert_ne!(s.info().unwrap().app_hash, out.app_hash);
    s.commit().unwrap();
    assert_eq!(s.commit(), Err(Error::Order));
    drop(s);
    let head = Head {
        height: 1,
        block: [1; 32],
        app_hash: out.app_hash,
    };
    let mut s = reopen(&root, head);
    assert_eq!(s.finalize_block(2, &[1; 32], &[]), Err(Error::Block));
}

#[test]
fn bad_block_or_envelope_cannot_be_committed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let head = create(&root).head();
    for (h, len, n) in [
        (-1, 32, 0),
        (0, 32, 0),
        (2, 32, 0),
        (1, 31, 0),
        (1, 33, 0),
        (1, 32, 65),
        (1, 32, 0),
    ] {
        let mut s = reopen(&root, head);
        init(&mut s).unwrap();
        let hash = vec![if (h, len, n) == (1, 32, 0) { 0 } else { 1 }; len];
        assert_eq!(
            s.finalize_block(h, &hash, &vec![&b"x"[..]; n]),
            Err(Error::Block)
        );
        assert_eq!(s.commit(), Err(Error::Halted));
    }
    assert_eq!(reopen(&root, head).info().unwrap().height, 0);
}

#[test]
fn changed_disk_state_blocks_commit_and_further_calls() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut s = ready(&root);
    s.finalize_block(1, &[7; 32], &[&replacement()]).unwrap();
    let file = root.join("state.dhac");
    let mut altered = fs::read(&file).unwrap();
    altered[5] ^= 1;
    fs::write(&file, &altered).unwrap();
    assert_eq!(s.commit(), Err(Error::Storage));
    assert_eq!(s.info(), Err(Error::Halted));
    assert_eq!(s.commit(), Err(Error::Halted));
    assert_eq!(fs::read(file).unwrap(), altered);
}

#[test]
fn exit_after_replace_before_ack() {
    const CHILD: &str = "DHAX_SESSION_EXIT_AFTER_REPLACE";
    if std::env::var(CHILD).as_deref() == Ok("1") {
        let mut s = ready(Path::new("lab"));
        s.finalize_block(1, &[7; 32], &[&replacement()]).unwrap();
        s.commit_observed(|published| {
            if published {
                std::process::exit(87);
            }
        })
        .unwrap();
        panic!("exit point not reached");
    }
    let dir = tempfile::tempdir().unwrap();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(dir.path())
        .env(CHILD, "1")
        .args(["--exact", "session_tests::exit_after_replace_before_ack"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(87), "{result:?}");
    let root = dir.path().join("lab");
    let mut m = Machine::new(&validators(), &[(pins(X), LABELS)]).unwrap();
    let initial = Head {
        height: 0,
        block: [0; 32],
        app_hash: m.app_hash(),
    };
    assert!(Store::reopen(&root, &validators(), &[(pins(X), LABELS)], initial).is_err());
    m.execute(1, &[&replacement()]).unwrap();
    let mut s = reopen(
        &root,
        Head {
            height: 1,
            block: [7; 32],
            app_hash: m.app_hash(),
        },
    );
    assert_eq!(s.info().unwrap().height, 1);
    assert_eq!(
        s.finalize_block(1, &[7; 32], &[&replacement()]),
        Err(Error::Block)
    );
}

#[test]
fn abci_server_rejects_invalid_tx_even_when_hash_matches_empty_block() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = create(&root);
    let initial = store.head();
    let expected = store.preview_next([11; 32], &[]).unwrap();
    let store = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], initial).unwrap();
    let mut app = Session::pinned(store, expected).unwrap();
    init(&mut app).unwrap();
    assert!(app.finalize_block(1, &[11; 32], &[b"invalid"]).is_err());
    assert!(app.commit().is_err());
    drop(app);
    drop(reopen(&root, initial));
}

#[test]
fn managed_validators_allow_only_one_empty_block() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let store = create(&root);
    let initial = store.head();
    let mut app = Session::validator_lab(store, None).unwrap();
    init(&mut app).unwrap();
    assert!(app.finalize_block(1, &[3; 32], &[&replacement()]).is_err());
    assert!(app.commit().is_err());
    drop(app);
    let store = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], initial).unwrap();
    let mut app = Session::validator_lab(store, None).unwrap();
    init(&mut app).unwrap();
    app.finalize_block(1, &[3; 32], &[]).unwrap();
    app.commit().unwrap();
    assert!(app.finalize_block(2, &[4; 32], &[]).is_err());
    assert!(app.commit().is_err());
}

#[test]
fn managed_replacement_cannot_swap_or_omit_at_execution() {
    let expected = replacement();
    let mut other = request(X, 9);
    other.first = 1;
    let other = signed(other);
    for block in [
        vec![],
        vec![other.as_slice()],
        vec![expected.as_slice(), expected.as_slice()],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("lab");
        let mut app = Session::validator_lab(create(&root), Some(&expected)).unwrap();
        init(&mut app).unwrap();
        app.finalize_block(1, &[1; 32], &[]).unwrap();
        app.commit().unwrap();
        let before = fs::read(root.join("state.dhac")).unwrap();
        assert!(app.finalize_block(2, &[2; 32], &block).is_err());
        assert!(app.commit().is_err());
        assert_eq!(fs::read(root.join("state.dhac")).unwrap(), before);
    }
}

#[test]
fn managed_cancel_only_becomes_terminal_after_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut cancel = request(X, 9);
    cancel.first = 2;
    let bytes = signed(cancel);
    let mut app = Session::validator_lab(create(&root), Some(&bytes)).unwrap();
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    let candidate = replacement();
    assert_eq!(app.check_tx(&candidate).unwrap(), 0);
    let final_block = app.finalize_block(2, &[2; 32], &[&bytes]).unwrap();
    assert_eq!(app.check_tx(&candidate).unwrap(), 0);
    app.commit().unwrap();
    assert_eq!(app.check_tx(&candidate).unwrap(), 1);
    drop(app);
    let reopened = reopen(
        &root,
        Head {
            height: 2,
            block: [2; 32],
            app_hash: final_block.app_hash,
        },
    );
    assert_eq!(reopened.check_tx(&candidate).unwrap(), 1);
    assert_eq!(reopened.check_tx(&bytes).unwrap(), 1);
}

#[test]
fn managed_offline_lost_supervisor_keeps_first_commit_and_halts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut app = Session::validator_lab(create(&root), Some(&replacement())).unwrap();
    let (head, release) = app.pause_first_commit().unwrap();
    assert!(app.pause_first_commit().is_err());
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    drop(release);
    assert!(app.commit().is_err());
    let durable = head.try_recv().unwrap();
    assert_eq!(durable.height, 1);
    assert!(app.info().is_err());
    assert!(app.finalize_block(2, &[2; 32], &[&replacement()]).is_err());
    drop(app);
    assert_eq!(reopen(&root, durable).info().unwrap().height, 1);
}

#[test]
fn managed_offline_pause_is_one_shot_and_lab_only() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let mut regular = Session::new(create(&root));
    assert!(regular.pause_first_commit().is_err());
    let second = dir.path().join("second");
    let tx = replacement();
    let mut app = Session::validator_lab(create(&second), Some(&tx)).unwrap();
    let (head, release) = app.pause_first_commit().unwrap();
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    let worker = std::thread::spawn(move || {
        app.commit().unwrap();
        app
    });
    let first = head
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert_eq!(first.block, [1; 32]);
    assert!(!worker.is_finished());
    release.send(()).unwrap();
    let mut app = worker.join().unwrap();
    app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    app.commit().unwrap();
    assert_eq!(app.info().unwrap().height, 2);
}

#[test]
fn managed_catch_up_reports_only_durable_second_commit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let tx = replacement();
    let mut app = Session::validator_lab(create(&root), Some(&tx)).unwrap();
    let report = app.report_second_commit().unwrap();
    assert!(app.report_second_commit().is_err());
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    assert!(report.try_recv().is_err());
    app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    assert!(report.try_recv().is_err());
    app.commit().unwrap();
    let h = report.try_recv().unwrap();
    assert_eq!(h.height, 2);
    assert_eq!(h.block, [2; 32]);
    drop(app);
    assert_eq!(reopen(&root, h).info().unwrap().app_hash, h.app_hash);
}

#[test]
fn managed_catch_up_wrong_tip_leaves_first_image_intact() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let (store, _) = create(&root).commit(1, [1; 32], &[]).unwrap();
    let first = store.head();
    let tx = replacement();
    let expected = store.preview_next([2; 32], &[&tx]).unwrap();
    let mut wrong = expected;
    wrong.app_hash[0] ^= 1;
    for (pin, id) in [(wrong, 2), (expected, 3)] {
        let store = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], first).unwrap();
        let mut app = Session::pinned(store, pin).unwrap();
        assert!(app.finalize_block(2, &[id; 32], &[&tx]).is_err());
        assert!(app.commit().is_err());
        drop(app);
        assert_eq!(reopen(&root, first).info().unwrap().height, 1);
    }
}

#[test]
fn managed_proof_allows_only_an_empty_successor_by_explicit_opt_in() {
    for case in ["ordinary", "nonempty", "proof"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("lab");
        let tx = replacement();
        let mut app = Session::validator_lab(create(&root), Some(&tx)).unwrap();
        let report = (case != "ordinary").then(|| app.enable_replacement_proof().unwrap());
        init(&mut app).unwrap();
        app.finalize_block(1, &[1; 32], &[]).unwrap();
        app.commit().unwrap();
        let replaced = app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
        app.commit().unwrap();
        let second = Head {
            height: 2,
            block: [2; 32],
            app_hash: replaced.app_hash,
        };
        if let Some(report) = report {
            assert_eq!(report.try_recv().unwrap(), second);
        }
        if case == "proof" {
            let third = app.finalize_block(3, &[3; 32], &[]).unwrap();
            assert!(third.codes.is_empty());
            assert_ne!(third.app_hash, second.app_hash);
            app.commit().unwrap();
            assert!(app.finalize_block(4, &[4; 32], &[]).is_err());
            drop(app);
            assert_eq!(
                reopen(
                    &root,
                    Head {
                        height: 3,
                        block: [3; 32],
                        app_hash: third.app_hash
                    }
                )
                .info()
                .unwrap()
                .height,
                3
            );
        } else {
            let extra = (case == "nonempty").then_some(tx.as_slice());
            assert!(app.finalize_block(3, &[3; 32], extra.as_slice()).is_err());
            assert!(app.commit().is_err());
            drop(app);
            assert_eq!(reopen(&root, second).info().unwrap().height, 2);
        }
    }
}

#[test]
fn managed_proof_requires_fresh_replacement_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut empty = Session::validator_lab(create(&dir.path().join("empty")), None).unwrap();
    assert!(empty.enable_replacement_proof().is_err());
    let cancel = signed(request(X, 9));
    let mut app =
        Session::validator_lab(create(&dir.path().join("cancel")), Some(&cancel)).unwrap();
    assert!(app.enable_replacement_proof().is_err());
    let tx = replacement();
    let mut proof = Session::validator_lab(create(&dir.path().join("proof")), Some(&tx)).unwrap();
    let _rx = proof.enable_replacement_proof().unwrap();
    assert!(proof.enable_replacement_proof().is_err());
    assert!(proof.pause_first_commit().is_err());
    let mut late = Session::validator_lab(create(&dir.path().join("late")), Some(&tx)).unwrap();
    init(&mut late).unwrap();
    assert!(late.enable_replacement_proof().is_err());
}

#[test]
fn managed_four_proof_requires_gate_and_stops_on_lost_release() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    let tx = replacement();
    let mut app = Session::validator_lab(create(&root), Some(&tx)).unwrap();
    assert!(app.enable_offline_proof().is_err());
    let (published, release) = app.pause_first_commit().unwrap();
    assert!(app.enable_replacement_proof().is_err());
    let second = app.enable_offline_proof().unwrap();
    assert!(app.enable_offline_proof().is_err());
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    drop(release);
    assert!(app.commit().is_err());
    let first = published.try_recv().unwrap();
    assert_eq!(first.height, 1);
    assert!(app.finalize_block(2, &[2; 32], &[&tx]).is_err());
    assert!(second.try_recv().is_err());
    drop(app);
    assert_eq!(reopen(&root, first).info().unwrap().height, 1);
}

#[test]
fn managed_verified_replay_rejects_another_valid_operation_without_publication() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fifth");
    let mut app = ready(&root);
    let initial = app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    let first = Head {
        height: 1,
        block: [1; 32],
        app_hash: initial.app_hash,
    };
    let tx = replacement();
    let target = app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    assert_eq!(target.codes, [0]);
    let second = Head {
        height: 2,
        block: [2; 32],
        app_hash: target.app_hash,
    };
    drop(app);
    let mut other = request(X, 7);
    other.first = 1;
    let other = signed(other);
    let store = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], first).unwrap();
    assert!(store.view().accepts_proposal(2, &[&other]));
    let mut pinned = Session::pinned(store, second).unwrap();
    assert!(matches!(
        pinned.finalize_block(2, &second.block, &[&other]),
        Err(Error::Block)
    ));
    assert!(pinned.commit().is_err());
    drop(pinned);
    assert_eq!(reopen(&root, first).info().unwrap().height, 1);
}

#[test]
fn managed_rejoin_proof_requires_exact_commit_then_only_empty_successor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fifth");
    let mut app = ready(&root);
    let initial = app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    let first = Head {
        height: 1,
        block: [1; 32],
        app_hash: initial.app_hash,
    };
    let tx = replacement();
    let target = app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    assert_eq!(target.codes, [0]);
    let second = Head {
        height: 2,
        block: [2; 32],
        app_hash: target.app_hash,
    };
    drop(app);

    let open = || Store::reopen(&root, &validators(), &[(pins(X), LABELS)], first).unwrap();
    for bad in [
        Head {
            block: [7; 32],
            ..second
        },
        Head {
            app_hash: [8; 32],
            ..second
        },
    ] {
        let (mut app, rx) = Session::rejoin_proof(open(), bad).unwrap();
        assert!(app.finalize_block(2, &second.block, &[&tx]).is_err());
        assert!(app.commit().is_err());
        assert!(rx.try_recv().is_err());
    }
    let (mut app, rx) = Session::rejoin_proof(open(), second).unwrap();
    app.finalize_block(2, &second.block, &[&tx]).unwrap();
    assert!(rx.try_recv().is_err());
    app.commit().unwrap();
    assert_eq!(rx.try_recv().unwrap(), second);
    assert!(app.finalize_block(3, &[3; 32], &[&tx]).is_err());
    assert!(app.commit().is_err());
    drop(app);
    let restored = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], second).unwrap();
    assert!(Session::rejoin_proof(
        restored,
        Head {
            height: 3,
            block: [3; 32],
            ..second
        }
    )
    .is_err());
}

#[test]
fn managed_restart_five_only_one_empty_fourth_block() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("lab");
    assert!(Session::resume_lab(create(&dir.path().join("genesis"))).is_err());
    let open = |head| Store::reopen(&root, &validators(), &[(pins(X), LABELS)], head).unwrap();
    let mut store = create(&root);
    for h in 1..=3 {
        let (next, _) = store.commit(h, [h as u8; 32], &[]).unwrap();
        store = next;
    }
    let third = store.head();
    drop(store);
    let mut bad = Session::resume_lab(open(third)).unwrap();
    assert!(bad.finalize_block(4, &[4; 32], &[&replacement()]).is_err());
    assert!(bad.commit().is_err());
    drop(bad);
    let mut app = Session::resume_lab(open(third)).unwrap();
    let fourth = app.finalize_block(4, &[4; 32], &[]).unwrap();
    app.commit().unwrap();
    assert!(app.finalize_block(5, &[5; 32], &[]).is_err());
    drop(app);
    let store = open(Head {
        height: 4,
        block: [4; 32],
        app_hash: fourth.app_hash,
    });
    assert!(Session::resume_lab(store).is_err());
}

#[test]
fn managed_crash_five_interruption_is_terminal_and_reopens_only_at_three() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fifth");
    let mut app = ready(&root);
    let initial = app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    let first = Head {
        height: 1,
        block: [1; 32],
        app_hash: initial.app_hash,
    };
    let tx = replacement();
    let target = app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    assert_eq!(target.codes, [0]);
    let second = Head {
        height: 2,
        block: [2; 32],
        app_hash: target.app_hash,
    };
    drop(app);

    let open = || Store::reopen(&root, &validators(), &[(pins(X), LABELS)], first).unwrap();

    assert!(Session::new(open()).interrupt_third_commit().is_err());
    let (mut app, second_report) = Session::rejoin_proof(open(), second).unwrap();
    let (published, finish) = app.interrupt_third_commit().unwrap();
    assert!(app.interrupt_third_commit().is_err());
    app.finalize_block(2, &second.block, &[&tx]).unwrap();
    app.commit().unwrap();
    assert_eq!(second_report.try_recv().unwrap(), second);
    assert!(published.try_recv().is_err());
    assert!(app.interrupt_third_commit().is_err());
    let result = app.finalize_block(3, &[3; 32], &[]).unwrap();
    assert!(published.try_recv().is_err());
    drop(finish);
    assert_eq!(app.commit(), Err(Error::Order));
    let third = published.try_recv().unwrap();
    assert_eq!(
        third,
        Head {
            height: 3,
            block: [3; 32],
            app_hash: result.app_hash
        }
    );
    assert_eq!(app.info(), Err(Error::Halted));
    assert_eq!(app.commit(), Err(Error::Halted));
    drop(app);
    assert!(Store::reopen(&root, &validators(), &[(pins(X), LABELS)], second).is_err());
    let recovered = Store::reopen(&root, &validators(), &[(pins(X), LABELS)], third).unwrap();
    assert!(!recovered.view().accepts_proposal(4, &[&tx]));
    let mut resumed = Session::resume_lab(recovered).unwrap();
    assert!(resumed.finalize_block(3, &third.block, &[]).is_err());
}

#[test]
fn managed_crash_replace_publishes_once_and_rejects_old_authority() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fifth");
    let tx = replacement();
    let mut app = Session::validator_lab(create(&root), Some(&tx)).unwrap();
    assert!(app.interrupt_replacement_commit().is_err());
    let (first_rx, release) = app.pause_first_commit().unwrap();
    let (published, finish) = app.interrupt_replacement_commit().unwrap();
    assert!(app.report_second_commit().is_err());
    assert!(app.interrupt_replacement_commit().is_err());
    assert!(app.enable_offline_proof().is_err());
    init(&mut app).unwrap();
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    release.send(()).unwrap();
    app.commit().unwrap();
    let first = first_rx.try_recv().unwrap();
    let result = app.finalize_block(2, &[2; 32], &[&tx]).unwrap();
    assert_eq!(result.codes, [0]);
    assert!(published.try_recv().is_err());
    drop(finish);
    assert_eq!(app.commit(), Err(Error::Order));
    let second = published.try_recv().unwrap();
    assert_eq!(
        second,
        Head {
            height: 2,
            block: [2; 32],
            app_hash: result.app_hash
        }
    );
    assert_eq!(app.commit(), Err(Error::Halted));
    drop(app);
    let open = |head| Store::reopen(&root, &validators(), &[(pins(X), LABELS)], head);
    assert!(open(first).is_err());
    let store = open(second).unwrap();
    let slot = store.view().slot(&X).unwrap();
    assert_eq!(slot.authority, pins(X).next);
    assert_eq!(slot.replica_epoch, 2);
    let mut cancel = request(X, 9);
    cancel.first = 1;
    let stale = signed(cancel);
    let mut control = create(&dir.path().join("control"));
    for height in 1..=2 {
        control = control.commit(height, [height as u8; 32], &[]).unwrap().0;
    }
    for candidate in [&tx, &stale] {
        assert!(control.view().accepts_proposal(3, &[candidate]));
        assert!(!store.view().accepts_proposal(3, &[candidate]));
    }
    let mut resumed = Session::resume_after_replacement(store).unwrap();
    assert!(resumed.finalize_block(2, &[2; 32], &[&tx]).is_err());
    drop(resumed);
    let mut resumed = Session::resume_after_replacement(open(second).unwrap()).unwrap();
    let next = resumed.finalize_block(3, &[3; 32], &[]).unwrap();
    resumed.commit().unwrap();
    drop(resumed);
    let third = open(Head {
        height: 3,
        block: [3; 32],
        app_hash: next.app_hash,
    })
    .unwrap();
    assert_eq!(third.view().slot(&X), Some(slot));
}

#[test]
fn managed_crash_replace_rejects_an_existing_second_commit_report() {
    let dir = tempfile::tempdir().unwrap();
    let tx = replacement();
    let mut app = Session::validator_lab(create(&dir.path().join("report")), Some(&tx)).unwrap();
    let _pause = app.pause_first_commit().unwrap();
    let _report = app.report_second_commit().unwrap();
    assert!(app.interrupt_replacement_commit().is_err());
}

#[test]
fn supervisor_exit_during_five_store_recovery() {
    const STAGE: &str = "DHAX_FIVE_RECOVERY_TEST";
    let tx = replacement();
    let mut model = Machine::new(&validators(), &[(pins(X), LABELS)]).unwrap();
    model.execute(1, &[]).unwrap();
    let prior = Head {
        height: 1,
        block: [1; 32],
        app_hash: model.app_hash(),
    };
    assert_eq!(model.execute(2, &[&tx]).unwrap(), [0]);
    let next = Head {
        height: 2,
        block: [2; 32],
        app_hash: model.app_hash(),
    };
    if let Ok(stage) = std::env::var(STAGE) {
        let root = Path::new("five");
        let writes = Store::recover_five(
            root,
            &validators(),
            &[(pins(X), LABELS)],
            prior,
            next,
            &tx,
            |i| {
                if stage == "crash" && i == 2 {
                    // All five writer locks are still held. Skip Rust destructors.
                    std::process::exit(88);
                }
                assert!(stage == "crash" || (stage == "retry" && i >= 3));
            },
        )
        .unwrap();
        assert_eq!(writes, if stage == "retry" { 2 } else { 0 });
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("five");
    fs::create_dir(&root).unwrap();
    let path = |i| root.join(format!("node{i}"));
    for i in 0..5 {
        create(&path(i)).advance(prior, &[]).unwrap();
    }
    for (stage, code) in [("crash", 88), ("retry", 0), ("done", 0)] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .current_dir(dir.path())
            .env(STAGE, stage)
            .args([
                "--exact",
                "session_tests::supervisor_exit_during_five_store_recovery",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        for i in 0..5 {
            let expected = if stage == "crash" && i >= 3 {
                prior
            } else {
                next
            };
            let store =
                Store::reopen(&path(i), &validators(), &[(pins(X), LABELS)], expected).unwrap();
            assert_eq!(store.verified_head().unwrap(), expected);
            if expected == next {
                assert_eq!(store.view().slot(&X), model.slot(&X));
                assert!(!store.view().accepts_proposal(3, &[&tx]));
            }
        }
    }
}
