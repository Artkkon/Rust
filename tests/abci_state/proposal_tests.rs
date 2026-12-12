use super::{
    machine::checkpoint::{
        session::{Error, Session},
        Store,
    },
    pins, request, signed, validators, Id, LABELS, X, Y,
};
use std::fs;

fn lab() -> (tempfile::TempDir, Session<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    let mut s = Session::new(store);
    s.init_chain(b"dh-state", 1, &validators().map(|k| (k, 1)), &entries)
        .unwrap();
    (dir, s)
}

fn tx(slot: Id, op: u8) -> Vec<u8> {
    let mut t = request(slot, op);
    t.first = 1;
    signed(t)
}

#[test]
fn advisory_check_never_reserves_or_exposes_pending_state() {
    let (_dir, mut s) = lab();
    let p = tx(X, 6);
    let q = tx(X, 7);
    assert_eq!(s.check_tx(&p), Ok(0));
    assert_eq!(s.check_tx(&q), Ok(0));
    let before = s.info().unwrap();
    assert_eq!(s.finalize_block(1, &[1; 32], &[&q]).unwrap().codes, [0]);
    assert_eq!(s.check_tx(&p), Ok(0));
    assert_eq!(s.info().unwrap(), before);
    assert_eq!(s.process_proposal(1, &[&p]), Err(Error::Order));
    assert_eq!(s.prepare_proposal(1, 4096, &[&p]), Err(Error::Order));
    s.commit().unwrap();
    assert_eq!(s.check_tx(&p), Ok(1));
    assert_eq!(s.check_tx(&q), Ok(1));
}

#[test]
fn recheck_uses_next_durable_height() {
    let (_dir, mut s) = lab();
    let mut t = request(X, 6);
    t.first = 2;
    t.last = 2;
    let p = signed(t);
    for h in 1..=2 {
        let expected = if h == 1 { 1 } else { 0 };
        assert_eq!(s.check_tx(&p), Ok(expected));
        s.finalize_block(h, &[h as u8; 32], &[]).unwrap();
        assert_eq!(s.check_tx(&p), Ok(expected));
        s.commit().unwrap();
    }
    assert_eq!(s.check_tx(&p), Ok(1));
}

#[test]
fn prepare_filters_in_order_and_process_rejects_bad_original() {
    let (dir, s) = lab();
    let disk = dir.path().join("lab/state.dhac");
    let before = fs::read(&disk).unwrap();
    let p = tx(X, 6);
    let c = tx(X, 9);
    let t = tx(Y, 7);
    let mut bad = p.clone();
    *bad.last_mut().unwrap() ^= 1;
    let input: &[&[u8]] = &[b"junk", &bad, &p, &p, &c, &t];
    assert_eq!(s.check_tx(&bad), Ok(1));
    let out = s.prepare_proposal(1, 4096, input).unwrap();
    assert_eq!(out, [p.as_slice(), t.as_slice()]);
    assert_eq!(s.process_proposal(1, input), Ok(false));
    assert_eq!(s.process_proposal(1, &out), Ok(true));
    assert_eq!(
        s.prepare_proposal(1, 4096, &[&c, &p]).unwrap(),
        [c.as_slice()]
    );
    assert_eq!(fs::read(disk).unwrap(), before);
}

#[test]
fn protobuf_budget_is_exact_and_skipped_candidate_does_not_consume_slot() {
    let (_dir, s) = lab();
    let p = tx(X, 6);
    let c = tx(X, 9);
    let y = tx(Y, 9);
    let cost = p.len() as i64 + 3;
    assert!(s.prepare_proposal(1, cost - 1, &[&p]).unwrap().is_empty());
    assert_eq!(s.prepare_proposal(1, cost, &[&p]).unwrap(), [p.as_slice()]);
    assert_eq!(
        s.prepare_proposal(1, cost - 1, &[&p, &c]).unwrap(),
        [c.as_slice()]
    );
    let both = cost + y.len() as i64 + 3;
    assert_eq!(
        s.prepare_proposal(1, both - 1, &[&p, &y]).unwrap(),
        [p.as_slice()]
    );
    assert_eq!(
        s.prepare_proposal(1, both, &[&p, &y]).unwrap(),
        [p.as_slice(), y.as_slice()]
    );
}

#[test]
fn bounded_scan_never_truncates_a_received_proposal() {
    let (_dir, s) = lab();
    let p = tx(X, 6);
    let mut candidates = vec![&b"bad"[..]; 63];
    candidates.push(&p);
    let y = tx(Y, 9);
    candidates.push(&y);
    assert_eq!(
        s.prepare_proposal(1, i64::MAX, &candidates).unwrap(),
        [p.as_slice()]
    );
    candidates.insert(0, b"bad");
    assert!(s
        .prepare_proposal(1, i64::MAX, &candidates)
        .unwrap()
        .is_empty());
    assert_eq!(s.process_proposal(1, &candidates), Ok(false));
    assert_eq!(s.process_proposal(1, &[&[0; 744]]), Ok(false));
    assert_eq!(s.check_tx(&[0; 744]), Ok(1));
}

#[test]
fn wrong_height_and_budget_are_non_mutating() {
    let (_dir, s) = lab();
    let p = tx(X, 6);
    for h in [-1, 0, 2, i64::MAX] {
        assert_eq!(s.prepare_proposal(h, 4096, &[&p]), Err(Error::Block));
        assert_eq!(s.process_proposal(h, &[]), Ok(false));
    }
    assert_eq!(s.prepare_proposal(1, -1, &[&p]), Err(Error::Block));
    assert!(s.prepare_proposal(1, 0, &[&p]).unwrap().is_empty());
    assert_eq!(s.process_proposal(1, &[]), Ok(true));
    assert_eq!(s.process_proposal(1, &[&p]), Ok(true));
}

#[test]
fn competing_rounds_are_discarded_before_execution() {
    let (_dir, mut s) = lab();
    let p = tx(X, 6);
    let q = tx(X, 7);
    assert_eq!(s.process_proposal(1, &[&p]), Ok(true));
    assert_eq!(s.process_proposal(1, &[&q]), Ok(true));
    assert_eq!(s.process_proposal(1, &[&p, &q]), Ok(false));
    let out = s.finalize_block(1, &[1; 32], &[&q, &p]).unwrap();
    assert_eq!(out.codes, [0, 1]);
    s.commit().unwrap();
    assert_eq!(s.info().unwrap().app_hash, out.app_hash);
}

#[test]
fn uninitialized_and_halted_sessions_cannot_preview() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Store::create(&dir.path().join("lab"), &validators(), &[(pins(X), LABELS)]).unwrap();
    let mut s = Session::new(store);
    let p = tx(X, 6);
    assert_eq!(s.check_tx(&p), Err(Error::Order));
    assert_eq!(s.process_proposal(1, &[]), Err(Error::Order));
    assert_eq!(s.prepare_proposal(1, 4096, &[]), Err(Error::Order));
    assert_eq!(s.commit(), Err(Error::Order));
    assert_eq!(s.check_tx(&p), Err(Error::Halted));
    assert_eq!(s.process_proposal(1, &[]), Err(Error::Halted));
    assert_eq!(s.prepare_proposal(1, 4096, &[]), Err(Error::Halted));
}
