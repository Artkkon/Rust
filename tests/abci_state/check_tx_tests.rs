use super::*;
use crate::{
    machine::checkpoint::Store, pins, request, signed, transport, validators, LABELS, X, Y,
};
use sha2::{Digest, Sha256};
use std::{fs, io::BufWriter};

// CometBFT v0.38.27 abci.WriteMessage for ResponseCheckTx codes 0 and 1.
const OK: &[u8] = &[2, 0x4a, 0];
const REJECT: &[u8] = &[4, 0x4a, 2, 8, 1];

fn lab() -> (tempfile::TempDir, Session<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    let mut s = Session::new(store);
    s.init_chain(b"dh-state", 1, &validators().map(|k| (k, 1)), &entries)
        .unwrap();
    (dir, s)
}

fn tx(id: u8) -> Vec<u8> {
    let mut t = request(X, id);
    t.first = 1;
    signed(t)
}

fn frame(data: &[u8], mode: i32) -> Vec<u8> {
    Request {
        call: Some(Call::Check(Check {
            tx: data.to_vec(),
            mode,
        })),
    }
    .encode_length_delimited_to_vec()
}

fn run(s: &Session<'_>, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    s.respond_mempool(&mut &bytes[..], &mut out).unwrap();
    out
}

#[test]
fn signed_requests_match_go_and_both_modes_accept() {
    let (_dir, s) = lab();
    // Independently encoded and signed with Go crypto/ed25519, then
    // serialized by CometBFT abci.WriteMessage including the length prefix.
    for (id, mode, expected) in [
        (
            6,
            0,
            "1e03dbde1ace7221172e74996eefe6a5c317c3b7fa6e8c919b8e6e7f230393fe",
        ),
        (
            6,
            1,
            "a7284d91dee89e7724d450e61250066c4f68ff467c0d3e1a1d582ed2085e27a4",
        ),
        (
            9,
            0,
            "97939f1aa7dc3a5076aa57fec307f8fd42a91559c9d2b558c101f16ca0b7e2ad",
        ),
        (
            9,
            1,
            "ccf72bd4fcd7688b3df1a40e5ef3215c398e0b21a3726004d3403f942b47fb9f",
        ),
    ] {
        let bytes = frame(&tx(id), mode);
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), expected);
        assert_eq!(run(&s, &bytes), OK);
    }
}

#[test]
fn pipelined_tcp_responses_keep_order_and_flush() {
    let (dir, s) = lab();
    let file = dir.path().join("lab/state.dhac");
    let before = fs::read(&file).unwrap();
    let (mut client, mut peer) = transport::pair().unwrap();
    let mut bad = tx(6);
    *bad.last_mut().unwrap() ^= 1;
    let batch = [
        frame(&bad, 0),
        frame(&tx(6), 0),
        frame(&tx(9), 1),
        vec![2, 18, 0],
    ]
    .concat();
    client.write_all(&batch).unwrap();
    let mut out = BufWriter::new(peer.try_clone().unwrap());
    for _ in 0..4 {
        s.respond_mempool(&mut peer, &mut out).unwrap();
    }
    let expected = [REJECT, OK, OK, &[2, 26, 0]].concat();
    let mut got = vec![0; expected.len()];
    client.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
    assert_eq!(fs::read(file).unwrap(), before);
}

#[test]
fn recheck_sees_commit_not_pending() {
    let (_dir, mut s) = lab();
    let p = tx(6);
    let recheck = frame(&p, 1);
    assert_eq!(run(&s, &frame(&p, 0)), OK);
    assert_eq!(s.finalize_block(1, &[3; 32], &[&p]).unwrap().codes, [0]);
    assert_eq!(run(&s, &recheck), OK);
    s.commit().unwrap();
    assert_eq!(run(&s, &recheck), REJECT);
    assert_eq!(run(&s, &frame(&tx(9), 0)), REJECT);
}

#[test]
fn invalid_transactions_do_not_disclose_details() {
    let (_dir, s) = lab();
    let mut wrong = request(X, 6);
    wrong.first = 1;
    wrong.group = [77; 32];
    let mut bad = tx(9);
    *bad.last_mut().unwrap() ^= 1;
    for data in [
        vec![],
        vec![0; 744],
        b"bad".to_vec(),
        bad,
        signed(wrong),
        signed(request(X, 6)),
    ] {
        for mode in [0, 1] {
            assert_eq!(run(&s, &frame(&data, mode)), REJECT);
        }
    }
    assert_eq!(run(&s, &frame(&tx(9), 0)), OK);
}

#[test]
fn unknown_mode_and_mixed_frames_fail_without_reply() {
    let (_dir, s) = lab();
    let before = s.info().unwrap();
    for bad in [
        frame(&tx(6), 2),
        frame(&tx(6), -1),
        vec![2, 90, 0],
        vec![2, 26, 0],
        vec![4, 66, 0, 18, 0],
        vec![4, 66, 0, 66, 0],
        vec![4, 66, 2, 16, 0],
        vec![129, 32],
    ] {
        let mut out = Vec::new();
        assert!(s.respond_mempool(&mut bad.as_slice(), &mut out).is_err());
        assert!(out.is_empty());
    }
    assert_eq!(s.info().unwrap(), before);
}

#[test]
fn truncated_request_and_wrong_channel() {
    let (_dir, s) = lab();
    let bytes = frame(&tx(6), 1);
    let mut out = Vec::new();
    for end in 0..bytes.len() {
        assert!(s.respond_mempool(&mut &bytes[..end], &mut out).is_err());
    }
    assert!(s
        .respond_read_only(&mut bytes.as_slice(), &mut out)
        .is_err());
    assert!(out.is_empty());
}

#[test]
fn unavailable_session_does_not_issue_admission() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Store::create(&dir.path().join("lab"), &validators(), &[(pins(X), LABELS)]).unwrap();
    let mut s = Session::new(store);
    let data = frame(&tx(6), 0);
    let mut out = Vec::new();
    assert!(s.respond_mempool(&mut data.as_slice(), &mut out).is_err());
    assert!(s.commit().is_err());
    assert!(s.respond_mempool(&mut data.as_slice(), &mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn failed_reply_does_not_reserve_or_halt() {
    let (_dir, s) = lab();
    let data = frame(&tx(6), 0);
    let before = s.info().unwrap();
    let mut empty = &mut [][..];
    assert!(s.respond_mempool(&mut data.as_slice(), &mut empty).is_err());
    assert_eq!(s.info().unwrap(), before);
    assert_eq!(run(&s, &frame(&tx(9), 0)), OK);
}
