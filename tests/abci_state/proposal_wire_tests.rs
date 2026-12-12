use super::*;
use crate::{
    machine::checkpoint::Store, pins, request, signed, transport, validators, LABELS, X, Y,
};
use sha2::{Digest, Sha256};
use std::io::BufWriter;

const ACCEPT: &[u8] = &[5, 146, 1, 2, 8, 1];
const REJECT: &[u8] = &[5, 146, 1, 2, 8, 2];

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
fn prepare(txs: Vec<Vec<u8>>, budget: i64) -> Call {
    Call::Prepare(Prepare {
        budget,
        txs,
        commit: Some(vec![]),
        evidence: vec![],
        height: 1,
        time: Some(vec![8, 128, 226, 207, 170, 6]),
        next: vec![12; 32],
        proposer: vec![7; 20],
    })
}
fn process(txs: Vec<Vec<u8>>) -> Call {
    Call::Process(Process {
        txs,
        commit: Some(vec![]),
        evidence: vec![],
        hash: vec![13; 32],
        height: 1,
        time: Some(vec![8, 128, 226, 207, 170, 6]),
        next: vec![12; 32],
        proposer: vec![7; 20],
    })
}
fn frame(call: Call) -> Vec<u8> {
    Request { call: Some(call) }.encode_length_delimited_to_vec()
}
fn run(s: &Session<'_>, call: Call) -> Vec<u8> {
    let mut out = Vec::new();
    s.respond_proposal(&mut frame(call).as_slice(), &mut out)
        .unwrap();
    out
}
fn selected(raw: Vec<u8>) -> Vec<Vec<u8>> {
    match Response::decode_length_delimited(raw.as_slice())
        .unwrap()
        .reply
    {
        Some(Reply::Prepared(p)) => p.txs,
        _ => panic!("expected PrepareProposal response"),
    }
}

#[test]
fn go_signed_frames_and_response_vectors() {
    let (_dir, s) = lab();
    let p = prepare(vec![tx(6), tx(9)], 2048);
    let q = process(vec![tx(6)]);
    let digest = |data: Vec<u8>| format!("{:x}", Sha256::digest(data));
    assert_eq!(
        digest(frame(p.clone())),
        "493b88c7d33a427df01e4522822e3662a4439d49c4c051ef5b808c684fcc41b0"
    );
    assert_eq!(
        digest(frame(q.clone())),
        "8120cacaa65d605f54399da6e0477079449c98e2c8e0c446b212808c75d44189"
    );
    assert_eq!(
        digest(run(&s, p)),
        "37e09a9890b65dd8b98202d75ddee763192372897bec5fe60f9a8bc157c9601c"
    );
    assert_eq!(run(&s, q), ACCEPT);
    assert_eq!(run(&s, process(vec![tx(6), tx(9)])), REJECT);
}

#[test]
fn tcp_prepare_then_validate_with_flush() {
    let (_dir, s) = lab();
    let (mut client, mut peer) = transport::pair().unwrap();
    let mut output = BufWriter::new(peer.try_clone().unwrap());
    let mut exchange = |call| {
        client.write_all(&frame(call)).unwrap();
        client.write_all(&[2, 18, 0]).unwrap();
        s.respond_proposal(&mut peer, &mut output).unwrap();
        s.respond_read_only(&mut peer, &mut output).unwrap();
        let reply = transport::read_bounded(&mut client, MAX_FRAME).unwrap();
        assert_eq!(transport::read_frame(&mut client).unwrap(), [26, 0]);
        Response::decode(reply.as_slice()).unwrap().reply.unwrap()
    };
    let Reply::Prepared(p) = exchange(prepare(vec![tx(6); 8], 48000)) else {
        panic!()
    };
    assert_eq!(p.txs, [tx(6)]);
    assert_eq!(
        exchange(process(p.txs)),
        Reply::Processed(Processed { status: 1 })
    );
    assert_eq!(
        exchange(process(vec![tx(9), tx(6)])),
        Reply::Processed(Processed { status: 2 })
    );
}

#[test]
fn exact_budget_does_not_consume_skipped_slot() {
    let (_dir, s) = lab();
    let cost = tx(6).len() as i64 + 3;
    for (budget, expected) in [(0, vec![]), (cost - 1, vec![tx(9)]), (cost, vec![tx(6)])] {
        assert_eq!(
            selected(run(&s, prepare(vec![tx(6), tx(9)], budget))),
            expected
        );
    }
    assert_eq!(run(&s, process(vec![])), ACCEPT);
}

#[test]
fn large_frames_do_not_expand_the_execution_limit() {
    let (_dir, s) = lab();
    let mut txs = vec![vec![0; 743]; 63];
    txs.push(tx(6));
    let large = prepare(txs.clone(), 49152);
    assert!(frame(large.clone()).len() > 16384);
    assert_eq!(selected(run(&s, large)), [tx(6)]);
    txs.insert(0, vec![]);
    assert!(selected(run(&s, prepare(txs.clone(), 49152))).is_empty());
    assert_eq!(run(&s, process(txs)), REJECT);
    assert_eq!(run(&s, process(vec![vec![1; 744]])), REJECT);
}

#[test]
fn malformed_envelopes_never_emit_a_decision() {
    let (_dir, s) = lab();
    let mut bad = process(vec![]);
    if let Call::Process(p) = &mut bad {
        p.hash.pop();
    }
    let mut missing = prepare(vec![], 100);
    if let Call::Prepare(p) = &mut missing {
        p.commit = None;
    }
    let mut truncated = frame(process(vec![tx(6)]));
    truncated.pop();
    for raw in [
        frame(bad),
        frame(missing),
        frame(prepare(vec![], -1)),
        truncated,
        vec![2, 90, 0],
        vec![129, 128, 4],
        vec![128, 128, 128],
        vec![129, 128, 0],
        vec![0],
    ] {
        let mut out = Vec::new();
        assert!(s.respond_proposal(&mut raw.as_slice(), &mut out).is_err());
        assert!(out.is_empty());
    }
    assert_eq!(run(&s, process(vec![tx(6)])), ACCEPT);
}

#[test]
fn failed_signature_does_not_block_a_later_replacement() {
    let (_dir, s) = lab();
    let mut bad = tx(6);
    *bad.last_mut().unwrap() ^= 1;
    let input = vec![bad, tx(7)];
    assert_eq!(run(&s, process(input.clone())), REJECT);
    assert_eq!(selected(run(&s, prepare(input, 2048))), [tx(7)]);
}

#[test]
fn preview_cannot_publish_or_override_finalization() {
    let (dir, mut s) = lab();
    let path = dir.path().join("lab/state.dhac");
    let before = std::fs::read(&path).unwrap();
    assert_eq!(run(&s, process(vec![tx(6)])), ACCEPT);
    assert_eq!(run(&s, process(vec![tx(9)])), ACCEPT);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        s.finalize_block(1, &[1; 32], &[&tx(9), &tx(6)])
            .unwrap()
            .codes,
        [0, 1]
    );
    let mut out = Vec::new();
    assert!(s
        .respond_proposal(&mut frame(process(vec![])).as_slice(), &mut out)
        .is_err());
    assert!(out.is_empty());
    s.commit().unwrap();
    assert_eq!(run(&s, process(vec![])), REJECT);
}

#[test]
fn proposal_limit_is_separate_from_other_connections() {
    let (_dir, s) = lab();
    let raw = frame(prepare(vec![tx(6); 8], 48000));
    assert!(raw.len() > transport::LIMIT);
    let mut out = Vec::new();
    assert!(s.respond_read_only(&mut raw.as_slice(), &mut out).is_err());
    assert!(s.respond_mempool(&mut raw.as_slice(), &mut out).is_err());
    assert!(out.is_empty());
    for size in [127, 128, 4096, 16383, 16384, 65536] {
        let mut bytes = Vec::new();
        prost::encode_length_delimiter(size, &mut bytes).unwrap();
        bytes.resize(bytes.len() + size, 1);
        assert_eq!(
            transport::read_bounded(&mut bytes.as_slice(), MAX_FRAME)
                .unwrap()
                .len(),
            size
        );
    }
}

#[test]
fn managed_replacement_pins_proposal_and_obeys_budget() {
    let dir = tempfile::tempdir().unwrap();
    let entries = [(pins(X), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    let expected = tx(6);
    let mut app = Session::validator_lab(store, Some(&expected)).unwrap();
    app.init_chain(b"dh-state", 1, &validators().map(|k| (k, 1)), &entries)
        .unwrap();
    assert!(selected(run(&app, prepare(vec![expected.clone()], 2048))).is_empty());
    assert_eq!(run(&app, process(vec![expected.clone()])), REJECT);
    app.finalize_block(1, &[1; 32], &[]).unwrap();
    app.commit().unwrap();
    let second = |mut c: Call| {
        match &mut c {
            Call::Prepare(p) => p.height = 2,
            Call::Process(p) => p.height = 2,
        }
        c
    };
    let budget = expected.len() as i64 + 3;
    let low = frame(second(prepare(vec![], budget - 1)));
    let mut reply = Vec::new();
    assert!(app
        .respond_proposal(&mut low.as_slice(), &mut reply)
        .is_err());
    assert!(reply.is_empty());
    assert_eq!(
        selected(run(&app, second(prepare(vec![tx(9)], budget)))),
        vec![expected.clone()]
    );
    for candidates in [
        vec![],
        vec![tx(9)],
        vec![expected.clone(), expected.clone()],
    ] {
        assert_eq!(run(&app, second(process(candidates))), REJECT);
    }
    assert_eq!(run(&app, second(process(vec![expected.clone()]))), ACCEPT);
    app.finalize_block(2, &[2; 32], &[&expected]).unwrap();
    app.commit().unwrap();
    assert_eq!(app.check_tx(&expected).unwrap(), 1);
    assert!(app.finalize_block(3, &[3; 32], &[]).is_err());
}
