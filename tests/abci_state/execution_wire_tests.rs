use super::*;
use crate::{
    machine::checkpoint::{Head, Store},
    pins, request, signed, transport, validators, LABELS, X, Y,
};
use sha2::{Digest, Sha256};
use std::fs;

const COMMIT: &[u8] = &[2, 90, 0];
const COMMITTED: &[u8] = &[2, 98, 0];

fn lab() -> (tempfile::TempDir, Session<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    let mut s = Session::new(store);
    s.init_chain(b"dh-state", 1, &validators().map(|k| (k, 1)), &entries)
        .unwrap();
    (dir, s)
}

fn block(height: i64, txs: Vec<Vec<u8>>) -> Finalize {
    Finalize {
        txs,
        commit: Some(vec![]),
        evidence: vec![],
        hash: vec![13; 32],
        height,
        time: Some(vec![8, 128, 226, 207, 170, 6]),
        next: vec![12; 32],
        proposer: vec![7; 20],
    }
}
fn frame(f: Finalize) -> Vec<u8> {
    Request {
        call: Some(Call::Finalize(f)),
    }
    .encode_length_delimited_to_vec()
}
fn run(s: &mut Session<'_>, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    s.respond_execution(&mut &bytes[..], &mut out).unwrap();
    out
}
fn results(bytes: &[u8]) -> Results {
    let Some(Reply::Finalize(r)) = Response::decode_length_delimited(bytes).unwrap().reply else {
        panic!()
    };
    r
}
fn refusal(s: &mut Session<'_>, raw: &[u8]) {
    let mut out = Vec::new();
    assert!(s.respond_execution(&mut &raw[..], &mut out).is_err());
    assert!(out.is_empty());
    assert!(s.info().is_err());
    assert!(s.commit().is_err());
}

#[test]
fn go_signed_finalize_and_commit_vectors() {
    let (_dir, mut s) = lab();
    for h in 1..10 {
        s.finalize_block(h, &[h as u8; 32], &[]).unwrap();
        s.commit().unwrap();
    }
    let p = signed(request(X, 6));
    let c = signed(request(Y, 9));
    let data = frame(block(10, vec![p.clone(), p, c]));
    // Go crypto/ed25519 + CometBFT v0.38.27 WriteMessage. The duplicate
    // transaction must have its own result between the two success records.
    assert_eq!(
        format!("{:x}", Sha256::digest(&data)),
        "83c96b5f0ca8df4af0ad2a4fa8075b9c01355ddac7e33552049048d0ff0c0b93"
    );
    let out = run(&mut s, &data);
    assert_eq!(out.iter().map(|b|format!("{b:02x}")).collect::<String>(),"2daa012a12001202080112002a20bf06b550b04ea90447219e3595f63014795d5d2ac2cba7a098b7f41bfdef4847");
    assert_eq!(s.info().unwrap().height, 9);
    assert_eq!(run(&mut s, COMMIT), COMMITTED);
    assert_eq!(
        s.info().unwrap().app_hash.as_slice(),
        results(&out).app_hash
    );
}

#[test]
fn tcp_commit_is_the_only_publication_point() {
    let (dir, mut s) = lab();
    let file = dir.path().join("lab/state.dhac");
    let disk = fs::read(&file).unwrap();
    let initial = s.info().unwrap();
    let (mut client, mut peer) = transport::pair().unwrap();
    let mut output = io::BufWriter::new(peer.try_clone().unwrap());
    let mut exchange = |session: &mut Session<'_>, raw: &[u8]| {
        client.write_all(raw).unwrap();
        client.write_all(&[2, 18, 0]).unwrap();
        session.respond_execution(&mut peer, &mut output).unwrap();
        session.respond_read_only(&mut peer, &mut output).unwrap();
        let reply = transport::read_frame(&mut client).unwrap();
        assert_eq!(transport::read_frame(&mut client).unwrap(), [26, 0]);
        reply
    };
    let reply = exchange(&mut s, &frame(block(1, vec![])));
    let Some(Reply::Finalize(out)) = Response::decode(reply.as_slice()).unwrap().reply else {
        panic!()
    };
    assert!(out.tx_results.is_empty());
    assert_eq!(s.info().unwrap(), initial);
    assert_eq!(fs::read(&file).unwrap(), disk);
    assert_eq!(exchange(&mut s, COMMIT), COMMITTED[1..]);
    assert_ne!(fs::read(file).unwrap(), disk);
    assert_eq!(s.info().unwrap().height, 1);
    assert_eq!(s.info().unwrap().app_hash.as_slice(), out.app_hash);
}

#[test]
fn large_block_without_preview_preserves_every_result() {
    let (_dir, mut s) = lab();
    let mut txs = vec![vec![0; 743]; 63];
    let mut p = request(X, 6);
    p.first = 1;
    txs.push(signed(p));
    let data = frame(block(1, txs));
    assert!(data.len() > 16384);
    let r = results(&run(&mut s, &data));
    assert_eq!(r.tx_results.len(), 64);
    assert!(r.tx_results[..63].iter().all(|r| r.code == 1));
    assert_eq!(r.tx_results[63].code, 0);
    assert_eq!(run(&mut s, COMMIT), COMMITTED);
}

#[test]
fn invalid_block_cannot_publish_a_prefix() {
    let mut bad = Vec::new();
    for i in 0..9 {
        let mut f = block(1, vec![]);
        match i {
            0 => f.height = 2,
            1 => f.hash.truncate(31),
            2 => f.hash.fill(0),
            3 => f.commit = None,
            4 => f.next.clear(),
            5 => f.time = None,
            6 => f.proposer.clear(),
            7 => f.txs = vec![vec![]; 65],
            _ => f.txs = vec![vec![0; 744]],
        }
        bad.push(frame(f));
    }
    for bytes in bad {
        let (dir, mut s) = lab();
        let path = dir.path().join("lab/state.dhac");
        let before = fs::read(&path).unwrap();
        refusal(&mut s, &bytes);
        assert_eq!(fs::read(path).unwrap(), before);
    }
}

#[test]
fn malformed_commit_cannot_publish_pending_state() {
    for raw in [
        &[4, 90, 0, 90, 0][..],
        &[4, 90, 2, 8, 1],
        &[2, 90],
        &[2, 26, 0],
        &[129, 128, 4],
    ] {
        let (dir, mut s) = lab();
        let file = dir.path().join("lab/state.dhac");
        let prior = fs::read(&file).unwrap();
        run(&mut s, &frame(block(1, vec![])));
        refusal(&mut s, raw);
        assert_eq!(fs::read(&file).unwrap(), prior);
    }
}

#[test]
fn out_of_order_or_repeated_execution_halts() {
    for stage in 0..3 {
        let (dir, mut s) = lab();
        let f = frame(block(1, vec![]));
        if stage >= 1 {
            run(&mut s, &f);
        }
        if stage == 2 {
            run(&mut s, COMMIT);
        }
        let path = dir.path().join("lab/state.dhac");
        let before = fs::read(&path).unwrap();
        refusal(&mut s, if stage == 1 { &f } else { COMMIT });
        assert_eq!(fs::read(path).unwrap(), before);
    }
}

#[test]
fn lost_finalize_reply_leaves_previous_head() {
    let (dir, mut s) = lab();
    let root = dir.path().join("lab");
    let old = Head {
        height: 0,
        block: [0; 32],
        app_hash: s.info().unwrap().app_hash,
    };
    let mut empty = &mut [][..];
    assert!(s
        .respond_execution(&mut frame(block(1, vec![])).as_slice(), &mut empty)
        .is_err());
    assert!(s.commit().is_err());
    drop(s);
    assert!(Store::reopen(
        &root,
        &validators(),
        &[(pins(X), LABELS), (pins(Y), LABELS)],
        old
    )
    .is_ok());
}

#[test]
fn lost_commit_ack_requires_reopen_at_published_head() {
    struct FailedFlush(Vec<u8>);
    impl Write for FailedFlush {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("simulated lost ack"))
        }
    }
    let (dir, mut s) = lab();
    let root = dir.path().join("lab");
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    let old = Head {
        height: 0,
        block: [0; 32],
        app_hash: s.info().unwrap().app_hash,
    };
    let r = results(&run(&mut s, &frame(block(1, vec![]))));
    let mut sink = FailedFlush(Vec::new());
    assert!(s.respond_execution(&mut &COMMIT[..], &mut sink).is_err());
    assert_eq!(sink.0, COMMITTED);
    assert!(s.info().is_err());
    drop(s);
    let mut expected = crate::Machine::new(&validators(), &entries).unwrap();
    expected.execute(1, &[]).unwrap();
    assert_eq!(expected.app_hash().as_slice(), r.app_hash);
    let head = Head {
        height: 1,
        block: [13; 32],
        app_hash: expected.app_hash(),
    };
    assert!(Store::reopen(&root, &validators(), &entries, old).is_err());
    let mut restarted = Session::new(Store::reopen(&root, &validators(), &entries, head).unwrap());
    assert_eq!(restarted.info().unwrap().height, 1);
    refusal(&mut restarted, COMMIT);
}
