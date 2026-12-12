use super::*;
use crate::{machine::checkpoint::Store, pins, validators, LABELS, X, Y};

fn lab() -> (tempfile::TempDir, Server<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let entries = vec![(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    (dir, Server::bind(Session::new(store), entries).unwrap())
}

use crate::{request, signed};
use std::io::Read;

const INFO: &[u8] = b"\x16\x1a\x14\x0a\x070.38.26\x10\x0b\x18\x08\x22\x052.0.0";
const COMMIT: &[u8] = &[2, 90, 0];
const FLUSH: &[u8] = &[2, 18, 0];

fn genesis() -> Vec<u8> {
    // CometBFT v0.38.27 synthetic InitChain from the pinned wire fixture.
    let hex = concat!(
        "e2022adf020a060880e2cfaa06120864682d73746174651a310a10088080c00a10ffffffffff",
        "ffffffff01120e08a08d0612040880c60a188080401a090a076564323535313922002a002226",
        "0a220a20eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee1631001",
        "22260a220a2068f4b6017d0f876a55c80a82b8388a54aad264d367269e2de8be079c935b5f96",
        "100122260a220a2017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e180",
        "80ce100122260a220a20a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9",
        "048bb869100122260a220a205e212c0980e4b39fc09721134aa02109374edfd260c0d3d03cb5",
        "01c8d65457a910012a4e7b22646861735f7631223a2266343132306532643338333466616532",
        "3135363761363963633230626165653230653130333134653833393938376539616666643163",
        "31663038303936646434227d3001",
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn field(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = tag.to_vec();
    prost::encode_length_delimiter(value.len(), &mut bytes).unwrap();
    bytes.extend(value);
    bytes
}
fn frame(tag: &[u8], body: &[u8]) -> Vec<u8> {
    field(&[], &field(tag, body))
}
fn block(tag: u8, tx: &[u8]) -> Vec<u8> {
    let mut body = if tag == 130 {
        vec![8, 128, 16]
    } else {
        Vec::new()
    };
    if !tx.is_empty() {
        body.extend(field(&[if tag == 130 { 18 } else { 10 }], tx));
    }
    if tag == 130 {
        body.extend([26, 0]);
    } else {
        body.extend([18, 0]);
        body.extend(field(&[34], &[13; 32]));
    }
    body.extend([40, 1, 50, 6, 8, 128, 226, 207, 170, 6]);
    body.extend(field(&[58], &[12; 32]));
    body.extend(field(&[66], &[7; 20]));
    frame(&[tag, 1], &body)
}
fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    s.set_read_timeout(Some(TIMEOUT)).unwrap();
    s.set_write_timeout(Some(TIMEOUT)).unwrap();
    s.set_nodelay(true).unwrap();
    s
}
fn call(s: &mut TcpStream, req: &[u8]) -> Vec<u8> {
    s.write_all(req).unwrap();
    read_bounded(s, 65536).unwrap()
}
fn closed(s: &mut TcpStream) {
    match s.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected a closed stream, got {other:?}"),
    }
}

#[test]
fn four_connections_share_one_durable_head() {
    let (_dir, server) = lab();
    let addr = server.address().unwrap();
    let handle = thread::spawn(move || server.serve(4));
    {
        let mut query = connect(addr);
        let mut mempool = connect(addr);
        let mut consensus = connect(addr);
        let mut spare = connect(addr);
        let initial = call(&mut query, INFO);
        assert_eq!(call(&mut spare, &[2, 10, 0]), [18, 0]);
        assert_eq!(call(&mut consensus, &genesis())[4..], initial[6..]);
        let mut t = request(X, 6);
        t.first = 1;
        let tx = signed(t);
        let mut check = field(&[10], &tx);
        assert_eq!(call(&mut mempool, &frame(&[66], &check)), [74, 0]);
        assert_eq!(
            call(&mut consensus, &block(130, &tx)),
            field(&[138, 1], &field(&[10], &tx))
        );
        assert_eq!(call(&mut consensus, &block(138, &tx)), [146, 1, 2, 8, 1]);
        let result = call(&mut consensus, &block(162, &tx));
        assert_eq!(result[..7], [170, 1, 36, 18, 0, 42, 32]);
        assert_eq!(call(&mut query, INFO), initial);
        assert_eq!(call(&mut consensus, COMMIT), [98, 0]);
        let head = call(&mut query, INFO);
        assert_eq!(head[..8], [34, 38, 24, 1, 32, 1, 42, 32]);
        assert_eq!(head[8..], result[7..]);
        check.extend([16, 1]);
        assert_eq!(call(&mut mempool, &frame(&[66], &check)), [74, 2, 8, 1]);
        for s in [&mut query, &mut mempool, &mut consensus, &mut spare] {
            assert_eq!(call(s, FLUSH), [26, 0]);
        }
    }
    handle.join().unwrap().unwrap();
}

#[test]
fn another_connection_cannot_commit_the_pending_block() {
    let (_dir, server) = lab();
    let addr = server.address().unwrap();
    let h = thread::spawn(move || server.serve(2));
    let mut owner = connect(addr);
    let mut other = connect(addr);
    call(&mut owner, &genesis());
    call(&mut owner, &block(162, &[]));
    other.write_all(COMMIT).unwrap();
    closed(&mut other);
    assert_eq!(call(&mut owner, COMMIT), [98, 0]);
    drop(owner);
    assert!(h.join().unwrap().is_err());
}

#[test]
fn query_cannot_switch_to_consensus() {
    let (dir, server) = lab();
    let addr = server.address().unwrap();
    let path = dir.path().join("lab/state.dhac");
    let prior = std::fs::read(&path).unwrap();
    let h = thread::spawn(move || server.serve(1));
    let mut s = connect(addr);
    call(&mut s, INFO);
    s.write_all(&genesis()).unwrap();
    closed(&mut s);
    assert!(h.join().unwrap().is_err());
    assert_eq!(std::fs::read(path).unwrap(), prior);
}

#[test]
fn truncated_peer_does_not_hold_session_lock() {
    let (_dir, server) = lab();
    let addr = server.address().unwrap();
    let h = thread::spawn(move || server.serve(2));
    let mut slow = connect(addr);
    slow.write_all(&INFO[..4]).unwrap();
    let mut query = connect(addr);
    assert_eq!(call(&mut query, INFO)[0], 34);
    drop(slow);
    drop(query);
    assert!(h.join().unwrap().is_err());
}

#[test]
fn disconnect_discards_uncommitted_block() {
    let (dir, server) = lab();
    let addr = server.address().unwrap();
    let path = dir.path().join("lab/state.dhac");
    let prior = std::fs::read(&path).unwrap();
    let h = thread::spawn(move || server.serve(1));
    let mut s = connect(addr);
    call(&mut s, &genesis());
    call(&mut s, &block(162, &[]));
    drop(s);
    assert!(h.join().unwrap().is_err());
    assert_eq!(std::fs::read(path).unwrap(), prior);
}

#[test]
fn unknown_or_mixed_request_never_reaches_commit() {
    let (_dir, server) = lab();
    let addr = server.address().unwrap();
    let h = thread::spawn(move || server.serve(2));
    let mut a = connect(addr);
    let mut b = connect(addr);
    a.write_all(&[2, 58, 0]).unwrap();
    b.write_all(&[4, 18, 0, 90, 0]).unwrap();
    closed(&mut a);
    closed(&mut b);
    assert!(h.join().unwrap().is_err());
}

#[test]
fn only_loopback_and_bounded_connection_counts() {
    for count in [0, 5] {
        let (_dir, server) = lab();
        assert_eq!(server.address().unwrap().ip(), Ipv4Addr::LOCALHOST);
        assert!(server.serve(count).is_err());
    }
}

#[test]
fn managed_observer_forbids_execution_even_after_init() {
    for request in [block(162, &[]), COMMIT.to_vec()] {
        let (dir, server) = lab();
        let addr = server.address().unwrap();
        let path = dir.path().join("lab/state.dhac");
        let before = std::fs::read(&path).unwrap();
        let handle = thread::spawn(move || server.serve_observer(&AtomicBool::new(false)));
        {
            let mut q = connect(addr);
            let mut c = connect(addr);
            let _m = connect(addr);
            let _spare = connect(addr);
            let initial = call(&mut q, INFO);
            assert_eq!(call(&mut c, &genesis())[4..], initial[6..]);
            c.write_all(&request).unwrap();
            closed(&mut c);
        }
        assert!(handle.join().unwrap().is_err());
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}

#[test]
fn managed_validators_refuse_unrestricted_session() {
    let (_dir, server) = lab();
    assert!(server.serve_validator_lab(&AtomicBool::new(false)).is_err());
}

#[test]
fn managed_catch_up_refuses_fresh_application() {
    let (_dir, server) = lab();
    assert!(server.serve_catchup(&AtomicBool::new(false)).is_err());
}
