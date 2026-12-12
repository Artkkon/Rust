use super::{
    machine::checkpoint::{session::Session, Head, Store},
    pins, request, signed, transport, validators, LABELS, X, Y,
};
use std::io::{BufWriter, Write};

// abci.WriteMessage(abci.ToRequestInfo(proxy.RequestInfo)), v0.38.27.
const REQUEST: &[u8] = b"\x16\x1a\x14\x0a\x070.38.26\x10\x0b\x18\x08\x22\x052.0.0";

fn query(s: &Session<'_>) -> Vec<u8> {
    let (mut client, mut peer) = transport::pair().unwrap();
    client.write_all(REQUEST).unwrap();
    client.write_all(&[2, 18, 0]).unwrap();
    let mut out = BufWriter::new(peer.try_clone().unwrap());
    s.respond_read_only(&mut peer, &mut out).unwrap();
    s.respond_read_only(&mut peer, &mut out).unwrap();
    let data = transport::read_frame(&mut client).unwrap();
    assert_eq!(transport::read_frame(&mut client).unwrap(), [26, 0]);
    data
}

fn start() -> (tempfile::TempDir, Session<'static>) {
    let dir = tempfile::tempdir().unwrap();
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    let store = Store::create(&dir.path().join("lab"), &validators(), &entries).unwrap();
    let mut s = Session::new(store);
    s.init_chain(b"dh-state", 1, &validators().map(|k| (k, 1)), &entries)
        .unwrap();
    (dir, s)
}

#[test]
fn go_info_response_matches_at_height_ten() {
    let (_dir, mut s) = start();
    for h in 1..10 {
        s.finalize_block(h, &[h as u8; 32], &[]).unwrap();
        s.commit().unwrap();
    }
    let p = signed(request(X, 6));
    let c = signed(request(Y, 9));
    let out = s.finalize_block(10, &[10; 32], &[&p, &c]).unwrap();
    assert_eq!(out.codes, [0, 0]);
    s.commit().unwrap();
    let mut framed = Vec::new();
    s.respond_read_only(&mut &REQUEST[..], &mut framed).unwrap();
    // Go ResponseInfo with app version 1 and the independent DHAS reference hash.
    let expected =
        "2822261801200a2a20bf06b550b04ea90447219e3595f63014795d5d2ac2cba7a098b7f41bfdef4847";
    assert_eq!(
        framed
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        expected
    );
    assert_eq!(query(&s), framed[1..]);
}

#[test]
fn tcp_info_excludes_pending_and_survives_reopen() {
    let (dir, mut s) = start();
    let genesis = query(&s);
    assert_eq!(genesis[..6], [34, 36, 24, 1, 42, 32]);
    assert_eq!(genesis[6..], s.info().unwrap().app_hash);
    let next = s.finalize_block(1, &[3; 32], &[]).unwrap();
    assert_eq!(query(&s), genesis);
    s.commit().unwrap();
    let published = query(&s);
    assert_eq!(published[..8], [34, 38, 24, 1, 32, 1, 42, 32]);
    assert_eq!(published[8..], next.app_hash);
    drop(s);
    let head = Head {
        height: 1,
        block: [3; 32],
        app_hash: next.app_hash,
    };
    let store = Store::reopen(
        &dir.path().join("lab"),
        &validators(),
        &[(pins(X), LABELS), (pins(Y), LABELS)],
        head,
    )
    .unwrap();
    assert_eq!(query(&Session::new(store)), published);
}

#[test]
fn rejects_incompatible_versions_and_mixed_calls() {
    let (_dir, s) = start();
    let mut invalid = vec![vec![2, 26, 0], vec![2, 90, 0], vec![4, 26, 0, 18, 0]];
    for offset in [13, 15, 22] {
        let mut bad = REQUEST.to_vec();
        bad[offset] ^= 1;
        invalid.push(bad);
    }
    let before = s.info().unwrap();
    for bad in invalid {
        let mut output = Vec::new();
        assert!(s
            .respond_read_only(&mut bad.as_slice(), &mut output)
            .is_err());
        assert!(output.is_empty());
    }
    assert_eq!(s.info().unwrap(), before);
}

#[test]
fn halted_session_never_sends_cached_info() {
    let (_dir, mut s) = start();
    assert!(s.commit().is_err());
    let mut out = Vec::new();
    assert!(s.respond_read_only(&mut &REQUEST[..], &mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn info_handles_fragmented_reads() {
    struct Short<'a>(&'a [u8]);
    impl std::io::Read for Short<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }
    let (_dir, s) = start();
    let mut output = Vec::new();
    s.respond_read_only(&mut Short(REQUEST), &mut output)
        .unwrap();
    assert_eq!(output[1..], query(&s));
}
