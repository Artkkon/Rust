use super::{
    dhac_sequence::{advance, call, head},
    setup, STATE,
};
use crate::{fixture, signed, unsigned};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

pub(super) fn ready() -> tempfile::TempDir {
    let dir = setup(true);
    call(dir.path(), "init", [], Some(0));
    advance(dir.path(), 0, head(1), "--empty", Some(1));
    dir
}

fn start(root: &Path, h: usize, proposal: bool) -> (Child, SocketAddr) {
    let (mode, prefix) = if proposal {
        ("abci-proposal", "ABCI_PROPOSAL ")
    } else {
        ("abci-check", "ABCI_CHECK ")
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .args(["demo-dhax-checkpoint", mode, "pins", "config", "store"])
        .args(head(h))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr: SocketAddr = line
        .trim_end()
        .strip_prefix(prefix)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    (child, addr)
}

pub(super) fn field(tag: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    prost::encode_length_delimiter(bytes.len(), &mut out).unwrap();
    out.extend(bytes);
    out
}

fn exchange(root: &Path, height: usize, proposal: bool, req: Vec<u8>, want: &[u8]) {
    let before = fs::read(root.join(STATE)).unwrap();
    let (child, addr) = start(root, height, proposal);
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut batch = field(&[], &req);
    batch.extend([2, 18, 0]);
    s.write_all(&batch).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap();
    let out = child.wait_with_output().unwrap();
    if want.is_empty() {
        assert_eq!(out.status.code(), Some(1));
        assert!(reply.is_empty());
    } else {
        assert!(out.status.success(), "{out:?}");
        assert_eq!(reply, [want, &[2, 26, 0]].concat());
    }
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
}

pub(super) fn check(tx: &[u8], mode: u8) -> Vec<u8> {
    let mut data = field(&[10], tx);
    if mode != 0 {
        data.extend([16, mode]);
    }
    field(&[66], &data)
}
pub(super) fn proposal(prepare: bool, txs: &[&[u8]], height: u8) -> Vec<u8> {
    proposal_with_hash(prepare, txs, height, 13)
}
pub(super) fn proposal_with_hash(prepare: bool, txs: &[&[u8]], height: u8, block: u8) -> Vec<u8> {
    let mut p = if prepare {
        vec![8, 128, 16]
    } else {
        Vec::new()
    };
    for tx in txs {
        p.extend(field(&[if prepare { 18 } else { 10 }], tx));
    }
    if prepare {
        p.extend([26, 0]);
    } else {
        p.extend([18, 0]);
        p.extend(field(&[34], &[block; 32]));
    }
    p.extend([40, height, 50, 6, 8, 128, 226, 207, 170, 6]);
    p.extend(field(&[58], &[12; 32]));
    p.extend(field(&[66], &[7; 20]));
    field(&[if prepare { 130 } else { 138 }, 1], &p)
}

#[test]
fn recheck_uses_published_state() {
    let dir = ready();
    let tx = fs::read(dir.path().join("tx")).unwrap();
    exchange(dir.path(), 1, false, check(&tx, 0), &[2, 74, 0]);
    exchange(dir.path(), 1, false, check(&tx, 1), &[2, 74, 0]);
    advance(dir.path(), 1, head(2), "tx", Some(2));
    exchange(dir.path(), 2, false, check(&tx, 1), &[4, 74, 2, 8, 1]);
}

#[test]
fn prepare_filters_conflict_process_checks_original() {
    let dir = ready();
    let tx = fs::read(dir.path().join("tx")).unwrap();
    let cancel = signed(unsigned(&fixture(), false));
    exchange(dir.path(), 1, false, check(&cancel, 0), &[2, 74, 0]);
    let both: &[&[u8]] = &[&tx, &cancel];
    let expected = field(&[], &field(&[138, 1], &field(&[10], &tx)));
    exchange(dir.path(), 1, true, proposal(true, both, 2), &expected);
    exchange(
        dir.path(),
        1,
        true,
        proposal(false, both, 2),
        &[5, 146, 1, 2, 8, 2],
    );
    exchange(
        dir.path(),
        1,
        true,
        proposal(false, &[&tx], 2),
        &[5, 146, 1, 2, 8, 1],
    );
    exchange(
        dir.path(),
        1,
        true,
        proposal(false, &[&tx], 3),
        &[5, 146, 1, 2, 8, 2],
    );
}

#[test]
fn wrong_method_or_mode_returns_no_decision() {
    let dir = ready();
    let tx = fs::read(dir.path().join("tx")).unwrap();
    exchange(dir.path(), 1, false, check(&tx, 2), &[]);
    exchange(dir.path(), 1, true, check(&tx, 0), &[]);
    exchange(dir.path(), 1, false, proposal(false, &[&tx], 2), &[]);
}
