use super::{invoke, setup, REPLACE, STATE};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

// CometBFT v0.38.27 proxy.RequestInfo and RequestFlush.
const INFO: &[u8] = b"\x16\x1a\x14\x0a\x070.38.26\x10\x0b\x18\x08\x22\x052.0.0";
const FLUSH: &[u8] = &[2, 18, 0];

fn command(root: &Path, hash: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust"));
    cmd.current_dir(root).args([
        "demo-dhax-checkpoint",
        "abci-info",
        "pins",
        "config",
        "store",
        "1",
        &"0c".repeat(32),
        hash,
    ]);
    cmd
}

fn start(root: &Path) -> (Child, SocketAddr) {
    let mut child = command(root, REPLACE)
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
        .strip_prefix("ABCI_INFO ")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    (child, addr)
}

fn exchange(root: &Path, batch: &[u8], tamper: bool, success: bool) -> Vec<u8> {
    let (child, addr) = start(root);
    let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    if tamper {
        fs::write(root.join(STATE), b"broken").unwrap();
    }
    let before = fs::read(root.join(STATE)).unwrap();
    socket.write_all(batch).unwrap();
    socket.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(if success { 0 } else { 1 }),
        "{out:?}"
    );
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    reply
}

#[test]
fn checkpoint_info_matches_wire_and_releases_lock() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "save", 12, REPLACE, true);
    let mut expected = vec![40, 34, 38, 24, 1, 32, 1, 42, 32];
    for i in (0..64).step_by(2) {
        expected.push(u8::from_str_radix(&REPLACE[i..i + 2], 16).unwrap());
    }
    expected.extend([2, 26, 0]);
    assert_eq!(
        exchange(root, &[INFO, FLUSH].concat(), false, true),
        expected
    );
    invoke(root, "check", 12, REPLACE, true);
}

#[test]
fn commit_or_truncated_flush_never_returns_info() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "save", 12, REPLACE, true);
    for suffix in [&[2, 90, 0][..], &[2, 18][..], INFO] {
        assert!(exchange(root, &[INFO, suffix].concat(), false, false).is_empty());
    }
}

#[test]
fn changed_checkpoint_suppresses_reply() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "save", 12, REPLACE, true);
    assert!(exchange(root, &[INFO, FLUSH].concat(), true, false).is_empty());
}

#[test]
fn wrong_head_never_announces_port() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "save", 12, REPLACE, true);
    let out = command(root, super::CANCEL).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}
