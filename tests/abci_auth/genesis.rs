use super::{invoke, setup, REPLACE, STATE};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

const HASH: &str = "c205348b36369403bf0a129bbd4ce1ee178638f12b57e5b1a77b4ff7a134c18d";
// CometBFT v0.38.27 WriteMessage using TM2PB.ValidatorUpdates and default params.
const REQUEST: &str = concat!(
    "e0022add020a060880e2cfaa06120664682d6c61621a310a10088080c00a10ffffffffffffff",
    "ffff01120e08a08d0612040880c60a188080401a090a076564323535313922002a0022260a22",
    "0a20eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee16310012226",
    "0a220a2068f4b6017d0f876a55c80a82b8388a54aad264d367269e2de8be079c935b5f961001",
    "22260a220a2017cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce",
    "100122260a220a20a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9048b",
    "b869100122260a220a205e212c0980e4b39fc09721134aa02109374edfd260c0d3d03cb501c8",
    "d65457a910012a4e7b22646861735f7631223a22633230353334386233363336393430336266",
    "3061313239626264346365316565313738363338663132623537653562316137376234666637",
    "6131333463313864227d3001",
);
const FLUSH: &[u8] = &[2, 18, 0];

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn cmd(root: &Path, mode: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rust"));
    c.current_dir(root)
        .args(["demo-dhax-checkpoint", mode, "pins", "config", "store"]);
    c
}
fn init(root: &Path) {
    let out = cmd(root, "init").output().unwrap();
    assert!(out.status.success());
    assert!(std::str::from_utf8(&out.stdout).unwrap().contains(HASH));
}
fn start(root: &Path) -> (Child, SocketAddr) {
    let mut child = cmd(root, "abci-init")
        .args(["0", &"00".repeat(32), HASH])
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
        .strip_prefix("ABCI_INIT ")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    (child, addr)
}
fn exchange(root: &Path, raw: &[u8], flush: &[u8], ok: bool) {
    let before = fs::read(root.join(STATE)).unwrap();
    let (child, addr) = start(root);
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.write_all(&[raw, flush].concat()).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(if ok { 0 } else { 1 }), "{out:?}");
    if ok {
        assert_eq!(reply, bytes(&format!("2432221a20{HASH}021a00")));
    } else {
        assert!(reply.is_empty());
    }
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
}

#[test]
fn go_request_returns_pinned_hash_without_writing() {
    let dir = setup(true);
    init(dir.path());
    exchange(dir.path(), &bytes(REQUEST), FLUSH, true);
}

#[test]
fn wrong_chain_power_member_or_state_fails_closed() {
    let dir = setup(true);
    init(dir.path());
    for (from, to) in [
        ("64682d6c6162", "64682d6c6163"),
        ("e1631001", "e1631002"),
        ("eb2cf13b", "ea2cf13b"),
        ("63323035", "63323036"),
    ] {
        assert!(REQUEST.contains(from));
        exchange(
            dir.path(),
            &bytes(&REQUEST.replacen(from, to, 1)),
            FLUSH,
            false,
        );
    }
}

#[test]
fn commit_in_place_of_flush_suppresses_init_reply() {
    let dir = setup(true);
    init(dir.path());
    exchange(dir.path(), &bytes(REQUEST), &[2, 90, 0], false);
}

#[test]
fn committed_store_never_announces_init_port() {
    let dir = setup(true);
    invoke(dir.path(), "save", 12, REPLACE, true);
    let before = fs::read(dir.path().join(STATE)).unwrap();
    for (h, b, hash) in [("0", "00", HASH), ("1", "0c", REPLACE)] {
        let out = cmd(dir.path(), "abci-init")
            .args([h, &b.repeat(32), hash])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    assert_eq!(fs::read(dir.path().join(STATE)).unwrap(), before);
}
