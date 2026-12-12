use super::{
    abci_admission::{check, field, proposal, proposal_with_hash, ready},
    dhac_sequence::{call, head},
    STATE,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

fn start(root: &Path, next: [String; 3]) -> (Child, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .args([
            "demo-dhax-checkpoint",
            "abci-serve",
            "pins",
            "config",
            "store",
        ])
        .args(head(1))
        .args(next)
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
        .strip_prefix("ABCI_SERVER ")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    (child, addr)
}

fn clients(addr: SocketAddr) -> [TcpStream; 4] {
    std::array::from_fn(|_| {
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    })
}

fn exchange(s: &mut TcpStream, req: &[u8], reply: &[u8]) {
    let mut batch = field(&[], req);
    batch.extend([2, 18, 0]);
    s.write_all(&batch).unwrap();
    let mut want = field(&[], reply);
    want.extend([2, 26, 0]);
    let mut got = vec![0; want.len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(got, want);
}

fn hash(h: usize) -> Vec<u8> {
    let hex = &head(h)[2];
    (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
fn info(q: &mut TcpStream, h: u8) {
    let mut want = vec![34, 38, 24, 1, 32, h, 42, 32];
    want.extend(hash(h.into()));
    exchange(
        q,
        b"\x1a\x14\x0a\x070.38.26\x10\x0b\x18\x08\x22\x052.0.0",
        &want,
    );
}
fn finalize(tx: &[u8]) -> Vec<u8> {
    // Same body layout as ProcessProposal for this fixture with an empty last commit.
    let mut req = proposal_with_hash(false, &[tx], 2, 2);
    req[0] = 162;
    req
}
fn pending(c: &mut TcpStream, tx: &[u8]) {
    let mut want = vec![170, 1, 36, 18, 0, 42, 32];
    want.extend(hash(2));
    exchange(c, &finalize(tx), &want);
}

#[test]
fn four_channels_share_only_committed_state() {
    let dir = ready();
    let root = dir.path();
    let before = fs::read(root.join(STATE)).unwrap();
    let tx = fs::read(root.join("tx")).unwrap();
    let (child, addr) = start(root, head(2));
    {
        let [mut q, mut m, mut c, mut spare] = clients(addr);
        exchange(&mut spare, &[18, 0], &[26, 0]);
        info(&mut q, 1);
        exchange(&mut m, &check(&tx, 0), &[74, 0]);
        exchange(
            &mut c,
            &proposal(true, &[&tx], 2),
            &field(&[138, 1], &field(&[10], &tx)),
        );
        exchange(
            &mut c,
            &proposal_with_hash(false, &[&tx], 2, 2),
            &[146, 1, 2, 8, 1],
        );
        pending(&mut c, &tx);
        info(&mut q, 1);
        exchange(&mut m, &check(&tx, 1), &[74, 0]);
        assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
        exchange(&mut c, &[90, 0], &[98, 0]);
        info(&mut q, 2);
        exchange(&mut m, &check(&tx, 1), &[74, 2, 8, 1]);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    call(root, "check-at", head(2), Some(2));
}

fn rejected(next: [String; 3], attempt: impl FnOnce(&mut TcpStream, &[u8])) {
    let dir = ready();
    let root = dir.path();
    let before = fs::read(root.join(STATE)).unwrap();
    let (child, addr) = start(root, next);
    {
        let [_q, _m, mut c, _spare] = clients(addr);
        attempt(&mut c, &fs::read(root.join("tx")).unwrap());
    }
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    call(root, "check-at", head(1), Some(1));
}

fn no_reply(c: &mut TcpStream, req: &[u8]) {
    c.write_all(&field(&[], req)).unwrap();
    match c.read(&mut [0]) {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected connection close, got {other:?}"),
    }
}
#[test]
fn wrong_block_or_app_hash_cannot_finalize() {
    for index in [1, 2] {
        let mut next = head(2);
        next[index] = "ab".repeat(32);
        rejected(next, |c, tx| no_reply(c, &finalize(tx)));
    }
}
#[test]
fn disconnect_before_commit_discards_pending() {
    rejected(head(2), pending);
}
#[test]
fn malformed_commit_does_not_publish() {
    rejected(head(2), |c, tx| {
        pending(c, tx);
        no_reply(c, &[90, 0, 90, 0]);
    });
}

#[path = "reconcile.rs"]
mod dhac_reconcile;

#[path = "restart.rs"]
mod dhac_restart;
