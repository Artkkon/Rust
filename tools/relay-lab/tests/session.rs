//! Drive the real CLIs through private pipes. Only loopback is ever supplied.
use libp2p::identity::Keypair;
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(12);
const RELAY: &str = env!("CARGO_BIN_EXE_dh-relay-lab");
const PAIR: &str = env!("CARGO_BIN_EXE_dh-relay-pair");
const BIND: &str = "/ip4/127.0.0.1/tcp/0";

struct Proc {
    child: Child,
    out: Lines<BufReader<ChildStdout>>,
}

impl Proc {
    fn new(exe: &str, args: &[&str]) -> Self {
        let mut child = Command::new(exe)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, out }
    }

    async fn input(&mut self, value: &str) {
        self.child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn until(&mut self, prefix: &str) -> String {
        timeout(LIMIT, async {
            while let Some(line) = self.out.next_line().await.unwrap() {
                assert!(!line.starts_with("DIAGNOSTIC "), "diagnostic on stdout");
                if line.starts_with(prefix) {
                    return line;
                }
            }
            panic!("process exited before {prefix}");
        })
        .await
        .expect("stage timeout")
    }

    async fn finish(self, success: bool, expected: &str) {
        self.check_exit(success, expected, None).await;
    }

    async fn failed_at(self, role: &str, tcp: &str, last: &str) {
        let prefix =
            format!("DIAGNOSTIC role={role} scope=loopback tcp={tcp} last={last} elapsed_ms=");
        self.check_exit(false, "FAILED ", Some(&prefix)).await;
    }

    async fn check_exit(mut self, success: bool, expected: &str, diagnostic: Option<&str>) {
        let status = timeout(LIMIT, self.child.wait())
            .await
            .expect("shutdown timeout")
            .unwrap();
        let mut transcript = String::new();
        while let Some(line) = self.out.next_line().await.unwrap() {
            transcript.push_str(&line);
            transcript.push('\n');
        }
        assert!(!transcript.contains("DIAGNOSTIC "));
        let mut err = BufReader::new(self.child.stderr.take().unwrap()).lines();
        let mut seen = false;
        while let Some(line) = err.next_line().await.unwrap() {
            if line.starts_with("DIAGNOSTIC ") {
                assert!(!seen, "duplicate diagnostic");
                let prefix = diagnostic.expect("unexpected diagnostic");
                // Match the entire field list. Never echo a possibly sensitive line on failure.
                let elapsed = line
                    .strip_prefix(prefix)
                    .expect("incorrect stage or fields");
                assert!(!elapsed.is_empty() && elapsed.bytes().all(|b| b.is_ascii_digit()));
                assert!(elapsed.parse::<u64>().is_ok());
                seen = true;
            }
            transcript.push_str(&line);
            transcript.push('\n');
        }
        assert_eq!(status.code(), Some(if success { 0 } else { 1 }));
        assert_eq!(seen, diagnostic.is_some(), "missing diagnostic");
        assert!(
            transcript.lines().any(|line| line.starts_with(expected)),
            "missing {expected}"
        );
        if !success {
            for stage in ["DELIVERED", "ECHO_SENT", "LOCAL_RELAY", "RESERVED"] {
                assert!(
                    !transcript.lines().any(|line| line.starts_with(stage)),
                    "unexpected {stage}"
                );
            }
        }
    }

    async fn client(role: &str) -> (Self, String) {
        let mut proc = Self::new(PAIR, &[role]);
        let id = proc
            .until("LOCAL_PEER ")
            .await
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string();
        (proc, id)
    }
}

fn other() -> String {
    Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_string()
}

struct Session {
    relay: Proc,
    tx: Proc,
    rx: Proc,
    a: String,
    b: String,
    route: String,
}

impl Session {
    async fn new() -> Self {
        let (tx, a) = Proc::client("send").await;
        let (rx, b) = Proc::client("receive").await;
        let mut relay = Proc::new(RELAY, &["--serve-once"]);
        relay.input(&format!("{BIND}\n{a}\n{b}\nSERVE")).await;
        let ready = relay.until("LOCAL_RELAY ").await;
        let route = ready.split_whitespace().nth(1).unwrap().to_owned();
        assert!(route.starts_with("/ip4/127.0.0.1/tcp/"));
        Self {
            relay,
            tx,
            rx,
            a,
            b,
            route,
        }
    }

    async fn reserve(&mut self) {
        self.rx.input(&format!("{}\n{}", self.route, self.a)).await;
        self.rx.until("CONNECTED transport=tcp").await;
        self.rx.until("VERIFIED receiver_to_relay").await;
        self.rx.until("RESERVED ").await;
        self.relay.until("RELAY_RESERVED").await;
    }

    async fn deliver(mut self) {
        self.tx.input(&format!("{}\n{}", self.route, self.b)).await;
        self.tx.until("CONNECTED transport=tcp").await;
        self.tx.until("VERIFIED sender_to_relay").await;
        self.tx.until("VERIFIED sender_to_receiver").await;
        self.tx
            .finish(
                true,
                "DELIVERED route=p2p-circuit request_bytes=32 echo_bytes=32",
            )
            .await;
        self.rx.finish(true, "ECHO_SENT").await;
        self.relay.until("RELAY_CIRCUIT").await;
        self.relay.finish(true, "RELAY_ENDED").await;
    }
}

#[tokio::test]
async fn pair_ok() {
    let mut session = Session::new().await;
    session.reserve().await;
    session.deliver().await;
}

#[tokio::test]
async fn extra_peer_cannot_occupy_the_reservation() {
    let mut session = Session::new().await;
    let (mut extra, _) = Proc::client("receive").await;
    extra
        .input(&format!("{}\n{}", session.route, session.a))
        .await;
    extra
        .failed_at("receive", "connected", "relay_verified")
        .await;
    session.reserve().await;
    session.deliver().await;
}

#[tokio::test]
async fn relay_pin_mismatch() {
    let mut s = Session::new().await;
    let (base, _) = s.route.rsplit_once('/').unwrap();
    s.rx.input(&format!("{base}/{}\n{}", other(), s.a)).await;
    s.rx.until("CONNECTED transport=tcp").await;
    s.rx.failed_at("receive", "connected", "tcp_connected")
        .await;
    s.relay.input("").await;
    s.relay.finish(false, "FAILED operator stopped").await;
}

#[tokio::test]
async fn wrong_receiver_never_delivers() {
    let mut s = Session::new().await;
    s.reserve().await;
    s.tx.input(&format!("{}\n{}", s.route, other())).await;
    s.tx.failed_at("send", "connected", "relay_verified").await;
    s.rx.failed_at("receive", "connected", "reserved").await;
    s.relay.finish(false, "FAILED relay refused request").await;
}

#[tokio::test]
async fn relay_stopped_after_reservation() {
    let mut s = Session::new().await;
    s.reserve().await;
    s.relay.input("").await;
    s.relay.finish(false, "FAILED operator stopped").await;
    s.tx.input(&format!("{}\n{}", s.route, s.b)).await;
    s.tx.failed_at("send", "refused", "pins_checked").await;
    s.rx.failed_at("receive", "connected", "reserved").await;
}

#[tokio::test]
async fn duplicate_peers_rejected_before_bind() {
    let mut relay = Proc::new(RELAY, &["--serve-once"]);
    let pin = other();
    relay.input(&format!("{BIND}\n{pin}\n{pin}\nSERVE")).await;
    relay.finish(false, "FAILED duplicate pins").await;
}

#[tokio::test]
async fn cancelled_before_bind() {
    let mut relay = Proc::new(RELAY, &["--serve-once"]);
    relay
        .input(&format!("{BIND}\n{}\n{}\n", other(), other()))
        .await;
    relay.finish(false, "FAILED operator cancelled").await;
}

#[tokio::test]
async fn self_pin_rejected_before_dial() {
    let (mut tx, me) = Proc::client("send").await;
    tx.input(&format!("/ip4/127.0.0.1/tcp/9001/p2p/{}\n{me}", other()))
        .await;
    tx.finish(false, "FAILED three distinct pins").await;
}

#[tokio::test]
async fn closing_parent_pipe_stops_the_child_without_a_circuit() {
    let mut relay = Proc::new(RELAY, &["--worker"]);
    relay.input(&format!("{} {}", other(), other())).await;
    let ready = relay.until("").await;
    assert!(
        ready
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<u16>()
            .unwrap()
            > 0
    );
    drop(relay.child.stdin.take());
    relay.finish(false, "FAILED incomplete relay session").await;
}

#[tokio::test]
async fn default_lab_reports_three_phases_and_tcp_counts() {
    let mut lab = Proc::new(RELAY, &[]);
    lab.until(
        "READY scope=loopback peers=2 max_circuits=1 max_circuit_secs=10 max_circuit_bytes=65536",
    )
    .await;
    for phase in ["idle", "reserve", "exchange"] {
        let line = lab.until(&format!("SAMPLE phase={phase} ")).await;
        for key in ["window_ms=", "rss_bytes="] {
            let value = line
                .split_whitespace()
                .find_map(|s| s.strip_prefix(key))
                .unwrap();
            assert!(value.parse::<u64>().unwrap() > 0);
        }
        let cpu = line
            .split_whitespace()
            .find_map(|s| s.strip_prefix("cpu_pct="))
            .unwrap();
        assert!(cpu.parse::<f32>().unwrap().is_finite());
    }
    let line = lab.until("TRAFFIC ").await;
    for key in ["relay_tcp_rx_bytes=", "relay_tcp_tx_bytes="] {
        let value = line
            .split_whitespace()
            .find_map(|s| s.strip_prefix(key))
            .unwrap();
        assert!(value.parse::<u64>().unwrap() > 0);
    }
    lab.finish(true, "DELIVERED route=p2p-circuit").await;
}

#[path = "session/limits.rs"]
mod limits;
