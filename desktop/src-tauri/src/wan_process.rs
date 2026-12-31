//! Explicit smoke test with the real host binary. It opens the normal host
//! listeners and uses disposable profiles, without a bootstrap or a LAN dial.
use super::*;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

struct Profile(PathBuf);

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Host {
    process: NodeProcess,
    lines: Receiver<String>,
    wan: Arc<Mutex<wan::WanState>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(mut node) = self.process.node.lock().unwrap().running.take() {
            let _ = node.child.kill();
            let _ = node.child.wait();
        }
    }
}

impl Host {
    fn spawn(root: &Profile, neighbor: Option<&str>, restart_port: Option<u16>) -> Self {
        let exe = PathBuf::from(std::env::var_os("DH_TEST_BIN").expect("set DH_TEST_BIN"));
        assert!(exe.is_absolute() && exe.is_file());
        let port = restart_port
            .or_else(|| {
                // Consecutive OS-assigned ephemeral ports can all be above
                // 64535, or their WebSocket partners can be reserved. Sample
                // distinct pairs with room for both listeners in every try.
                let seed = uuid::Uuid::new_v4().as_u128() as u32;
                (0..64).find_map(|i| {
                    let port = 20_000 + ((seed % 28_000 + i * 433) % 28_000) as u16;
                    let ws = node_startup::ws_port(port).ok()?;
                    let _tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                    let _ws = TcpListener::bind((Ipv4Addr::LOCALHOST, ws)).ok()?;
                    Some(port)
                })
            })
            .expect("available port pair");
        let mut cmd = Command::new(exe);
        for (key, _) in std::env::vars_os() {
            let name = key.to_string_lossy().to_ascii_uppercase();
            if name.starts_with("DECENTRALHOST_") || name.starts_with("DH_") {
                cmd.env_remove(key);
            }
        }
        for key in ["LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "HOME"] {
            cmd.env(key, &root.0);
        }
        if let Some(peer) = neighbor {
            cmd.env("DECENTRALHOST_LAN_BIND", "10.11.12.13/24")
                .env("DECENTRALHOST_LAN_PEER", peer)
                .env("DECENTRALHOST_LAN_CONTACT", root.0.join("missing.pin"));
        }
        let mut child = cmd
            .current_dir(&root.0)
            .arg("p2p")
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let control_stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let wan = Arc::new(Mutex::new(wan::WanState::default()));
        let running = Some(ManagedNode {
            port,
            child,
            control_stdin,
            wan: wan.clone(),
        });
        let process = NodeProcess {
            node: Mutex::new(NodeSlot {
                running,
                last_exit: None,
            }),
            events: Arc::new(Mutex::new(VecDeque::new())),
        };
        Self {
            process,
            lines,
            wan,
        }
    }

    fn until(&self, prefix: &str) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let line = self
                .lines
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .expect("node exited or did not report the expected event");
            wan::handle_line(&self.wan, &line);
            if let Some(value) = line.strip_prefix(prefix) {
                return value.to_owned();
            }
        }
    }

    fn reply(&self) -> ControlEvent {
        serde_json::from_str(&self.until("DH_CONTROL_RESPONSE:")).unwrap()
    }

    fn send(&self, command: &serde_json::Value) -> ControlEvent {
        {
            let mut slot = self.process.node.lock().unwrap();
            slot.inspect().unwrap();
            write_control(&mut slot.running.as_mut().unwrap().control_stdin, command).unwrap();
        }
        let reply = self.reply();
        assert_eq!(reply.command_id, command["command_id"]);
        reply
    }
}

#[test]
#[ignore = "requires an absolute DH_TEST_BIN built with demo-quic and two free host ports"]
fn desktop_suspends_only_the_current_neighbor_and_preserves_host_control() {
    let dir = std::env::temp_dir().join(format!("dh-neighbor-{}", uuid::Uuid::new_v4()));
    assert!(dir.is_absolute());
    fs::create_dir(&dir).unwrap();
    let root = Profile(dir);
    let frame = |cmd, query| {
        serde_json::json!({
            "protocol_version": 1, "command_id": uuid::Uuid::new_v4().to_string(),
            "command": cmd, "payload": {"query": query}
        })
    };
    let other = Host::spawn(&root, None, None);
    let peer = other.until("libp2p PeerId: ");
    let unavailable = other.send(&frame("suspend_neighbor", ""));
    assert_eq!(
        unavailable.error_code.as_deref(),
        Some("neighbor_unavailable")
    );
    let host = Host::spawn(&root, Some(&peer), None);
    let original = host.until("libp2p PeerId: ");
    host.until("DH_WAN_STATUS:waiting");
    let session = host.wan.lock().unwrap().session().unwrap().to_owned();
    let bad = host.send(&frame("suspend_neighbor", "storage=1"));
    assert_eq!(
        bad.error_code.as_deref(),
        Some("unexpected_neighbor_parameters")
    );
    let mut wrong = frame("suspend_neighbor", "");
    wrong["protocol_version"] = 2.into();
    assert_eq!(
        host.send(&wrong).error_code.as_deref(),
        Some("unsupported_protocol_version")
    );
    request_neighbor_suspension(&session, &host.process).unwrap();
    let ack = host.reply();
    assert_eq!(ack.status, "neighbor_suspended");
    assert!(ack.offer_version.is_none() && ack.peers_targeted.is_none());
    assert_eq!(
        host.wan.lock().unwrap().snapshot(Instant::now()),
        Some("suspended")
    );
    let mut repeat = frame("suspend_neighbor", "");
    repeat["command_id"] = ack.command_id.into();
    assert_eq!(host.send(&repeat).status, "neighbor_suspended");
    repeat["command"] = "update_host_offer".into();
    repeat["payload"]["query"] = "storage=1".into();
    assert_eq!(
        host.send(&repeat).error_code.as_deref(),
        Some("command_id_reused")
    );
    let applied = host.send(&frame("update_host_offer", "storage=1"));
    assert_eq!(applied.status, "applied_locally");
    assert!(applied.offer_version.is_some());
    assert!(!root.0.join("missing.pin").exists());
    let port = host
        .process
        .node
        .lock()
        .unwrap()
        .running
        .as_ref()
        .unwrap()
        .port;
    drop(host);
    let next = Host::spawn(&root, Some(&peer), Some(port));
    assert!(next.until("libp2p PeerId: ") == original);
    next.until("DH_WAN_STATUS:waiting");
    assert!(request_neighbor_suspension(&session, &next.process).is_err());
    assert!(next.wan.lock().unwrap().session().is_some());
}
