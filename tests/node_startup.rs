//! Invalid or occupied ports must not initialize a different identity.
use std::{
    net::{Ipv4Addr, TcpListener},
    process::{Command, Output},
};

fn attempt(port: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    // Bound even on regression. Invalid bootstrap is parsed after loading
    // the identity but before the node starts serving traffic.
    let result = Command::new(env!("CARGO_BIN_EXE_rust"))
        .args(["p2p", port, "invalid-bootstrap"])
        .current_dir(dir.path())
        .env("LOCALAPPDATA", dir.path())
        .env("XDG_STATE_HOME", dir.path())
        .env("HOME", dir.path())
        .env_remove("DH_NODE_IDENTITY_BACKEND")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(dir.path().read_dir().unwrap().next().is_none());
    result
}

#[test]
fn invalid_port_stops_before_creating_a_profile() {
    for port in ["0", "64536", "65535", "65536", "bad", ""] {
        assert!(String::from_utf8_lossy(&attempt(port).stderr)
            .contains("P2P port must be between 1 and 64535"));
    }
}

#[test]
fn listener_conflicts_have_distinct_exit_codes_before_creating_a_profile() {
    for _ in 0..64 {
        let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let n = busy.local_addr().unwrap().port();
        if !(2024..=64535).contains(&n)
            || TcpListener::bind((Ipv4Addr::UNSPECIFIED, n - 1000)).is_err()
        {
            continue;
        }
        assert_eq!(attempt(&n.to_string()).status.code(), Some(42));
        assert_eq!(attempt(&(n - 1000).to_string()).status.code(), Some(43));
        return;
    }
    panic!("no available local port pair");
}
