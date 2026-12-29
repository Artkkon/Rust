//! Invalid or occupied ports must not initialize a different identity.
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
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
    // Do not rely on the OS assigning ephemeral ports below 64536 or
    // distributing them across usable blocks. Only listen on loopback.
    let mut rng = rand::thread_rng();
    for _ in 0..64 {
        let n = rng.gen_range(12000u16..=45000);
        let Ok(_busy) = TcpListener::bind((Ipv4Addr::LOCALHOST, n)) else {
            continue;
        };
        let free = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        #[cfg(windows)]
        free.set_exclusive_address(true).unwrap();
        if free
            .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, n - 1000).into())
            .is_err()
        {
            continue;
        }
        drop(free);
        assert_eq!(attempt(&n.to_string()).status.code(), Some(42));
        assert_eq!(attempt(&(n - 1000).to_string()).status.code(), Some(43));
        return;
    }
    panic!("no available local port pair");
}
