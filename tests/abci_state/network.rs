//! One disposable five-validator network, using only local sockets.
use super::super::{Engine, Server, Session, Store};
use super::{command, engine, prepare};
use crate::{pins, Id, Machine, LABELS, X, Y};
use std::{
    fs,
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02X}")).collect()
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_progress() {
    let exe = engine();
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = prepare(&exe, dir.path());
    let homes = (0..5)
        .map(|i| dir.path().join(format!("node{i}")))
        .collect::<Vec<_>>();
    let entries = vec![(pins(X), LABELS), (pins(Y), LABELS)];
    let mut expected = Machine::new(&keys, &entries).unwrap();
    for h in 1..=2 {
        expected.execute(h, &[]).unwrap();
    }
    let app_hash = expected.app_hash();
    let state = expected.canonical_state();

    // Reserve all P2P endpoints while constructing the complete peer list.
    let mut ports = Vec::new();
    let mut peers = Vec::new();
    let mut servers = Vec::new();
    for home in &homes {
        let out = command(&exe, home, "show-node-id").output().unwrap();
        assert!(out.status.success());
        let id = std::str::from_utf8(&out.stdout).unwrap().trim();
        assert!(id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let port = TcpListener::bind("127.0.0.1:0").unwrap();
        peers.push(format!("{id}@{}", port.local_addr().unwrap()));
        ports.push(port);
        let store = Store::create(&home.join("lab"), &keys, &entries).unwrap();
        servers.push(Server::bind(Session::new(store), entries.clone()).unwrap());
    }
    for (i, home) in homes.iter().enumerate() {
        let others = peers
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, p)| p.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let abci = servers[i].address().unwrap();
        let p2p = ports[i].local_addr().unwrap();
        fs::write(
            home.join("config/config.toml"),
            format!(
                r#"proxy_app = "tcp://{abci}"
[rpc]
laddr = ""
[p2p]
laddr = "tcp://{p2p}"
persistent_peers = "{others}"
allow_duplicate_ip = true
addr_book_strict = false
pex = false
upnp = false
[consensus]
timeout_commit = "1500ms"
"#
            ),
        )
        .unwrap();
    }
    let block = thread::scope(|scope| {
        let workers = servers
            .into_iter()
            .map(|s| scope.spawn(move || s.serve_network()))
            .collect::<Vec<_>>();
        let mut nodes = Vec::new();
        for (home, port) in homes.iter().zip(ports) {
            let file = fs::File::create(home.join("engine.log")).unwrap();
            let mut cmd = command(&exe, home, "start");
            cmd.stdout(file.try_clone().unwrap()).stderr(file);
            drop(port);
            nodes.push(Engine(cmd.spawn().unwrap()));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut common = None;
        let mut seen = [false; 5];
        while !seen.iter().all(|v| *v) {
            for (i, home) in homes.iter().enumerate() {
                let log = fs::read_to_string(home.join("engine.log")).unwrap();
                assert!(
                    nodes[i].0.try_wait().unwrap().is_none()
                        && !workers[i].is_finished()
                        && Instant::now() < deadline,
                    "node{i} stopped or timed out: {log}"
                );
                if seen[i]
                    || !log.contains("This node is a validator")
                    || !log.lines().any(|l| {
                        l.contains("committed state")
                            && l.split_whitespace().any(|f| f == "height=2")
                    })
                {
                    continue;
                }
                let bytes = fs::read(home.join("lab/state.dhac")).unwrap();
                assert_eq!(&bytes[..5], b"DHAC\x01");
                let block: Id = bytes[5..37].try_into().unwrap();
                assert_ne!(block, [0; 32]);
                assert_eq!(*common.get_or_insert(block), block);
                assert_eq!(&bytes[37..69], &app_hash);
                assert_eq!(&bytes[69..], state.as_slice());
                seen[i] = true;
                println!("node{i}: durable height 2, block {}", hex(&block));
            }
            thread::sleep(Duration::from_millis(25));
        }
        drop(nodes);
        for worker in workers {
            if let Err(e) = worker.join().unwrap() {
                assert!(
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ),
                    "{e}"
                );
            }
        }
        common.unwrap()
    });
    let head = crate::machine::checkpoint::Head {
        height: 2,
        block,
        app_hash,
    };
    for home in &homes {
        let reopened = Store::reopen(&home.join("lab"), &keys, &entries, head).unwrap();
        assert_eq!(reopened.head(), head);
    }
    dir.close().unwrap();
    println!(
        "PASS: five validators committed and reopened height 2, AppHash {}",
        hex(&app_hash)
    );
}
