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

#[path = "observer_keys.rs"]
mod observer_keys;
use observer_keys::{Keys, Wraps};
#[path = "observer_process.rs"]
mod observer_process;
use observer_process::{collect, Round};

fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02X}")).collect()
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_progress() {
    run(Scenario::Empty);
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_signed_replacement() {
    run(Scenario::Replace);
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_one_offline_cancel() {
    run(Scenario::CancelAfterStop);
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_quorum_loss() {
    run(Scenario::QuorumLoss);
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn network_restore_quorum() {
    run(Scenario::Restore);
}

#[test]
#[ignore = "requires Go on PATH, DH_COMETBFT and DH_DHRE_EXPORT pointing to trusted lab binaries"]
fn network_engine_summary() {
    run(Scenario::Export);
}

fn finish_worker(worker: thread::ScopedJoinHandle<'_, std::io::Result<()>>) {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    History,
    Empty,
    Export,
    Replace,
    CancelAfterStop,
    QuorumLoss,
    Restore,
}

fn checkpoint(home: &std::path::Path, hash: &Id, state: &[u8]) -> Id {
    let bytes = fs::read(home.join("lab/state.dhac")).unwrap();
    assert_eq!(&bytes[..5], b"DHAC\x01");
    let block: Id = bytes[5..37].try_into().unwrap();
    assert_ne!(block, [0; 32]);
    assert_eq!(&bytes[37..69], hash);
    assert_eq!(&bytes[69..], state);
    block
}

fn committed(log: &str, height: &str) -> bool {
    log.lines()
        .any(|l| l.contains("committed state") && l.split_whitespace().any(|f| f == height))
}

// This lab accepts only the pinned engine's small HTTP response for a
// synthetic CheckTx. Admission alone is never evidence of execution.
fn submit(addr: std::net::SocketAddr, tx: &[u8], code: u32) {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    let timeout = Duration::from_secs(2);
    let mut socket = std::net::TcpStream::connect_timeout(&addr, timeout).unwrap();
    socket.set_read_timeout(Some(timeout)).unwrap();
    socket.set_write_timeout(Some(timeout)).unwrap();
    let data: String = tx.iter().map(|b| format!("{b:02x}")).collect();
    write!(
        socket,
        "GET /broadcast_tx_sync?tx=0x{data} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    socket.take(8193).read_to_string(&mut response).unwrap();
    assert!(response.len() <= 8192);
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.lines().next().unwrap().ends_with(" 200 OK"));
    let hash = hex(&Sha256::digest(tx).into());
    let expected = format!(
        r#"{{"jsonrpc":"2.0","id":-1,"result":{{"code":{code},"data":"","log":"","codespace":"","hash":"{hash}"}}}}"#
    );
    assert_eq!(body.trim_end(), expected, "unexpected CheckTx RPC response");
}

fn run(scenario: Scenario) {
    let stall = scenario == Scenario::QuorumLoss;
    let restore = scenario == Scenario::Restore;
    let history = scenario == Scenario::History;
    let wraps = history.then(|| Wraps::receive(std::io::stdin().lock()));
    let target = if restore { 3 } else { 2 };
    let target_field = format!("height={target}");
    let active = match scenario {
        Scenario::QuorumLoss | Scenario::Restore => 3,
        Scenario::CancelAfterStop => 4,
        _ => 5,
    };
    let offline = active < 5;
    let signed = match scenario {
        Scenario::Empty => None,
        Scenario::Replace | Scenario::Export | Scenario::History => Some(crate::request(X, 6)),
        Scenario::CancelAfterStop | Scenario::QuorumLoss | Scenario::Restore => {
            Some(crate::request(Y, 9))
        }
    }
    .map(|mut req| {
        req.first = target;
        req.last = target;
        crate::signed(req)
    });
    let tx = signed.as_deref();
    let exe = engine();
    let dir = if history {
        tempfile::tempdir_in(".").unwrap()
    } else {
        tempfile::tempdir().unwrap()
    };
    let (keys, _) = prepare(&exe, dir.path(), history);
    let homes = (0..5)
        .map(|i| dir.path().join(format!("node{i}")))
        .collect::<Vec<_>>();
    let mut entries = vec![(pins(X), LABELS), (pins(Y), LABELS)];
    if history {
        entries.pop();
    }
    let mut expected = Machine::new(&keys, &entries).unwrap();
    expected.execute(1, &[]).unwrap();
    let first_hash = expected.app_hash();
    let first_state = expected.canonical_state();
    if restore {
        expected.execute(2, &[]).unwrap();
    }
    if let Some(bytes) = tx {
        assert_eq!(expected.execute(target, &[bytes]).unwrap(), [0]);
        if offline {
            let slot = expected.slot(&Y).unwrap();
            assert_eq!(slot.status, crate::Status::Cancelled([9; 32]));
            assert_eq!(slot.authorization_epoch, 2);
            assert_eq!(slot.replica_epoch, 1);
            assert_eq!(expected.slot(&X).unwrap().status, crate::Status::Open);
        } else {
            let slot = expected.slot(&X).unwrap();
            assert_eq!(slot.status, crate::Status::Replaced([6; 32]));
            assert_eq!(slot.replica_epoch, 2);
            assert_eq!(slot.authority, pins(X).next);
            if !history {
                assert_eq!(expected.slot(&Y).unwrap().status, crate::Status::Open);
            }
        }
    } else {
        expected.execute(2, &[]).unwrap();
    }
    let rpc_port = tx.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let rpc = rpc_port.as_ref().map(|p| p.local_addr().unwrap());
    let interval = if tx.is_some() { "4s" } else { "1500ms" };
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
        let endpoint = rpc
            .filter(|_| i == 0)
            .map(|a| format!("tcp://{a}"))
            .unwrap_or_default();
        let level = if stall || restore {
            "consensus:debug,*:info"
        } else {
            "info"
        };
        fs::write(
            home.join("config/config.toml"),
            format!(
                r#"proxy_app = "tcp://{abci}"
log_level = "{level}"
[rpc]
laddr = "{endpoint}"
[p2p]
laddr = "tcp://{p2p}"
persistent_peers = "{others}"
allow_duplicate_ip = true
addr_book_strict = false
pex = false
upnp = false
[consensus]
timeout_commit = "{interval}"
"#
            ),
        )
        .unwrap();
    }
    let online = if restore { 4 } else { active };
    let mut first_id = None;
    let mut third = None;
    let (block, stopped) = thread::scope(|scope| {
        let old_addr = servers[3].address().unwrap();
        let mut workers = servers
            .into_iter()
            .map(|s| scope.spawn(move || s.serve_network()))
            .collect::<Vec<_>>();
        let mut nodes = Vec::new();
        let mut rpc_port = rpc_port;
        for (home, port) in homes.iter().zip(ports) {
            let file = fs::File::create(home.join("engine.log")).unwrap();
            let mut cmd = command(&exe, home, "start");
            cmd.stdout(file.try_clone().unwrap()).stderr(file);
            drop(port);
            drop(rpc_port.take());
            nodes.push(Engine(cmd.spawn().unwrap()));
        }
        let mut deadline = Instant::now() + Duration::from_secs(30);
        let mut pending = tx;
        let stopped = if offline {
            let mut first = None;
            for (i, home) in homes.iter().enumerate() {
                loop {
                    let log = fs::read_to_string(home.join("engine.log")).unwrap();
                    assert!(
                        nodes[i].0.try_wait().unwrap().is_none()
                            && !workers[i].is_finished()
                            && Instant::now() < deadline,
                        "node{i} unavailable before fault: {log}"
                    );
                    if log.contains("This node is a validator") && committed(&log, "height=1") {
                        let block = checkpoint(home, &first_hash, &first_state);
                        assert_eq!(*first.get_or_insert(block), block);
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
            let block = first.unwrap();
            // The validator set and all five voting powers remain unchanged.
            for i in (active..5).rev() {
                let mut victim = nodes.pop().unwrap();
                assert!(victim.0.try_wait().unwrap().is_none());
                victim.0.kill().unwrap();
                victim.0.wait().unwrap();
                assert_eq!(checkpoint(&homes[i], &first_hash, &first_state), block);
                println!(
                    "node{i} stopped after common height 1, block {}",
                    hex(&block)
                );
            }
            if !restore {
                submit(rpc.unwrap(), pending.take().unwrap(), 0);
                println!("node0: signed cancellation admitted with {active}/5 online");
            }
            Some(crate::machine::checkpoint::Head {
                height: 1,
                block,
                app_hash: first_hash,
            })
        } else {
            None
        };
        let mut common = None;
        if stall || restore {
            let first = stopped.unwrap();
            let until = Instant::now() + Duration::from_secs(12);
            let mut voted = [false; 3];
            loop {
                for (i, home) in homes.iter().take(active).enumerate() {
                    assert!(
                        nodes[i].0.try_wait().unwrap().is_none() && !workers[i].is_finished(),
                        "node{i} exited during quorum loss"
                    );
                    let log = fs::read_to_string(home.join("engine.log")).unwrap();
                    assert!(
                        !committed(&log, "height=2"),
                        "node{i} committed without quorum"
                    );
                    assert_eq!(checkpoint(home, &first_hash, &first_state), first.block);
                    if !voted[i]
                        && log.lines().any(|line| {
                            line.contains("signed and pushed vote")
                                && line.split_whitespace().any(|f| f == "height=2")
                        })
                    {
                        voted[i] = true;
                        println!("node{i}: signed vote at height 2");
                    }
                }
                if (restore && voted.iter().all(|v| *v)) || Instant::now() >= until {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            assert!(
                voted.iter().all(|v| *v),
                "missing height 2 votes: {voted:?}"
            );
        }
        if restore {
            // Join the old worker before reopening its exclusive writer.
            finish_worker(workers.remove(3));
            let home = &homes[3];
            let first = stopped.unwrap();
            let server = Server::resume(&home.join("lab"), &keys, entries.clone(), first).unwrap();
            let path = home.join("config/config.toml");
            let cfg = fs::read_to_string(&path).unwrap();
            let old = format!("proxy_app = \"tcp://{old_addr}\"");
            assert_eq!(cfg.matches(&old).count(), 1);
            fs::write(
                path,
                cfg.replace(
                    &old,
                    &format!("proxy_app = \"tcp://{}\"", server.address().unwrap()),
                ),
            )
            .unwrap();
            let file = fs::File::create(home.join("engine.log")).unwrap();
            let mut cmd = command(&exe, home, "start");
            cmd.stdout(file.try_clone().unwrap()).stderr(file);
            workers.insert(3, scope.spawn(move || server.serve_network()));
            nodes.push(Engine(cmd.spawn().unwrap()));
            drop(cmd);
            deadline = Instant::now() + Duration::from_secs(25);
            let hash = format!("appHash={}", hex(&first.app_hash));
            loop {
                let log = fs::read_to_string(home.join("engine.log")).unwrap();
                assert!(
                    nodes[3].0.try_wait().unwrap().is_none()
                        && !workers[3].is_finished()
                        && Instant::now() < deadline,
                    "restart failed: {log}"
                );
                if log.lines().any(|l| {
                    l.contains("Completed ABCI Handshake")
                        && l.split_whitespace().any(|f| f == "appHeight=1")
                        && l.contains(&hash)
                }) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            println!("node3: resumed at verified height 1");
        }
        if !stall {
            let mut seen = vec![false; online];
            while !seen.iter().all(|v| *v) {
                for (i, home) in homes.iter().take(online).enumerate() {
                    let log = fs::read_to_string(home.join("engine.log")).unwrap();
                    assert!(
                        nodes[i].0.try_wait().unwrap().is_none()
                            && !workers[i].is_finished()
                            && Instant::now() < deadline,
                        "node{i} stopped or timed out: {log}"
                    );
                    if restore && i == 0 && pending.is_some() && committed(&log, "height=2") {
                        submit(rpc.unwrap(), pending.take().unwrap(), 0);
                        println!(
                            "node0: quorum restored, signed cancellation admitted after height 2"
                        );
                    }
                    if !restore && i == 0 && pending.is_some() && committed(&log, "height=1") {
                        if history {
                            first_id = Some(checkpoint(home, &first_hash, &first_state));
                        }
                        let bytes = pending.take().unwrap();
                        let mut bad = bytes.to_vec();
                        *bad.last_mut().unwrap() ^= 1;
                        submit(rpc.unwrap(), &bad, 1);
                        submit(rpc.unwrap(), bytes, 0);
                        println!("node0: bad signature rejected, signed replacement admitted");
                    }
                    if seen[i]
                        || !log.contains("This node is a validator")
                        || !committed(&log, &target_field)
                    {
                        continue;
                    }
                    let block = checkpoint(home, &app_hash, &state);
                    assert_eq!(*common.get_or_insert(block), block);
                    seen[i] = true;
                    println!("node{i}: durable height {target}, block {}", hex(&block));
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
        if history {
            expected.execute(3, &[]).unwrap();
            let hash = expected.app_hash();
            let state = expected.canonical_state();
            for home in &homes {
                while !committed(
                    &fs::read_to_string(home.join("engine.log")).unwrap(),
                    "height=3",
                ) {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(25));
                }
                let id = checkpoint(home, &hash, &state);
                assert_eq!(*third.get_or_insert(id), id);
            }
        }
        assert!(pending.is_none());
        drop(nodes);
        for worker in workers {
            finish_worker(worker);
        }
        (common, stopped)
    });
    let head = block.map(|block| crate::machine::checkpoint::Head {
        height: target,
        block,
        app_hash,
    });
    if history {
        use crate::machine::checkpoint::Head;
        let first = Head {
            height: 1,
            block: first_id.unwrap(),
            app_hash: first_hash,
        };
        let second = head.unwrap();
        let tip = Head {
            height: 3,
            block: third.unwrap(),
            app_hash: expected.app_hash(),
        };
        for home in &homes {
            Store::reopen(&home.join("lab"), &keys, &entries, tip).unwrap();
        }
        let p = pins(X);
        fs::write(
            "pins",
            format!(
                "chain=dh-state\ngroup={}\nslot={}\nowner={}\ncurrent={}\nnext={}\ncancel={}\n",
                hex(&p.group),
                hex(&p.slot),
                hex(&p.owner),
                hex(&p.current),
                hex(&p.next),
                hex(&p.cancel)
            ),
        )
        .unwrap();
        let mut config = String::new();
        for key in keys {
            config += &format!("validator={}\n", hex(&key));
        }
        for label in LABELS {
            config += &format!("label={}\n", hex(&label));
        }
        fs::write("config", config).unwrap();
        fs::write("tx", tx.unwrap()).unwrap();
        let mut pins = String::new();
        for h in [first, second, tip] {
            pins += &format!("{} {} {}\n", h.height, hex(&h.block), hex(&h.app_hash));
        }
        fs::write("heads", pins).unwrap();
        // Establish trust during the original run, before the supervisor exits.
        let saved = std::process::Command::new(std::env::var_os("DH_DHRE_EXPORT").unwrap())
            .arg("--init-tip-anchor")
            .arg(std::env::current_dir().unwrap().join("anchor"))
            .arg(homes[0].join("data"))
            .args(["dh-state", "2"])
            .arg(hex(&second.block))
            .arg(hex(&second.app_hash))
            .args(keys.iter().map(hex))
            .arg(hex(&tip.block))
            .arg("3")
            .output()
            .unwrap();
        assert!(saved.status.success(), "{saved:?}");
        let original = fs::read("anchor/head.bin").unwrap();
        let identities = Keys::create(std::path::Path::new("."), wraps.unwrap()).unwrap();
        let (trust, head) = observer_fixture(&original, &identities.signing);
        assert!(
            head.block == second.block
                && head.app == second.app_hash
                && head.successor == tip.block
        );
        let round = trust
            .begin_storage(&identities.client.signing, head, Duration::from_secs(60))
            .unwrap();
        let receipts = collect(
            &identities,
            std::path::Path::new("."),
            &original,
            Round::Bootstrap,
            &[4],
            round.query(),
        );
        let archive = round.finish(&receipts).unwrap();
        archive.save(std::path::Path::new("storage")).unwrap();
        fs::write("storage-pin", hex(&archive.archive_digest())).unwrap();
        let mut config = b"DHO1".to_vec();
        config.extend(1u64.to_be_bytes());
        config.extend(identities.signing[5]);
        for key in &identities.signing[..5] {
            config.extend(key);
        }
        fs::write("observers", config).unwrap();
        fs::rename(dir.keep(), "engines").unwrap();
        let group = std::path::Path::new("five");
        fs::create_dir(group).unwrap();
        for i in 0..5 {
            Store::create(&group.join(format!("node{i}")), &keys, &entries)
                .unwrap()
                .advance(first, &[])
                .unwrap();
        }
        Store::recover_five(group, &keys, &entries, first, second, tx.unwrap(), |i| {
            if i == 2 {
                std::process::exit(89);
            }
        })
        .unwrap();
        panic!("missing supervisor exit");
    }
    for (i, home) in homes.iter().enumerate() {
        let head = if stall || i >= online {
            stopped.unwrap()
        } else {
            head.unwrap()
        };
        let reopened = Store::reopen(&home.join("lab"), &keys, &entries, head).unwrap();
        assert_eq!(reopened.head(), head);
    }
    if scenario == Scenario::Export {
        let exporter =
            fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").expect("set DH_DHRE_EXPORT"))
                .unwrap();
        let tip = hex(&head.unwrap().block).to_ascii_lowercase();
        let hash = hex(&app_hash).to_ascii_lowercase();
        let expected = format!("DHRE1\nbase=1\nstored=2\ntip={tip}\nstate-height=2\nstate-block={tip}\nstate-apphash={hash}\nresponse=2,{hash}\n");
        for home in &homes {
            let out = std::process::Command::new(&exporter)
                .arg(home.join("data"))
                .arg("dh-state")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
        }
        println!(
            "PASS: all five stopped engine summaries match independently reopened checkpoints"
        );
    }
    dir.close().unwrap();
    if restore {
        println!(
            "PASS: 4/5 reopened height 3 with Y cancelled, node4 stayed at height 1, AppHash {}",
            hex(&app_hash)
        );
        return;
    }
    if stall {
        println!(
            "PASS: 3/5 stalled for 12s, all five checkpoints reopened at height 1, Y still open"
        );
        return;
    }
    if offline {
        println!("PASS: Y cancelled on four validators, node4 reopened unchanged at height 1");
        println!(
            "PASS: four validators reopened height 2, AppHash {}",
            hex(&app_hash)
        );
        return;
    }
    if tx.is_some() {
        println!("PASS: signed replacement of X at epoch 2, Y unchanged on all five nodes");
    }
    println!(
        "PASS: five validators committed and reopened height 2, AppHash {}",
        hex(&app_hash)
    );
}

// The original DHA1 comes from the trusted run before fault injection.
fn observer_fixture(
    record: &[u8],
    signing: &[Id; 6],
) -> (crate::freshness::Trust, crate::freshness::Observation) {
    use sha2::{Digest, Sha256};
    let trust = crate::freshness::Trust::new(
        Sha256::digest(b"dh-state").into(),
        pins(X).group,
        1,
        record[36..68].try_into().unwrap(),
        signing[5],
        signing[..5].try_into().unwrap(),
    )
    .unwrap();
    let head = crate::freshness::Observation {
        height: 2,
        block: record[76..108].try_into().unwrap(),
        app: record[108..140].try_into().unwrap(),
        successor: record[140..172].try_into().unwrap(),
    };
    (trust, head)
}

#[test]
#[ignore = "requires Go, trusted DH_COMETBFT and DH_DHRE_EXPORT"]
fn network_supervisor_history() {
    use sha2::{Digest, Sha256};
    use std::process::Command;
    const CHILD: &str = "DH_TEST_HISTORY_EXIT";
    if let Some(workspace) = std::env::var_os(CHILD) {
        assert_eq!(
            fs::canonicalize(workspace).unwrap(),
            fs::canonicalize(".").unwrap()
        );
        assert_eq!(fs::read_dir(".").unwrap().count(), 0);
        run(Scenario::History);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let digest = format!("{:x}", Sha256::digest(fs::read(&helper).unwrap()));
    let wraps = Wraps::fresh();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(root)
        .env(CHILD, root)
        .env("DH_DHRE_EXPORT", &helper)
        .env("DH_COMETBFT", engine())
        .args([
            "--ignored",
            "--exact",
            "observer::validator_lab::network::network_supervisor_history",
        ])
        .spawn()
        .unwrap();
    wraps.send(child.stdin.take().unwrap());
    let child = child.wait_with_output().unwrap();
    assert_eq!(child.status.code(), Some(89), "{child:?}");
    let heads = fs::read_to_string(root.join("heads")).unwrap();
    let args = heads.split_whitespace().collect::<Vec<_>>();
    let snapshot = || {
        (0..5)
            .map(|i| fs::read(root.join(format!("five/node{i}/state.dhac"))).unwrap())
            .collect::<Vec<_>>()
    };
    let anchor = root.join("anchor");
    let record = anchor.join("head.bin");
    let original = fs::read(&record).unwrap();
    use crate::freshness::{Observation, Observer};
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };
    let identities = Keys::reopen(root, wraps).unwrap();
    let (trust, head) = observer_fixture(&original, &identities.signing);
    let pin = fs::read_to_string(root.join("storage-pin")).unwrap();
    let later = Observation {
        height: 3,
        block: head.successor,
        app: [9; 32],
        successor: [10; 32],
    };
    Observer::create(
        &root.join("observer4/later"),
        &trust,
        &identities.observer(root, 4).signing,
        later,
    )
    .unwrap();
    #[derive(Clone, Copy, PartialEq)]
    enum ReadMode {
        Five,
        Four,
        Three,
        Veto,
        StallOne,
        StallTwo,
        SlowFourth,
        SlowVeto,
        TamperedAndOffline,
        CutAndOffline,
        CutReply,
        Split,
        Replay,
        Truncated,
    }
    let mode = std::cell::Cell::new(ReadMode::Four);
    let captured = std::cell::RefCell::new(Vec::new());
    let check = |params: &[&str], writes: Option<usize>, failure: &str| {
        let saved = fs::read(&record).ok();
        let before = snapshot();
        let mut process = Command::new(env!("CARGO_BIN_EXE_rust"))
            .current_dir(root)
            .args([
                "demo-dhax-checkpoint",
                "recover-five-db",
                "pins",
                "config",
                "five",
            ])
            .args(params)
            .args(["tx", "engines"])
            .arg(&helper)
            .arg(&digest)
            .arg(&anchor)
            .args(["observers", "storage", &pin])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(
            !line.is_empty(),
            writes.is_some() || failure == "fresh observer quorum",
            "{line}"
        );
        if !line.is_empty() {
            let raw = line.trim_end().strip_prefix("DHREAD1 ").unwrap();
            assert_eq!(raw.len(), 64);
            let nonce =
                std::array::from_fn(|i| u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).unwrap());
            let query = trust.sign_read(&identities.client.signing, head, nonce);
            let mut batch = query.clone();
            match mode.get() {
                ReadMode::Replay => batch = captured.borrow().clone(),
                m => {
                    let (round, missing): (_, &[u8]) = match m {
                        ReadMode::Three => (Round::Read, &[1, 4]),
                        ReadMode::Four => (Round::Read, &[1]),
                        ReadMode::StallOne => (Round::StallOne, &[]),
                        ReadMode::StallTwo => (Round::StallTwo, &[]),
                        ReadMode::SlowFourth => (Round::SlowFourth, &[1]),
                        ReadMode::SlowVeto => (Round::SlowVeto, &[]),
                        ReadMode::TamperedAndOffline => (Round::Tampered, &[1]),
                        ReadMode::CutAndOffline => (Round::CutReply, &[1]),
                        ReadMode::CutReply => (Round::CutReply, &[]),
                        ReadMode::Split => (Round::Split, &[1]),
                        ReadMode::Veto => (Round::Veto, &[]),
                        _ => (Round::Read, &[]),
                    };
                    let replies = collect(&identities, root, &original, round, missing, &query);
                    let expected = match m {
                        ReadMode::StallOne | ReadMode::CutReply => 4,
                        ReadMode::StallTwo
                        | ReadMode::CutAndOffline
                        | ReadMode::TamperedAndOffline => 3,
                        _ => 5 - missing.len(),
                    };
                    assert_eq!(replies.len(), expected);
                    batch.extend(replies.into_iter().flatten());
                    if m == ReadMode::Truncated {
                        captured.replace(batch.clone());
                        batch.push(0);
                    }
                }
            }
            process.stdin.take().unwrap().write_all(&batch).unwrap();
        }
        let out = process.wait_with_output().unwrap();
        assert_eq!(fs::read(&record).ok(), saved);
        if let Some(count) = writes {
            assert!(out.status.success(), "{out:?}");
            let hash = args[5].to_ascii_lowercase();
            let expected = format!(
                "DHAC lab five-fresh-history-verified writes={count} height=2 AppHash={hash}. No activation."
            );
            assert_eq!(String::from_utf8(out.stdout).unwrap().trim_end(), expected);
        } else {
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(failure),
                "{out:?}"
            );
        }
        if writes.unwrap_or(0) == 0 {
            assert_eq!(snapshot(), before);
        }
    };
    let before = snapshot();
    assert_ne!(before[0], before[4]);
    let db = root.join("engines/node4/data/blockstore.db");
    let moved = root.join("held");
    fs::rename(&db, &moved).unwrap();
    check(&args, None, "history verification failed");
    fs::rename(&moved, &db).unwrap();
    let mut wrong = args.clone();
    let foreign = "ab".repeat(32);
    wrong[1] = &foreign;
    check(&wrong, None, "history verification failed");
    let tx = fs::read(root.join("tx")).unwrap();
    let mut other = crate::request(X, 6);
    other.first = 1;
    other.last = 2;
    fs::write(root.join("tx"), crate::signed(other)).unwrap();
    check(&args, None, "history verification failed");
    fs::write(root.join("tx"), tx).unwrap();
    let reject_anchor = || check(&args, None, "independent recovery anchor");
    let lock = anchor.join("writer.lock");
    fs::create_dir(&lock).unwrap();
    reject_anchor();
    fs::remove_dir(&lock).unwrap();
    fs::remove_file(&record).unwrap();
    reject_anchor();
    assert!(!record.exists());

    // Model a newer trusted observation with a valid checksum. The five
    // stopped databases still have valid signatures, but are now too old.
    let mut newer = original.clone();
    newer[68..76].copy_from_slice(&3u64.to_be_bytes());
    newer[76..108].copy_from_slice(&original[140..172]);
    for (dst, pair) in newer[108..140]
        .iter_mut()
        .zip(args[8].as_bytes().chunks_exact(2))
    {
        *dst = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    newer[140..172].fill(42);
    let seal = Sha256::digest(&newer[..172]);
    newer[172..].copy_from_slice(&seal);
    fs::write(&record, &newer).unwrap();
    reject_anchor();

    // A conflicting successor at the same height must also fail.
    let mut fork = original.clone();
    fork[140] ^= 1;
    let seal = Sha256::digest(&fork[..172]);
    fork[172..].copy_from_slice(&seal);
    fs::write(&record, &fork).unwrap();
    reject_anchor();
    fs::write(&record, &original).unwrap();
    let archive = root.join("storage");
    let bytes = fs::read(&archive).unwrap();
    fs::write(&archive, &bytes[..bytes.len() - 1]).unwrap();
    check(&args, None, "invalid storage quorum archive");
    fs::write(&archive, bytes).unwrap();
    let config = root.join("observers");
    let good = fs::read(&config).unwrap();
    let mut bad = good.clone();
    bad[12..44].copy_from_slice(&pins(X).owner);
    fs::write(&config, bad).unwrap();
    check(&args, None, "invalid observer configuration");
    fs::write(&config, good).unwrap();
    for fault in [
        ReadMode::Three,
        ReadMode::Truncated,
        ReadMode::Replay,
        ReadMode::Veto,
        ReadMode::SlowVeto,
        ReadMode::StallTwo,
        ReadMode::CutAndOffline,
        ReadMode::TamperedAndOffline,
    ] {
        mode.set(fault);
        check(&args, None, "fresh observer quorum");
        assert!(!lock.exists());
    }
    mode.set(ReadMode::CutReply);
    check(&args, Some(2), "");
    assert_eq!(snapshot(), vec![before[0].clone(); 5]);
    for retry in [
        ReadMode::StallOne,
        ReadMode::Split,
        ReadMode::Four,
        ReadMode::SlowFourth,
        ReadMode::Five,
    ] {
        mode.set(retry);
        check(&args, Some(0), "");
        assert!(!lock.exists());
    }
    fs::write(&record, &newer).unwrap();
    reject_anchor();
    assert!(!lock.exists());
}
