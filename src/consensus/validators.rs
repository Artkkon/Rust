//! An empty block and optional signed replacement in five fresh, loopback-only CometBFT homes.
use super::{
    observer::{command, genesis, verify, Engine},
    Head, Machine, Store,
};
use crate::consensus::{
    machine::checkpoint::session::{server::Server, Session},
    machine::Status,
    roles::{Pins, Roles},
    wire::{self, Action},
};
use std::{
    fs,
    io::{self, Read},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

type Id = [u8; 32];
include!("validator_key.rs");

const ERROR: &str = "isolated five-validator lab failed";
fn fail() -> io::Error {
    io::Error::other(ERROR)
}

fn setup(exe: &Path, home: &Path, action: &str) -> io::Result<String> {
    let stop = AtomicBool::new(false);
    let mut cmd = command(exe, home, action);
    cmd.stderr(Stdio::null()).stdout(if action == "init" {
        Stdio::null()
    } else {
        Stdio::piped()
    });
    let mut child = Engine(cmd.spawn()?, &stop);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.0.try_wait()? {
            if !status.success() {
                return Err(fail());
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err(fail());
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut output = String::new();
    if let Some(pipe) = child.0.stdout.take() {
        pipe.take(513).read_to_string(&mut output)?;
    }
    if output.len() > 512 {
        return Err(fail());
    }
    Ok(output.trim_end().to_owned())
}

fn committed(home: &Path, target: &str) -> io::Result<bool> {
    let mut bytes = Vec::new();
    fs::File::open(home.join("engine.log"))?
        .take(262145)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err(fail());
    }
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.contains("This node is a validator")
        && text
            .lines()
            .any(|l| l.contains("committed state") && l.split_whitespace().any(|w| w == target)))
}

pub(super) fn run(
    exe: &Path,
    digest: Id,
    pins: Pins<'_>,
    labels: [Id; 5],
    replacement: Option<&[u8]>,
) -> Result<Head, &'static str> {
    if let Some(bytes) = replacement {
        const BAD: &str = "invalid signed replacement for lab height 2";
        let tx = wire::decode(bytes).map_err(|_| BAD)?;
        if !matches!(tx.action, Action::Replace { .. })
            || tx.previous.labels != labels
            || tx.replica_epoch != 1
            || tx.authorization_epoch != 1
            || tx.key_epoch != 1
            || !(tx.first..=tx.last).contains(&2)
        {
            return Err(BAD);
        }
        Roles::new(pins.clone())
            .and_then(|r| r.verify_signatures(bytes))
            .map_err(|_| BAD)?;
    }
    verify(exe, digest)?;
    let root = tempfile::tempdir().map_err(|_| ERROR)?;
    let result = network(exe, root.path(), pins, labels, replacement);
    root.close()
        .map_err(|_| "validator cleanup failed; keep temporary keys private")?;
    result.map_err(|_| ERROR)
}

fn network(
    exe: &Path,
    root: &Path,
    pins: Pins<'_>,
    labels: [Id; 5],
    replacement: Option<&[u8]>,
) -> io::Result<Head> {
    let homes: [PathBuf; 5] = std::array::from_fn(|i| root.join(format!("node{i}")));
    let mut keys = [[0; 32]; 5];
    let mut peers = Vec::new();
    let mut ports = Vec::new();
    for (i, home) in homes.iter().enumerate() {
        fs::create_dir(home)?;
        setup(exe, home, "init")?;
        keys[i] = public_key(&setup(exe, home, "show-validator")?).ok_or_else(fail)?;
        let id = setup(exe, home, "show-node-id")?;
        if id.len() != 40 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(fail());
        }
        let port = TcpListener::bind("127.0.0.1:0")?;
        peers.push(format!("{id}@{}", port.local_addr()?));
        ports.push(port);
    }
    let chain = std::str::from_utf8(pins.chain).map_err(|_| fail())?;
    let slot = pins.slot;
    let entries = vec![(pins, labels)];
    let mut reference = Machine::new(&keys, &entries).map_err(|_| fail())?;
    let initial: String = reference
        .app_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let genesis = genesis(keys, chain, &initial);
    reference.execute(1, &[]).map_err(|_| fail())?;
    let target = if let Some(tx) = replacement {
        if reference.execute(2, &[tx]).map_err(|_| fail())? != [0] {
            return Err(fail());
        }
        let result = reference.slot(&slot).ok_or_else(fail)?;
        if result.replica_epoch != 2
            || result.authority != entries[0].0.next
            || !matches!(result.status, Status::Replaced(_))
        {
            return Err(fail());
        }
        "height=2"
    } else {
        "height=1"
    };
    let mut servers = Vec::new();
    for (i, home) in homes.iter().enumerate() {
        let store = Store::create(&home.join("lab"), &keys, &entries)?;
        let app = Session::validator_lab(store, replacement).map_err(|_| fail())?;
        let server = Server::bind(app, entries.clone())?;
        let abci = server.address()?;
        let addr = ports[i].local_addr()?;
        let others = peers
            .iter()
            .enumerate()
            .filter(|(j, _)| i != *j)
            .map(|(_, p)| p.as_str())
            .collect::<Vec<_>>()
            .join(",");
        fs::write(home.join("config/genesis.json"), &genesis)?;
        fs::write(
            home.join("config/config.toml"),
            format!(
                r#"proxy_app = "tcp://{abci}"
[rpc]
laddr = ""
[p2p]
laddr = "tcp://{addr}"
persistent_peers = "{others}"
allow_duplicate_ip = true
addr_book_strict = false
pex = false
upnp = false
[consensus]
timeout_commit = "5s"
"#
            ),
        )?;
        servers.push(server);
    }
    let stop = AtomicBool::new(false);
    let head = thread::scope(|scope| -> io::Result<Head> {
        let mut nodes = Vec::new();
        let mut workers = Vec::new();
        for ((home, port), server) in homes.iter().zip(ports).zip(servers) {
            let log = fs::File::create(home.join("engine.log"))?;
            let mut cmd = command(exe, home, "start");
            cmd.stdout(log.try_clone()?).stderr(log);
            drop(port);
            nodes.push(Engine(cmd.spawn()?, &stop));
            let cancel = &stop;
            workers.push(scope.spawn(move || server.serve_validator_lab(cancel)));
        }
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if Instant::now() >= deadline || workers.iter().any(|w| w.is_finished()) {
                return Err(fail());
            }
            let mut done = true;
            for (node, home) in nodes.iter_mut().zip(&homes) {
                if node.0.try_wait()?.is_some() {
                    return Err(fail());
                }
                done &= committed(home, target)?;
            }
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        drop(nodes);
        let mut common = None;
        for worker in workers {
            let head = worker.join().map_err(|_| fail())??;
            if head.app_hash != reference.app_hash() || *common.get_or_insert(head) != head {
                return Err(fail());
            }
        }
        common.ok_or_else(fail)
    })?;
    for home in &homes {
        let store = Store::reopen(&home.join("lab"), &keys, &entries, head)?;
        if store.verified_head()? != head
            || store.view().slot(&slot) != reference.slot(&slot)
            || replacement.is_some_and(|tx| store.view().accepts_proposal(3, &[tx]))
        {
            return Err(fail());
        }
    }
    Ok(head)
}
