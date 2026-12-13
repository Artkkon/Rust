//! An empty block and optional signed operation in five fresh, loopback-only CometBFT homes.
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

pub(super) enum Fifth {
    Online,
    Offline,
    Rejoin,
}
pub(super) enum ProofMode {
    Online,
    Offline,
    ReplayFifth,
    Rejoin,
    AnchoredRejoin(PathBuf),
    Restart(PathBuf),
    Crash(PathBuf),
    CrashReplace(PathBuf),
}
pub(super) enum Plan {
    Empty,
    Replace(Vec<u8>),
    ProveReplace {
        mode: ProofMode,
        bytes: Vec<u8>,
        helper: PathBuf,
        digest: Id,
    },
    RejoinReplace {
        bytes: Vec<u8>,
        cancellation: Vec<u8>,
        exporter: Option<(PathBuf, Id)>,
    },
    Cancel {
        bytes: Vec<u8>,
        fifth: Fifth,
        probe: Option<Vec<u8>>,
    },
}

impl Plan {
    fn exporter(&self) -> Option<(&Path, &Id)> {
        match self {
            Self::RejoinReplace {
                exporter: Some((helper, digest)),
                ..
            }
            | Self::ProveReplace {
                mode:
                    ProofMode::Rejoin
                    | ProofMode::AnchoredRejoin(_)
                    | ProofMode::Restart(_)
                    | ProofMode::Crash(_)
                    | ProofMode::CrashReplace(_),
                helper,
                digest,
                ..
            } => Some((helper.as_path(), digest)),
            _ => None,
        }
    }

    fn operation(&self) -> Option<&[u8]> {
        match self {
            Self::Empty => None,
            Self::Replace(bytes)
            | Self::ProveReplace { bytes, .. }
            | Self::RejoinReplace { bytes, .. }
            | Self::Cancel { bytes, .. } => Some(bytes),
        }
    }

    fn probe(&self) -> Option<&[u8]> {
        match self {
            Self::Cancel { probe, .. } => probe.as_deref(),
            Self::RejoinReplace { cancellation, .. } => Some(cancellation),
            _ => None,
        }
    }

    fn check(&self, pins: &Pins<'_>, labels: [Id; 5]) -> Result<(), &'static str> {
        let check = |bytes: &[u8], cancel: bool, height: u64, error: &'static str| {
            let tx = wire::decode(bytes).map_err(|_| error)?;
            if !matches!(
                (cancel, tx.action),
                (true, Action::Cancel { .. }) | (false, Action::Replace { .. })
            ) || tx.previous.labels != labels
                || tx.replica_epoch != 1
                || tx.authorization_epoch != 1
                || tx.key_epoch != 1
                || !(tx.first..=tx.last).contains(&height)
            {
                return Err(error);
            }
            Roles::new(pins.clone())
                .and_then(|r| r.verify_signatures(bytes))
                .map_err(|_| error)
        };
        match self {
            Self::Empty => Ok(()),
            Self::Replace(bytes) | Self::ProveReplace { bytes, .. } => check(
                bytes,
                false,
                2,
                "invalid signed replacement for lab height 2",
            ),
            Self::RejoinReplace {
                bytes,
                cancellation,
                ..
            } => {
                check(
                    bytes,
                    false,
                    2,
                    "invalid signed replacement for lab height 2",
                )?;
                check(
                    cancellation,
                    true,
                    3,
                    "invalid signed cancellation probe for lab height 3",
                )?;
                let replacement = wire::decode(bytes).map_err(|_| ERROR)?;
                let probe = wire::decode(cancellation).map_err(|_| ERROR)?;
                if replacement.last < 3 || replacement.operation == probe.operation {
                    return Err("replacement must remain valid at height 3 with distinct probe ID");
                }
                Ok(())
            }
            Self::Cancel { bytes, probe, .. } => {
                check(
                    bytes,
                    true,
                    2,
                    "invalid signed cancellation for lab height 2",
                )?;
                if let Some(probe) = probe {
                    check(
                        probe,
                        false,
                        3,
                        "invalid signed replacement probe for lab height 3",
                    )?;
                }
                Ok(())
            }
        }
    }
}

pub(super) fn run(
    exe: &Path,
    digest: Id,
    pins: Pins<'_>,
    labels: [Id; 5],
    plan: &Plan,
) -> Result<Head, &'static str> {
    plan.check(&pins, labels)?;
    if let Plan::ProveReplace {
        mode:
            ProofMode::AnchoredRejoin(path)
            | ProofMode::Restart(path)
            | ProofMode::Crash(path)
            | ProofMode::CrashReplace(path),
        ..
    } = plan
    {
        // The helper also uses exclusive directory creation at publication.
        if !path.is_absolute()
            || !path.parent().is_some_and(Path::is_dir)
            || !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            return Err("anchor requires a new absolute directory under an existing parent");
        }
    }
    if let Plan::ProveReplace { helper, digest, .. } = plan {
        verify(helper, *digest).map_err(|_| "invalid head verifier path or digest")?;
    } else if let Some((helper, sha)) = plan.exporter() {
        verify(helper, *sha).map_err(|_| "invalid alignment exporter path or digest")?;
    }
    verify(exe, digest)?;
    let root = tempfile::tempdir().map_err(|_| ERROR)?;
    let result = network(exe, digest, root.path(), pins, labels, plan);
    root.close()
        .map_err(|_| "validator cleanup failed; keep temporary keys private")?;
    result.map_err(|_| ERROR)
}

fn network(
    exe: &Path,
    engine_digest: Id,
    root: &Path,
    pins: Pins<'_>,
    labels: [Id; 5],
    plan: &Plan,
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
    let genesis_head = Head {
        height: 0,
        block: [0; 32],
        app_hash: reference.app_hash(),
    };
    let crash = matches!(
        plan,
        Plan::ProveReplace {
            mode: ProofMode::Crash(_),
            ..
        }
    );
    let crash_replace = matches!(
        plan,
        Plan::ProveReplace {
            mode: ProofMode::CrashReplace(_),
            ..
        }
    );
    let check_engine = |home: &Path, prior: Head, app: Head| -> io::Result<()> {
        if let Some((helper, sha)) = plan.exporter() {
            verify(helper, *sha).map_err(|_| fail())?;
            let engine =
                super::restart::export(helper, &home.join("data"), chain.as_bytes(), prior)
                    .map_err(|_| fail())?;
            if home == homes[4]
                && ((crash && app.height == 3) || (crash_replace && app.height == 2))
            {
                if !matches!(
                    super::restart::decide(app, prior, app, engine),
                    Ok(super::restart::Decision::Saved)
                ) {
                    return Err(fail());
                }
            } else if !engine.aligned_with(app) {
                return Err(fail());
            }
        }
        Ok(())
    };
    let initial: String = reference
        .app_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let genesis = genesis(keys, chain, &initial);
    reference.execute(1, &[]).map_err(|_| fail())?;
    let first_hash = reference.app_hash();
    let first_slot = reference.slot(&slot);
    let rejoin_proof = matches!(
        plan,
        Plan::ProveReplace {
            mode: ProofMode::Rejoin
                | ProofMode::AnchoredRejoin(_)
                | ProofMode::Restart(_)
                | ProofMode::Crash(_),
            ..
        }
    );
    let rejoin = rejoin_proof
        || matches!(
            plan,
            Plan::RejoinReplace { .. }
                | Plan::Cancel {
                    fifth: Fifth::Rejoin,
                    ..
                }
        );
    let offline_proof = matches!(
        plan,
        Plan::ProveReplace {
            mode: ProofMode::Offline | ProofMode::ReplayFifth,
            ..
        }
    );
    let offline = offline_proof
        || rejoin
        || matches!(
            plan,
            Plan::Cancel {
                fifth: Fifth::Offline,
                ..
            }
        );
    let interval = if rejoin { "10s" } else { "5s" };
    let mut reports = Vec::new();
    // The probe is advisory only. Demonstrate that it would be admissible
    // at exactly the same height on an otherwise unchanged control machine.
    if let Some(probe) = plan.probe() {
        let mut control = Machine::new(&keys, &entries).map_err(|_| fail())?;
        for h in 1..=2 {
            control.execute(h, &[]).map_err(|_| fail())?;
        }
        if matches!(plan, Plan::RejoinReplace { .. })
            && !control.accepts_proposal(3, &[plan.operation().ok_or_else(fail)?])
        {
            return Err(fail());
        }
        if !control.accepts_proposal(3, &[probe]) {
            return Err(fail());
        }
    }
    let target = if let Some(tx) = plan.operation() {
        if reference.execute(2, &[tx]).map_err(|_| fail())? != [0] {
            return Err(fail());
        }
        let result = reference.slot(&slot).ok_or_else(fail)?;
        let signed = wire::decode(tx).map_err(|_| fail())?;
        let operation = signed.operation;
        if let Action::Replace { next, .. } = signed.action {
            if result.labels != next.labels || result.key_epoch != signed.key_epoch {
                return Err(fail());
            }
        }
        match plan {
            Plan::Replace(_) | Plan::ProveReplace { .. } | Plan::RejoinReplace { .. }
                if result.replica_epoch == 2
                    && result.authorization_epoch == 1
                    && result.authority == entries[0].0.next
                    && result.status == Status::Replaced(operation) => {}
            Plan::Cancel { .. }
                if result.replica_epoch == 1
                    && result.authorization_epoch == 2
                    && result.authority == entries[0].0.current
                    && result.labels == labels
                    && result.status == Status::Cancelled(operation) => {}
            _ => return Err(fail()),
        }
        "height=2"
    } else {
        "height=1"
    };
    let second_hash = reference.app_hash();
    let proof = matches!(plan, Plan::ProveReplace { .. });
    let target = if proof && !crash_replace {
        let before = reference.slot(&slot);
        reference.execute(3, &[]).map_err(|_| fail())?;
        if reference.slot(&slot) != before {
            return Err(fail());
        }
        "height=3"
    } else {
        target
    };
    let mut replacement_fault = None;
    let mut pauses = Vec::new();
    let mut servers = Vec::new();
    let mut configs = Vec::new();
    for (i, home) in homes.iter().enumerate() {
        let store = Store::create(&home.join("lab"), &keys, &entries)?;
        // The isolated fifth application is never provisioned for height two.
        let operation = if offline && i == 4 {
            None
        } else {
            plan.operation()
        };
        let mut app = Session::validator_lab(store, operation).map_err(|_| fail())?;
        if crash_replace && i == 4 {
            let first = app.pause_first_commit().map_err(|_| fail())?;
            let fault = app.interrupt_replacement_commit().map_err(|_| fail())?;
            replacement_fault = Some((first, fault));
        }
        if proof && !offline && !crash_replace {
            reports.push(app.enable_replacement_proof().map_err(|_| fail())?);
        }
        if offline && i < 4 {
            pauses.push(app.pause_first_commit().map_err(|_| fail())?);
            if offline_proof || rejoin_proof {
                reports.push(app.enable_offline_proof().map_err(|_| fail())?);
            } else if rejoin {
                reports.push(app.report_second_commit().map_err(|_| fail())?);
            }
        }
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
timeout_commit = "{interval}"
"#
            ),
        )?;
        configs.push(fs::read_to_string(home.join("config/config.toml"))?);
        servers.push(server);
    }
    let stops: [AtomicBool; 6] = std::array::from_fn(|_| AtomicBool::new(false));
    let old_address = servers[4].address()?;
    let mut checked_prior = None;
    let mut rejoin_second = None;
    let (head, stopped) = thread::scope(|scope| -> io::Result<(Head, Option<Head>)> {
        // Drop release senders on any early return before scoped workers join.
        let pauses = pauses;
        let mut nodes = Vec::new();
        let mut workers = Vec::new();
        for ((home, port), server) in homes.iter().zip(ports).zip(servers) {
            let log = fs::File::create(home.join("engine.log"))?;
            let mut cmd = command(exe, home, "start");
            cmd.stdout(log.try_clone()?).stderr(log);
            drop(port);
            let cancel = &stops[nodes.len()];
            nodes.push(Engine(cmd.spawn()?, cancel));
            workers.push(scope.spawn(move || server.serve_validator_lab(cancel)));
        }
        let deadline = Instant::now() + Duration::from_secs(if rejoin { 65 } else { 45 });
        let mut interrupted = None;
        if let Some(((first_rx, release), (published, finish))) = replacement_fault {
            let first = first_rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| fail())?;
            if first.height != 1 || first.app_hash != first_hash {
                return Err(fail());
            }
            checked_prior = Some(first);
            release.send(()).map_err(|_| fail())?;
            let durable = published
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| fail())?;
            if durable.height != 2 || durable.app_hash != second_hash {
                return Err(fail());
            }
            let mut fifth = nodes.pop().ok_or_else(fail)?;
            fifth.0.kill()?;
            fifth.0.wait()?;
            drop(fifth);
            finish.send(()).map_err(|_| fail())?;
            let result = workers.pop().ok_or_else(fail)?.join().map_err(|_| fail())?;
            if result.is_ok() || committed(&homes[4], "height=2")? {
                return Err(fail());
            }
            interrupted = Some(durable);
        }
        let stopped = if offline {
            let mut first = None;
            for (published, _) in &pauses {
                let h = published
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| fail())?;
                if h.height != 1 || h.app_hash != first_hash || *first.get_or_insert(h) != h {
                    return Err(fail());
                }
            }
            let first = first.ok_or_else(fail)?;
            let mut fifth = nodes.pop().ok_or_else(fail)?;
            while !committed(&homes[4], "height=1")? {
                if Instant::now() >= deadline || fifth.0.try_wait()?.is_some() {
                    return Err(fail());
                }
                thread::sleep(Duration::from_millis(20));
            }
            fifth.0.kill()?;
            fifth.0.wait()?;
            drop(fifth);
            let held = workers
                .pop()
                .ok_or_else(fail)?
                .join()
                .map_err(|_| fail())??;
            if held != first {
                return Err(fail());
            }
            for (_, release) in pauses {
                release.send(()).map_err(|_| fail())?;
            }
            Some(first)
        } else {
            None
        };
        loop {
            if Instant::now() >= deadline || workers.iter().any(|w| w.is_finished()) {
                return Err(fail());
            }
            let mut done = true;
            for (node, home) in nodes.iter_mut().zip(&homes) {
                if node.0.try_wait()?.is_some() {
                    return Err(fail());
                }
                done &= committed(home, if rejoin_proof { "height=2" } else { target })?;
            }
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        if rejoin {
            let first = stopped.ok_or_else(fail)?;
            let mut agreed = None;
            if reports.len() != 4 {
                return Err(fail());
            }
            for rx in &reports {
                let h = rx
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| fail())?;
                if h.height != 2 || h.app_hash != second_hash || *agreed.get_or_insert(h) != h {
                    return Err(fail());
                }
            }
            let home = &homes[4];
            let store = Store::reopen(&home.join("lab"), &keys, &entries, first)?;
            if store.verified_head()? != first || store.view().slot(&slot) != first_slot {
                return Err(fail());
            }
            if plan.exporter().is_some() {
                check_engine(home, genesis_head, first)?;
                checked_prior = Some(first);
            }
            let second = agreed.ok_or_else(fail)?;
            let mut app = if rejoin_proof {
                let (app, rx) = Session::rejoin_proof(store, second).map_err(|_| fail())?;
                reports.clear();
                reports.push(rx);
                rejoin_second = Some(second);
                app
            } else {
                Session::pinned(store, second).map_err(|_| fail())?
            };
            let interruption = if crash {
                Some(app.interrupt_third_commit().map_err(|_| fail())?)
            } else {
                None
            };
            let server = Server::bind(app, entries.clone())?;
            // Only the ABCI address changes. Retain the engine DB, WAL,
            // signing state, validator key and the original P2P identity.
            let path = home.join("config/config.toml");
            let config = fs::read_to_string(&path)?;
            let old = format!("proxy_app = \"tcp://{old_address}\"");
            if config.matches(&old).count() != 1 {
                return Err(fail());
            }
            fs::write(
                &path,
                config.replace(
                    &old,
                    &format!("proxy_app = \"tcp://{}\"", server.address()?),
                ),
            )?;
            configs[4] = fs::read_to_string(&path)?;
            let log = fs::File::create(home.join("engine.log"))?;
            let mut cmd = command(exe, home, "start");
            cmd.stdout(log.try_clone()?).stderr(log);
            let stop = &stops[5];
            nodes.push(Engine(cmd.spawn()?, stop));
            workers.push(scope.spawn(move || server.serve_catchup(stop)));
            if let Some((published, finish)) = interruption {
                let durable = published
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| fail())?;
                if durable.height != 3 || durable.app_hash != reference.app_hash() {
                    return Err(fail());
                }
                let mut fifth = nodes.pop().ok_or_else(fail)?;
                fifth.0.kill()?;
                fifth.0.wait()?;
                drop(fifth);
                finish.send(()).map_err(|_| fail())?;
                let result = workers.pop().ok_or_else(fail)?.join().map_err(|_| fail())?;
                if result.is_ok() || committed(home, "height=3")? {
                    return Err(fail());
                }
                // The failed transport is not evidence of publication. Reopen
                // the application and require the retained response below.
                let reopened = Store::reopen(&home.join("lab"), &keys, &entries, durable)?;
                if reopened.verified_head()? != durable {
                    return Err(fail());
                }
                interrupted = Some(durable);
            }
            loop {
                if Instant::now() >= deadline || workers.iter().any(|w| w.is_finished()) {
                    return Err(fail());
                }
                let mut complete = true;
                for (node, peer) in nodes.iter_mut().zip(&homes) {
                    if node.0.try_wait()?.is_some() {
                        return Err(fail());
                    }
                    complete &= committed(peer, target)?;
                }
                if complete {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
        }
        drop(nodes);
        let mut common = interrupted;
        for worker in workers {
            let head = worker.join().map_err(|_| fail())??;
            if head.app_hash != reference.app_hash() || *common.get_or_insert(head) != head {
                return Err(fail());
            }
        }
        Ok((
            common.ok_or_else(fail)?,
            if rejoin { None } else { stopped },
        ))
    })?;
    if let Some(first) = stopped {
        let store = Store::reopen(&homes[4].join("lab"), &keys, &entries, first)?;
        if store.verified_head()? != first
            || store.view().slot(&slot) != first_slot
            || !store
                .view()
                .accepts_proposal(2, &[plan.operation().ok_or_else(fail)?])
        {
            return Err(fail());
        }
    }
    for home in homes.iter().take(if stopped.is_some() { 4 } else { 5 }) {
        let store = Store::reopen(&home.join("lab"), &keys, &entries, head)?;
        if store.verified_head()? != head
            || store.view().slot(&slot) != reference.slot(&slot)
            || plan
                .probe()
                .is_some_and(|tx| store.view().accepts_proposal(head.height + 1, &[tx]))
            || plan
                .operation()
                .is_some_and(|tx| store.view().accepts_proposal(head.height + 1, &[tx]))
        {
            return Err(fail());
        }
    }
    if let Some(second) = rejoin_second.or(checked_prior.filter(|_| crash_replace)) {
        for home in &homes {
            check_engine(home, second, head)?;
        }
    } else if plan.exporter().is_some() {
        check_engine(&homes[4], checked_prior.ok_or_else(fail)?, head)?;
    }
    if let Plan::ProveReplace {
        helper,
        digest,
        mode,
        ..
    } = plan
    {
        let participants = if offline_proof { 4 } else { 5 };
        if head.height != (if crash_replace { 2 } else { 3 })
            || reports.len()
                != (if crash_replace {
                    0
                } else if rejoin_proof {
                    1
                } else {
                    participants
                })
            || stopped.is_some() != offline_proof
        {
            return Err(fail());
        }
        let mut common = rejoin_second.or(checked_prior.filter(|_| crash_replace));
        for rx in reports {
            let h = rx.try_recv().map_err(|_| fail())?;
            if h.height != 2 || h.app_hash != second_hash || *common.get_or_insert(h) != h {
                return Err(fail());
            }
        }
        let prior = common.ok_or_else(fail)?;
        verify(helper, *digest).map_err(|_| fail())?;
        verify_stopped_heads(
            helper,
            &homes[..participants],
            chain,
            &keys,
            prior,
            head,
            mode,
        )?;
        if matches!(
            mode,
            ProofMode::Restart(_) | ProofMode::Crash(_) | ProofMode::CrashReplace(_)
        ) {
            verify(exe, engine_digest).map_err(|_| fail())?;
            let before = reference.slot(&slot);
            reference
                .execute(head.height + 1, &[])
                .map_err(|_| fail())?;
            if reference.slot(&slot) != before {
                return Err(fail());
            }
            let mut resumed = Vec::new();
            for (i, home) in homes.iter().enumerate() {
                let key = home.join("config/priv_validator_key.json");
                let peer = home.join("config/node_key.json");
                let state = home.join("data/priv_validator_state.json");
                for path in [&key, &peer, &state, &home.join("data/cs.wal/wal")] {
                    let meta = fs::symlink_metadata(path)?;
                    if !meta.is_file() || meta.len() == 0 {
                        return Err(fail());
                    }
                }
                if fs::read_to_string(home.join("config/genesis.json"))? != genesis
                    || public_key(&setup(exe, home, "show-validator")?) != Some(keys[i])
                    || peers[i].split_once('@').map(|p| p.0)
                        != Some(setup(exe, home, "show-node-id")?.as_str())
                {
                    return Err(fail());
                }
                let store = Store::reopen(&home.join("lab"), &keys, &entries, head)?;
                let server = Server::bind(
                    (if crash_replace {
                        Session::resume_after_replacement(store)
                    } else {
                        Session::resume_lab(store)
                    })
                    .map_err(|_| fail())?,
                    entries.clone(),
                )?;
                let path = home.join("config/config.toml");
                if fs::read_to_string(&path)? != configs[i] {
                    return Err(fail());
                }
                let (_, rest) = configs[i].split_once('\n').ok_or_else(fail)?;
                fs::write(
                    path,
                    format!("proxy_app = \"tcp://{}\"\n{rest}", server.address()?),
                )?;
                resumed.push(server);
            }
            // Check every signer before starting even the first engine.
            let mut observed = Vec::new();
            for (home, key) in homes.iter().zip(keys) {
                let hex = |id: Id| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let state = signer_digest(home)?;
                let expected = format!(
                    "DHSIGN1 height={} block={} key={} state={}\n",
                    head.height,
                    hex(head.block),
                    hex(key),
                    hex(state)
                );
                let mut cmd = std::process::Command::new(helper);
                cmd.arg("--verify-tip-signer")
                    .arg(hex(key))
                    .arg(home.join("data"))
                    .arg(chain)
                    .arg(prior.height.to_string())
                    .arg(hex(prior.block))
                    .arg(hex(prior.app_hash))
                    .args(keys.map(hex))
                    .arg(hex(head.block))
                    .arg(head.height.to_string());
                if super::restart::bounded_output(&mut cmd).map_err(|_| fail())?
                    != expected.as_bytes()
                {
                    return Err(fail());
                }
                observed.push(state);
            }
            for (home, state) in homes.iter().zip(observed) {
                if signer_digest(home)? != state {
                    return Err(fail());
                }
            }
            let next_head = restart_all(
                exe,
                &homes,
                resumed,
                if crash_replace {
                    "height=3"
                } else {
                    "height=4"
                },
            )?;
            if next_head.height != head.height + 1 || next_head.app_hash != reference.app_hash() {
                return Err(fail());
            }
            for home in &homes {
                check_engine(home, head, next_head)?;
                let reopened = Store::reopen(&home.join("lab"), &keys, &entries, next_head)?;
                if reopened.verified_head()? != next_head || reopened.view().slot(&slot) != before {
                    return Err(fail());
                }
            }
            verify(helper, *digest).map_err(|_| fail())?;
            verify_stopped_heads(helper, &homes, chain, &keys, head, next_head, mode)?;
            return Ok(head);
        }
        // Only after every stopped blockstore passed verification. Replay
        // locally, without importing another application's checkpoint.
        if let Plan::ProveReplace {
            mode: ProofMode::ReplayFifth,
            bytes,
            ..
        } = plan
        {
            let path = homes[4].join("lab");
            let first = stopped.ok_or_else(fail)?;
            let store = Store::reopen(&path, &keys, &entries, first)?;
            if store.verified_head()? != first || store.view().slot(&slot) != first_slot {
                return Err(fail());
            }
            let mut app = Session::pinned(store, prior).map_err(|_| fail())?;
            let result = app
                .finalize_block(2, &prior.block, &[bytes])
                .map_err(|_| fail())?;
            if result.codes != [0] || result.app_hash != prior.app_hash {
                return Err(fail());
            }
            app.commit().map_err(|_| fail())?;
            drop(app);
            let restored = Store::reopen(&path, &keys, &entries, prior)?;
            if restored.verified_head()? != prior
                || restored.view().slot(&slot) != reference.slot(&slot)
                || restored.view().accepts_proposal(3, &[bytes])
            {
                return Err(fail());
            }
        }
        // Report the authenticated replacement, never the unproven successor state.
        return Ok(prior);
    }
    Ok(head)
}

fn verify_stopped_heads(
    helper: &Path,
    homes: &[PathBuf],
    chain: &str,
    keys: &[Id; 5],
    second: Head,
    tip: Head,
    proof: &ProofMode,
) -> io::Result<()> {
    let offline = matches!(proof, ProofMode::Offline | ProofMode::ReplayFifth);
    let hex = |id: Id| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let height = second.height.to_string();
    let block = hex(second.block);
    let app = hex(second.app_hash);
    let successor = hex(tip.block);
    let signed = tip.height.to_string();
    let fields = format!(
        "height={height} block={block} app={app} signed-height={signed} successor={successor}"
    );
    let (mode, prefix) = if offline {
        (
            "--verify-offline-tip-head",
            format!("DHFOURTIP1 {fields} absent={} validators=", hex(keys[4])),
        )
    } else {
        ("--verify-tip-head", format!("DHTIP1 {fields} validators="))
    };
    let invoke = |home: &Path, action: &str, anchor: Option<&Path>| -> io::Result<Vec<u8>> {
        let mut cmd = std::process::Command::new(helper);
        cmd.arg(action);
        if let Some(path) = anchor {
            cmd.arg(path);
        }
        cmd.arg(home.join("data"))
            .arg(chain)
            .arg(&height)
            .arg(&block)
            .arg(&app)
            .args(keys.map(hex))
            .arg(&successor)
            .arg(&signed);
        super::restart::bounded_output(&mut cmd).map_err(|_| fail())
    };
    let mut agreed = None;
    for home in homes {
        let out = invoke(home, mode, None)?;
        let roster = std::str::from_utf8(&out)
            .ok()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or_else(fail)?;
        if roster.len() != 64
            || !roster
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || agreed.as_deref().is_some_and(|prior| prior != roster)
        {
            return Err(fail());
        }
        agreed = Some(roster.to_owned());
    }
    if let ProofMode::AnchoredRejoin(path)
    | ProofMode::Restart(path)
    | ProofMode::Crash(path)
    | ProofMode::CrashReplace(path) = proof
    {
        // Only publish after every store agreed. Reopen in fresh processes,
        // including the returning validator, before reporting success.
        if homes.len() != keys.len() {
            return Err(fail());
        }
        let roster = agreed.ok_or_else(fail)?;
        let saved = format!("DHASAVE1 {fields} validators={roster}\n");
        let action = match (proof, second.height) {
            (ProofMode::CrashReplace(_), 1) => "--init-tip-anchor",
            (ProofMode::CrashReplace(_), 2) => "--advance-tip-anchor",
            (_, 2) => "--init-tip-anchor",
            (ProofMode::Restart(_) | ProofMode::Crash(_), 3) => "--advance-tip-anchor",
            _ => return Err(fail()),
        };
        if invoke(&homes[0], action, Some(path))? != saved.as_bytes() {
            return Err(fail());
        }
        let checked = format!("DHACHECK1 {fields} validators={roster}\n");
        for home in homes {
            if invoke(home, "--check-tip-anchor", Some(path))? != checked.as_bytes() {
                return Err(fail());
            }
        }
    }
    Ok(())
}

fn restart_all(
    exe: &Path,
    homes: &[PathBuf; 5],
    servers: Vec<Server<'_>>,
    target: &str,
) -> io::Result<Head> {
    if servers.len() != 5 {
        return Err(fail());
    }
    let stops: [AtomicBool; 5] = std::array::from_fn(|_| AtomicBool::new(false));
    thread::scope(|scope| {
        let mut nodes = Vec::new();
        let mut workers = Vec::new();
        for ((home, server), stop) in homes.iter().zip(servers).zip(&stops) {
            let log = fs::File::create(home.join("engine.log"))?;
            let mut cmd = command(exe, home, "start");
            cmd.stdout(log.try_clone()?).stderr(log);
            nodes.push(Engine(cmd.spawn()?, stop));
            workers.push(scope.spawn(move || server.serve_validator_lab(stop)));
        }
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if Instant::now() >= deadline || workers.iter().any(|w| w.is_finished()) {
                return Err(fail());
            }
            let mut done = true;
            for (node, home) in nodes.iter_mut().zip(homes) {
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
            let h = worker.join().map_err(|_| fail())??;
            if *common.get_or_insert(h) != h {
                return Err(fail());
            }
        }
        common.ok_or_else(fail)
    })
}

fn signer_digest(home: &Path) -> io::Result<Id> {
    use sha2::{Digest, Sha256};
    let path = home.join("data/priv_validator_state.json");
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || !(1..=4096).contains(&meta.len()) {
        return Err(fail());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(fail());
    }
    Ok(Sha256::digest(&bytes).into())
}

/// Only stopped, private lab homes. The caller supplies independent pins.
pub(super) fn verify_replacement_history(
    helper: &Path,
    digest: Id,
    root: &Path,
    chain: &[u8],
    keys: &[Id; 5],
    heads: [Head; 3],
    tx: &[u8],
) -> io::Result<Id> {
    use sha2::{Digest, Sha256};
    let [first, second, third] = heads;
    if first.height != 1
        || second.height != 2
        || third.height != 3
        || first.block == second.block
        || second.block == third.block
        || first.block == third.block
        || !fs::symlink_metadata(root)?.is_dir()
    {
        return Err(fail());
    }
    verify(helper, digest).map_err(|_| fail())?;
    let hex = |id: Id| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    // CometBFT v0.38: one Merkle leaf over a transaction ID.
    let data = hex(Sha256::new()
        .chain_update([0u8])
        .chain_update(Sha256::digest(tx))
        .finalize()
        .into());
    let prefix = format!(
        "DHREPLACE1 b1={} a1={} data={data} block={} app={} b3={} validators=",
        hex(first.block),
        hex(first.app_hash),
        hex(second.block),
        hex(second.app_hash),
        hex(third.block)
    );
    let mut roster = None;
    for i in 0..5 {
        let home = root.join(format!("node{i}"));
        let db = home.join("data");
        if !fs::symlink_metadata(&home)?.is_dir() || !fs::symlink_metadata(&db)?.is_dir() {
            return Err(fail());
        }
        let engine = super::restart::export(helper, &db, chain, second).map_err(|_| fail())?;
        if !engine.aligned_with(third) {
            return Err(fail());
        }
        let mut cmd = std::process::Command::new(helper);
        cmd.arg("--verify-replacement")
            .arg(hex(first.block))
            .arg(hex(first.app_hash))
            .arg(&data)
            .arg(&db)
            .arg(std::str::from_utf8(chain).map_err(|_| fail())?)
            .arg("2")
            .arg(hex(second.block))
            .arg(hex(second.app_hash))
            .args(keys.map(hex))
            .arg(hex(third.block))
            .arg("3");
        let out = super::restart::bounded_output(&mut cmd).map_err(|_| fail())?;
        let hash = std::str::from_utf8(&out)
            .ok()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(crate::consensus::parse_id)
            .ok_or_else(fail)?;
        if *roster.get_or_insert(hash) != hash {
            return Err(fail());
        }
    }
    roster.ok_or_else(fail)
}

/// Compare the exact DHA1 observation under the Go anchor writer's lock.
/// Never initialize or advance trust from the databases being recovered.
pub(super) fn with_recovery_anchor(
    anchor: &Path,
    roots: [&Path; 2],
    chain: &[u8],
    roster: Id,
    head: Head,
    successor: Id,
    recover: impl FnOnce() -> Result<usize, &'static str>,
) -> Result<usize, &'static str> {
    use sha2::{Digest, Sha256};
    const ERROR: &str = "independent recovery anchor unavailable or mismatched";
    if !anchor.is_absolute() || !fs::symlink_metadata(anchor).is_ok_and(|m| m.is_dir()) {
        return Err(ERROR);
    }
    let dir = fs::canonicalize(anchor).map_err(|_| ERROR)?;
    for root in roots {
        let path = fs::canonicalize(root).map_err(|_| ERROR)?;
        if dir.starts_with(&path) || path.starts_with(&dir) {
            return Err(ERROR);
        }
    }
    // Same big-endian layout as tools/dhre-export/anchor.go.
    let mut expected = Vec::with_capacity(204);
    expected.extend_from_slice(b"DHA1");
    expected.extend(Sha256::digest(chain));
    expected.extend(roster);
    expected.extend(head.height.to_be_bytes());
    expected.extend(head.block);
    expected.extend(head.app_hash);
    expected.extend(successor);
    expected.extend(Sha256::digest(&expected));

    let lock = dir.join("writer.lock");
    fs::create_dir(&lock).map_err(|_| ERROR)?;
    let check = || {
        let actual = crate::consensus::read_file(&dir.join("head.bin"), expected.len())
            .map_err(|_| ERROR)?;
        (actual == expected).then_some(()).ok_or(ERROR)
    };
    let result = check().and_then(|_| recover()).and_then(|count| {
        check()?;
        Ok(count)
    });
    fs::remove_dir(lock)
        .map_err(|_| "anchor unlock failed; preserve files and verify independently")?;
    result
}

#[cfg(test)]
#[test]
fn recovery_anchor_holds_lock_through_publication_and_rechecks_before_success() {
    use sha2::{Digest, Sha256};
    let temp = tempfile::tempdir().unwrap();
    let anchor = temp.path().join("anchor");
    let stores = temp.path().join("stores");
    let engines = temp.path().join("engines");
    for path in [&anchor, &stores, &engines] {
        fs::create_dir(path).unwrap();
    }
    let head = Head {
        height: 2,
        block: [1; 32],
        app_hash: [2; 32],
    };
    let mut image = [0u8; 204];
    image[..4].copy_from_slice(b"DHA1");
    image[4..36].copy_from_slice(&Sha256::digest(b"lab"));
    image[36..68].fill(7);
    image[75] = 2;
    image[76..108].fill(1);
    image[108..140].fill(2);
    image[140..172].fill(3);
    let sum = Sha256::digest(&image[..172]);
    image[172..].copy_from_slice(&sum);
    let record = anchor.join("head.bin");
    fs::write(&record, image).unwrap();
    let lock = anchor.join("writer.lock");
    let roots = [stores.as_path(), engines.as_path()];
    let result = with_recovery_anchor(&anchor, roots, b"lab", [7; 32], head, [3; 32], || {
        assert!(lock.is_dir());
        assert!(
            with_recovery_anchor(&anchor, roots, b"lab", [7; 32], head, [3; 32], || panic!(
                "second writer"
            ))
            .is_err()
        );
        assert!(lock.is_dir());
        fs::write(&record, b"changed").unwrap();
        Ok(2)
    });
    assert!(result.is_err());
    assert!(!lock.exists());
    assert_eq!(fs::read(&record).unwrap(), b"changed");
    fs::write(&record, image).unwrap();
    let result = with_recovery_anchor(&anchor, roots, b"lab", [7; 32], head, [3; 32], || {
        Err("publication failed")
    });
    assert_eq!(result, Err("publication failed"));
    assert!(!lock.exists());
}
