//! Opt-in availability of one explicitly trusted DH neighbour. The optional
//! meeting protocol exchanges signed heartbeat contacts only. This swarm cannot
//! consume a read grant, serve a relay or cause a hosting operation.
mod auto;
mod lan;
mod live;
use lan::Lan;
pub(crate) mod meet;
mod mobility;
#[cfg(any(test, feature = "demo-quic-fixture"))]
mod probe;
mod wake;
use super::{
    super::stun,
    grant,
    path::{self, quic_addr, EndpointEvent, Pin},
    Error,
};
use futures::StreamExt;
use libp2p::{
    connection_limits::{self, ConnectionLimits},
    identity::Keypair,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{dial_opts::DialOpts, DialError, NetworkBehaviour, SwarmEvent},
    PeerId, StreamProtocol,
};
use mobility::{Local, Pong, Route};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::watch,
    time::{sleep, sleep_until, Instant},
};
pub(crate) use wake::Interfaces;

const PERIOD: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(5);
const PORT_WAIT: Duration = Duration::from_secs(5);
const MAX_CONTACT: usize = 160;
type Nonce = [u8; 16];

fn distinct_port(first: Local, second: Local) -> bool {
    first.bind.ip() == second.bind.ip()
        && first.bind.port() != second.bind.port()
        && first.public.ip() == second.public.ip()
        && first.public.port() != second.public.port()
}

#[derive(NetworkBehaviour)]
struct Link {
    limits: connection_limits::Behaviour,
    heartbeat: rr::cbor::Behaviour<Nonce, Pong>,
    meeting: libp2p::swarm::behaviour::toggle::Toggle<meet::Exchange>,
    exchange: libp2p::swarm::behaviour::toggle::Toggle<live::Exchange>,
}

impl Link {
    fn new(protocol: StreamProtocol, backup: bool, meeting: bool) -> Self {
        Self::with_heartbeat(Some(protocol), backup, meeting)
    }

    fn with_heartbeat(protocol: Option<StreamProtocol>, backup: bool, meeting: bool) -> Self {
        let limits = ConnectionLimits::default()
            .with_max_pending_incoming(Some(2))
            .with_max_pending_outgoing(Some(1))
            .with_max_established_per_peer(Some(1))
            .with_max_established(Some(if backup { 2 } else { 1 }));
        Self {
            limits: connection_limits::Behaviour::new(limits),
            exchange: None.into(),
            meeting: meeting
                .then(|| meet::exchange(rr::ProtocolSupport::Outbound))
                .into(),
            heartbeat: rr::cbor::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(64)
                    .set_response_size_maximum(80),
                protocol.into_iter().map(|p| (p, rr::ProtocolSupport::Full)),
                rr::Config::default()
                    .with_request_timeout(DEADLINE)
                    .with_max_concurrent_streams(2),
            ),
        }
    }
}

fn contact_line(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

fn contact(text: &str, peer: PeerId, local: bool) -> Option<Pin> {
    if text.len() > MAX_CONTACT {
        return None;
    }
    let text = contact_line(text);
    let pin = Pin::parse(text, local).ok()?;
    (pin.peer == peer).then_some(pin)
}

// All destinations come from one operator approval, including the optional
// standby. Only the explicit dual mode permits a third contact.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Approval {
    direct: Pin,
    via: Option<Pin>,
    standby: Option<Pin>,
}

impl Approval {
    fn direct(pin: Pin) -> Self {
        Self {
            direct: pin,
            via: None,
            standby: None,
        }
    }

    fn helpers(&self) -> [Option<&Pin>; 2] {
        [self.via.as_ref(), self.standby.as_ref()]
    }

    fn conflicts(&self, me: PeerId, local: Local, target: &Pin) -> bool {
        let own = |pin: &Pin| {
            pin.peer == me
                || pin.addr == quic_addr(local.public)
                || pin.addr == quic_addr(local.bind)
        };
        own(target)
            || self
                .helpers()
                .into_iter()
                .flatten()
                .any(|v| own(v) || v.peer == target.peer || v.addr == target.addr)
    }

    fn parse(value: &str, peer: PeerId, local: bool, mode: Option<Backup>) -> Option<Self> {
        let mut lines = value.split_inclusive('\n');
        let mut approval = Self::direct(contact(lines.next()?, peer, local)?);
        let dual = mode == Some(Backup::MeetDual);
        let Some(line) = lines.next() else {
            return (!dual).then_some(approval);
        };
        mode?;
        let via = helper_pin(line, local)?;
        if via.peer == peer || via.addr == approval.direct.addr {
            return None;
        }
        if dual {
            let other = helper_pin(lines.next()?, local)?;
            if other.peer == peer
                || other.peer == via.peer
                || other.addr == approval.direct.addr
                || other.addr == via.addr
            {
                return None;
            }
            approval.standby = Some(other);
        }
        approval.via = Some(via);
        lines.next().is_none().then_some(approval)
    }
}

fn helper_pin(line: &str, local: bool) -> Option<Pin> {
    if line.len() > MAX_CONTACT {
        return None;
    }
    let raw = contact_line(line);
    Pin::parse(raw, local).ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Backup {
    Reserve,
    Dial,
    Meet,
    MeetDual,
}

fn relay_mode(value: Option<&std::ffi::OsStr>, roaming: bool) -> Option<Option<Backup>> {
    match value {
        None => Some(None),
        Some(v) if v == "0" => Some(None),
        Some(v) if roaming && v == "reserve" => Some(Some(Backup::Reserve)),
        Some(v) if roaming && v == "dial" => Some(Some(Backup::Dial)),
        Some(v) if roaming && v == "meet" => Some(Some(Backup::Meet)),
        Some(v) if roaming && v == "meet-dual" => Some(Some(Backup::MeetDual)),
        _ => None,
    }
}

fn local_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        {
            return false;
        }
    }
    path.is_absolute()
}

// Compare the opened object as well as the approved pins. Publishing a
// new file with the same pins is a new grant, even between two polls.
// Keep this local to the watcher. No path, handle or file ID goes on wire.
#[derive(PartialEq, Eq)]
struct FileIdentity {
    volume: u64,
    index: u128,
    created: Option<std::time::SystemTime>,
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_: &std::fs::File) -> Option<FileIdentity> {
    None
}

#[cfg(any(unix, windows))]
fn file_identity(file: &std::fs::File) -> Option<FileIdentity> {
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    let (volume, index) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), u128::from(metadata.ino()))
    };
    #[cfg(windows)]
    let (volume, index) = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO,
        };
        let mut info = FILE_ID_INFO::default();
        // SAFETY: file owns the live handle throughout this synchronous
        // call. FileIdInfo takes exactly one writable FILE_ID_INFO.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                std::ptr::from_mut(&mut info).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return None;
        }
        (
            info.VolumeSerialNumber,
            u128::from_le_bytes(info.FileId.Identifier),
        )
    };
    Some(FileIdentity {
        volume,
        index,
        created: metadata.created().ok(),
    })
}

fn read_contact(
    path: &Path,
    peer: PeerId,
    scope: Scope,
    mode: Option<Backup>,
) -> Option<(Approval, FileIdentity)> {
    let file = crate::owner_file_access::open_regular(path, false).ok()?;
    let identity = file_identity(&file)?;
    let mut value = String::new();
    let limit = if mode == Some(Backup::MeetDual) { 3 } else { 2 };
    file.take((MAX_CONTACT * limit + 1) as u64)
        .read_to_string(&mut value)
        .ok()?;
    Some((scope.parse(&value, peer, mode)?, identity))
}

// A removed, malformed or differently pinned contact revokes the live link.
// Never learn a replacement identity from an address, STUN or an inbound dial.
#[cfg(test)]
async fn observe(
    path: PathBuf,
    peer: PeerId,
    scope: Scope,
    mode: Option<Backup>,
    out: watch::Sender<Option<Approval>>,
) {
    observe_file(path, peer, scope, mode, out, false).await;
}

async fn observe_file(
    path: PathBuf,
    peer: PeerId,
    scope: Scope,
    mode: Option<Backup>,
    out: watch::Sender<Option<Approval>>,
    report_initial: bool,
) {
    observe_checked(path, peer, scope, mode, out, report_initial, None).await;
}

// A transition checkpoint must sample the file again using the very same
// identity and parsing rules as the periodic watcher. Never run two readers.
async fn observe_checked(
    path: PathBuf,
    peer: PeerId,
    scope: Scope,
    mode: Option<Backup>,
    out: watch::Sender<Option<Approval>>,
    mut report_initial: bool,
    mut checks: Option<live::CheckRequests>,
) {
    let mut previous = None;
    let mut reply: Option<tokio::sync::oneshot::Sender<()>> = None;
    loop {
        let file = path.clone();
        let mut read = tokio::task::spawn_blocking(move || read_contact(&file, peer, scope, mode));
        // Revoke on stalled storage. Keep at most one filesystem read in flight.
        let next = match tokio::time::timeout(Duration::from_secs(3), &mut read).await {
            Ok(result) => result.ok().flatten(),
            Err(_) => {
                previous = None;
                reply = None;
                report_initial = false;
                out.send_replace(None);
                let _ = read.await;
                continue;
            }
        };
        let (next, identity) = next.unzip();
        // In auto mode an initial absence is information too. Wait for
        // both local reads before deciding whether to contact STUN.
        let replaced = std::mem::take(&mut report_initial) || identity != previous;
        previous = identity;
        let changed = out.send_if_modified(|old| {
            if !replaced && *old == next {
                return false;
            }
            *old = next;
            true
        });
        if let Some(ack) = reply.take() {
            if !changed && out.borrow().is_some() {
                let _ = ack.send(());
            }
        }
        if let Some(requests) = &mut checks {
            tokio::select! {
                request = requests.recv() => match request {
                    Some(ack) => reply = Some(ack),
                    None => return,
                },
                _ = sleep(Duration::from_secs(2)) => {}
            }
        } else {
            sleep(Duration::from_secs(2)).await;
        }
    }
}

// Scope observations to a single supervisor, even in concurrent tests.
#[cfg(test)]
tokio::task_local! {
    static TEST_STATUS: tokio::sync::mpsc::UnboundedSender<&'static str>;
}

fn status(name: &'static str) {
    #[cfg(test)]
    let _ = TEST_STATUS.try_with(|out| out.send(name));
    println!("DH_WAN_STATUS:{name}");
}

// Select one address policy once at startup. A missing or malformed LAN
// setting must never silently select STUN or the public WAN contact parser.
#[derive(Clone, Copy)]
enum Scope {
    Wan,
    Lan(Lan),
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Loopback,
}

impl Scope {
    fn parse(self, value: &str, peer: PeerId, backup: Option<Backup>) -> Option<Approval> {
        match self {
            Self::Wan => Approval::parse(value, peer, false, backup),
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Loopback => Approval::parse(value, peer, true, backup),
            Self::Lan(lan) => {
                if backup.is_some() || value.len() > MAX_CONTACT {
                    return None;
                }
                let approval = lan.approval(contact_line(value)).ok()?;
                (approval.direct.peer == peer).then_some(approval)
            }
        }
    }

    fn bind_ip(self) -> Option<Ipv4Addr> {
        match self {
            Self::Wan => None,
            Self::Lan(lan) => Some(lan.ip),
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Loopback => Some(Ipv4Addr::LOCALHOST),
        }
    }
}

struct NodeLink {
    peer: PeerId,
    path: PathBuf,
    scope: Scope,
    roaming: bool,
    backup: Option<Backup>,
}

impl NodeLink {
    fn parse(
        me: PeerId,
        wan: [Option<std::ffi::OsString>; 4],
        lan: [Option<std::ffi::OsString>; 3],
    ) -> Option<Self> {
        let (peer, path, scope, roaming, backup) = if lan.iter().any(Option::is_some) {
            if wan.iter().any(Option::is_some) {
                return None;
            }
            let [bind, peer, path] = lan;
            let subnet = Lan::parse(bind?.to_str()?).ok()?;
            (peer?, path?, Scope::Lan(subnet), false, None)
        } else {
            let [peer, path, roam, relay] = wan;
            let roaming = match roam.as_deref() {
                None => false,
                Some(v) if v == "0" => false,
                Some(v) if v == "1" => true,
                _ => return None,
            };
            let backup = relay_mode(relay.as_deref(), roaming)?;
            (peer?, path?, Scope::Wan, roaming, backup)
        };
        let peer = super::literal_peer(peer.to_str()?).ok()?;
        let path = PathBuf::from(path);
        if peer == me || grant::peer_key(peer).is_err() || !local_path(&path) {
            return None;
        }
        Some(Self {
            peer,
            path,
            scope,
            roaming,
            backup,
        })
    }

    async fn run(
        self,
        key: &Keypair,
        port: u16,
        role: Option<live::Role>,
        network: Option<wake::Subscription>,
    ) {
        let (tx, mut rx) = watch::channel(None);
        let (plan, checks) = role.map(live::Plan::new).unzip();
        let (wake, requests) = network.unzip();
        // Fixed port negotiation and roaming are mutually exclusive.
        let checks = checks.or(requests);
        let mode = Mode::Node {
            roaming: self.roaming,
            backup: self.backup,
        };
        let supervisor = async {
            // The operator already knows both LAN endpoints. Do not bind a
            // private UDP port until the first matching approval is present.
            if matches!(self.scope, Scope::Lan(_)) {
                status("waiting");
                if rx.wait_for(Option::is_some).await.is_err() {
                    return;
                }
            }
            let _ = supervise_node(key, port, self.scope.bind_ip(), rx, mode, plan, wake).await;
        };
        tokio::select! {
            _ = observe_checked(self.path, self.peer, self.scope, self.backup, tx, false, checks) => {},
            _ = supervisor => {},
        }
    }
}

pub(crate) fn for_node(
    action: &crate::p2p::NodeAction,
    key: &Keypair,
    port: u16,
    interfaces: &mut Interfaces,
) -> Option<impl std::future::Future<Output = ()> + 'static> {
    let wan = [
        "DECENTRALHOST_WAN_PEER",
        "DECENTRALHOST_WAN_CONTACT",
        "DECENTRALHOST_WAN_ROAM",
        "DECENTRALHOST_WAN_RELAY",
    ]
    .map(std::env::var_os);
    let lan = [
        "DECENTRALHOST_LAN_BIND",
        "DECENTRALHOST_LAN_PEER",
        "DECENTRALHOST_LAN_CONTACT",
    ]
    .map(std::env::var_os);
    let auto_port = std::env::var_os("DECENTRALHOST_AUTO_LAN_PORT");
    let change = std::env::var_os("DECENTRALHOST_WAN_PORT_CHANGE");
    let enabled = matches!(action, crate::p2p::NodeAction::ListenOnly)
        && (auto_port.is_some() || change.is_some() || wan.iter().chain(&lan).any(Option::is_some));
    if !enabled {
        return None;
    }
    enum Config {
        Auto(auto::Pair),
        Single(NodeLink, Option<live::Role>),
    }
    let me = key.public().to_peer_id();
    let configured = match auto_port {
        Some(value) if change.is_none() => {
            auto::Pair::parse(me, port, &value, wan, lan).map(Config::Auto)
        }
        Some(_) => None,
        None => NodeLink::parse(me, wan, lan).and_then(|link| {
            let role = live::Role::parse(change.as_deref(), &link)?;
            Some(Config::Single(link, role))
        }),
    };
    let Some(configured) = configured.filter(|_| port >= 1024) else {
        status("rejected");
        return None;
    };
    let network = match &configured {
        Config::Auto(pair) => pair.subscribe(interfaces),
        Config::Single(link, None) => interfaces.subscribe(link),
        _ => None,
    };
    let key = key.clone();
    Some(async move {
        match configured {
            Config::Auto(pair) => pair.run(&key, network).await,
            Config::Single(link, role) => link.run(&key, port, role, network).await,
        }
        status("rejected");
        std::future::pending::<()>().await
    })
}

struct Candidate {
    socket: UdpSocket,
    bind: SocketAddrV4,
    public: SocketAddrV4,
}

impl Candidate {
    fn location(&self) -> Local {
        Local {
            bind: self.bind,
            public: self.public,
        }
    }

    async fn reserve(port: u16, local: bool) -> Result<Self, Error> {
        Self::rebind(port, local, None).await
    }

    // QUIC can retain a closing socket after the swarm has been dropped.
    // Retry only the same port, before the existing deadline. Do not query
    // STUN on every bind attempt or extend a signed contact's lifetime.
    async fn rebind(port: u16, local: bool, until: Option<Instant>) -> Result<Self, Error> {
        let direct = local.then_some(Ipv4Addr::LOCALHOST);
        let socket = Self::bind_socket(port, direct, until).await?;
        Self::from_socket(socket, local).await
    }

    async fn bind_socket(
        port: u16,
        direct: Option<Ipv4Addr>,
        until: Option<Instant>,
    ) -> std::io::Result<UdpSocket> {
        let ip = direct.unwrap_or(Ipv4Addr::UNSPECIFIED);
        loop {
            match UdpSocket::bind((ip, port)).await {
                Ok(socket) => return Ok(socket),
                Err(err)
                    if port != 0
                        && err.kind() == std::io::ErrorKind::AddrInUse
                        && until
                            .is_some_and(|t| Instant::now() + Duration::from_millis(100) < t) =>
                {
                    sleep(Duration::from_millis(100)).await;
                    if until.is_some_and(|t| Instant::now() >= t) {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn from_socket(socket: UdpSocket, direct: bool) -> Result<Self, Error> {
        if direct {
            let std::net::SocketAddr::V4(bind) = socket.local_addr()? else {
                return Err("IPv4 required".into());
            };
            return Ok(Self {
                socket,
                bind,
                public: bind,
            });
        }
        let (socket, bind, public) = stun::candidate_from_socket(socket).await?;
        Ok(Self {
            socket,
            bind,
            public,
        })
    }

    fn announce(&self, me: PeerId) -> Result<(), Error> {
        println!(
            "DH_WAN_CONTACT:{}",
            quic_addr(self.public).with(Protocol::P2p(me))
        );
        std::io::stdout().flush()?;
        Ok(())
    }

    async fn hold<T>(
        &self,
        wait: impl std::future::Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        if self.bind == self.public {
            wait.await
        } else {
            stun::hold(&self.socket, self.public, wait).await
        }
    }

    async fn ready(
        self,
        remote: &mut watch::Receiver<Option<Approval>>,
    ) -> Result<(Local, Approval), Error> {
        let wait = async {
            let pin = remote
                .wait_for(Option::is_some)
                .await?
                .clone()
                .ok_or("no contact")?;
            Ok::<_, Error>(pin)
        };
        // Direct fixtures advertise the bound socket itself. WAN always
        // maps a private bind to a different public endpoint through STUN.
        let pin = self.hold(wait).await?;
        if pin.direct.addr == quic_addr(self.public) || pin.direct.addr == quic_addr(self.bind) {
            return Err("contact endpoint collision".into());
        }
        Ok((self.location(), pin))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Node {
        roaming: bool,
        backup: Option<Backup>,
    },
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Check,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Move,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Follow,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Probe,
}

impl Mode {
    fn roaming(self) -> bool {
        match self {
            Self::Node { roaming, .. } => roaming,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Check => false,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Move | Self::Follow | Self::Probe => true,
        }
    }
}

struct Progress {
    route: Route,
    change: Option<live::Plan>,
    attempted: bool,
    failures: u32,
    tried_relay: bool,
    hint: Option<meet::Hint>,
    release_until: Option<Instant>,
    refreshed: bool,
    history: meet::History,
    // In automatic mode only the selector publishes a verified route.
    proof: Option<watch::Sender<Instant>>,
    #[cfg(test)]
    relay_replies: usize,
    #[cfg(test)]
    direct_requests: usize,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    epochs: u32,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    rebind: bool,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    moved: bool,
}

impl Progress {
    fn new(mode: Mode) -> Self {
        Self {
            route: Route::new(mode.roaming()),
            change: None,
            attempted: false,
            failures: 0,
            tried_relay: false,
            hint: None,
            release_until: None,
            refreshed: false,
            history: meet::History::default(),
            proof: None,
            #[cfg(test)]
            relay_replies: 0,
            #[cfg(test)]
            direct_requests: 0,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            epochs: 0,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            rebind: false,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            moved: false,
        }
    }

    fn target(&mut self, original: &Pin, public: SocketAddrV4) -> Pin {
        self.refreshed = false;
        if let Some(hint) = self.hint.take() {
            let now = Instant::now();
            if let Some(pin) = hint.take(now, public) {
                // Commit the attempt only when its agreed mapping is actually
                // selected. A broken meeting must not spend the next retry.
                self.history.selected(public, &pin, now);
                self.refreshed = true;
                return pin;
            }
            println!("[WAN] FRESH CONTACT NO LONGER USABLE");
        }
        self.route.target(original)
    }

    // A closing standby socket can outlive the first retry delay. Allow
    // one bounded same-port bind, including the time spent in backoff.
    // A signed hint always supplies its own deadline, even if expired.
    fn bind_deadline(&mut self) -> Option<Instant> {
        self.hint
            .as_ref()
            .map(|h| h.until)
            .or(self.release_until.take())
    }

    async fn bind_next(
        &mut self,
        port: u16,
        direct: Option<Ipv4Addr>,
        approved: Option<&Pin>,
    ) -> Result<Candidate, Error> {
        let until = self.bind_deadline();
        let socket = match Candidate::bind_socket(port, direct, until).await {
            Ok(socket) => socket,
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                let Some(hint) = self
                    .hint
                    .as_ref()
                    .filter(|h| h.unchanged_pair(port, &self.route, approved))
                else {
                    return Err(err.into());
                };
                // A closing QUIC socket may outlive the agreement. Discard the
                // contact before waiting for the original port. Only the previously
                // verified operator pin remains eligible for an ordinary direct try.
                let expires = hint.until;
                self.hint = None;
                self.refreshed = false;
                if Instant::now() < expires {
                    sleep_until(expires).await;
                }
                let release = expires + PORT_WAIT;
                if Instant::now() >= release {
                    return Err(err.into());
                }
                println!("[WAN] RETRY EXPIRED WAITING FOR ORIGINAL PORT");
                Candidate::bind_socket(port, direct, Some(release)).await?
            }
            Err(err) => return Err(err.into()),
        };
        if direct.is_none() {
            status("mapping");
        }
        Candidate::from_socket(socket, direct.is_some()).await
    }

    fn retry(&mut self) -> Duration {
        let delay = retry_delay(self.failures);
        self.failures = self.failures.saturating_add(1);
        delay
    }
}

fn retry_delay(failures: u32) -> Duration {
    let delay = (2u64 << failures.min(5)).min(60);
    Duration::from_secs(delay)
}

// The UDP port and the previously announced mapping belong to the node.
// Permission to use a learned route belongs to one approval only.
struct SocketPlan {
    port: u16,
    direct: Option<Ipv4Addr>,
    last_public: Option<SocketAddrV4>,
    activated: bool,
}

impl SocketPlan {
    async fn prepare(
        &mut self,
        me: PeerId,
        remote: &mut watch::Receiver<Option<Approval>>,
        progress: &mut Progress,
        mode: Mode,
    ) -> Result<Option<(Local, Approval)>, Error> {
        loop {
            // Bootstrap can announce our own contact before the first approval.
            // After revocation, wait without binding, probing STUN or dialing.
            if self.activated && remote.borrow().is_none() {
                status("revoked");
                remote.wait_for(Option::is_some).await?;
                *progress = Progress::new(mode);
            }
            // wait_for can consume an update, so use an independent cursor to
            // interrupt socket acquisition and mapping checks on any change.
            let mut approval = remote.clone();
            let prepare = async {
                let pin = remote
                    .borrow()
                    .as_ref()
                    .map(|approval| approval.direct.clone());
                let candidate = progress
                    .bind_next(self.port, self.direct, pin.as_ref())
                    .await?;
                self.port = candidate.bind.port();
                if self.last_public != Some(candidate.public) {
                    candidate.announce(me)?;
                    self.last_public = Some(candidate.public);
                }
                if remote.borrow().is_none() {
                    status("waiting");
                }
                candidate.ready(remote).await
            };
            let prepared = tokio::select! {
                biased;
                change = approval.changed(), if self.activated => {
                    change?;
                    *remote = approval;
                    *progress = Progress::new(mode);
                    status("changed");
                    continue;
                }
                result = prepare => result,
            };
            if approval.has_changed()? {
                *progress = Progress::new(mode);
            }
            if self.direct.is_some() && self.port == 0 && prepared.is_err() {
                return Err("cannot bind the requested local interface".into());
            }
            self.activated |= prepared.is_ok();
            return Ok(prepared.ok());
        }
    }
}

#[cfg(any(test, feature = "demo-quic-fixture"))]
async fn supervise(
    key: &Keypair,
    port: u16,
    direct: Option<Ipv4Addr>,
    remote: watch::Receiver<Option<Approval>>,
    mode: Mode,
) -> Result<(), Error> {
    supervise_node(key, port, direct, remote, mode, None, None).await
}

async fn supervise_node(
    key: &Keypair,
    port: u16,
    direct: Option<Ipv4Addr>,
    mut remote: watch::Receiver<Option<Approval>>,
    mode: Mode,
    plan: Option<live::Plan>,
    mut wake: Option<wake::Wake>,
) -> Result<(), Error> {
    let me = key.public().to_peer_id();
    let mut progress = Progress::new(mode);
    let mut socket = SocketPlan {
        port,
        direct,
        last_public: None,
        activated: false,
    };
    loop {
        let prepared = socket.prepare(me, &mut remote, &mut progress, mode).await?;
        // A failed bind, STUN lookup or mapping refresh precedes any dial.
        // Do not attribute this failure to the pinned neighbour.
        let setup_retry = prepared.is_none() && socket.direct.is_none();
        if let Some((local, approved)) = prepared {
            let pin = progress.target(&approved.direct, local.public);
            if pin.peer != approved.direct.peer || pin.peer == me {
                return Err("self contact".into());
            }
            if approved.conflicts(me, local, &pin) {
                status("rejected");
                remote.changed().await?;
                progress = Progress::new(mode);
                continue;
            }
            status("connecting");
            if !progress.attempted {
                progress.change = plan.clone();
            }
            // Cancellation drops the entire transport, its in-flight request
            // and nonce before the next peer address can be used.
            tokio::select! {
                biased;
                result = remote.changed() => {
                    result?;
                    status("changed");
                    progress = Progress::new(mode);
                    continue;
                }
                result = connected(key, local, &pin, approved.helpers(), &mut progress, mode) => match result {
                    Ok(End::Complete) => return Ok(()),
                    Ok(End::Reprobe) => println!("[WAN] RETRY WITH FRESH CONTACT"),
                    Ok(End::HelpersExhausted) => {
                        println!("[WAN] MEET HELPERS EXHAUSTED");
                        progress.release_until = Some(Instant::now() + PORT_WAIT);
                    }
                    Ok(End::Rejected) => {
                        status("rejected");
                        // A diagnostic has one immutable approval on stdin.
                        if !matches!(mode, Mode::Node { .. }) {
                            return Err("diagnostic peer rejected".into());
                        }
                        remote.changed().await?;
                        progress = Progress::new(mode);
                        continue;
                    }
                    Err(_) => {}
                }
            }
        }
        #[cfg(any(test, feature = "demo-quic-fixture"))]
        if std::mem::take(&mut progress.rebind) {
            socket.port = 0;
        }
        status(if setup_retry {
            "wan_setup_retry"
        } else {
            "reconnecting"
        });
        match wake::wait(&mut remote, wake.as_mut(), progress.retry()).await? {
            wake::Reason::ApprovalChanged => progress = Progress::new(mode),
            wake::Reason::Interface => println!("[WAN] RETRY AFTER LOCAL ADDRESS CHANGE"),
            wake::Reason::Timer => {}
        }
    }
}

fn fresh_reply<T: Eq>(
    pending: &mut Option<(T, Nonce)>,
    id: T,
    echo: Nonce,
    deadline: Instant,
    now: Instant,
) -> bool {
    pending.take() == Some((id, echo)) && now < deadline
}

enum End {
    Reprobe,
    HelpersExhausted,
    Complete,
    Rejected,
}

async fn connected(
    key: &Keypair,
    local: Local,
    pin: &Pin,
    helpers: [Option<&Pin>; 2],
    progress: &mut Progress,
    mode: Mode,
) -> Result<End, Error> {
    let me = key.public().to_peer_id();
    // Deterministic role selection lets both sides start independently.
    // After a local address change we must initiate to the last verified
    // endpoint. The stationary node still has our old address.
    // A matched pair has two fresh addresses, so simultaneous movers can
    // use complementary roles again instead of both acting as dialers.
    let punch = me < pin.peer && (progress.refreshed || !progress.route.local_changed(local));
    let listen = quic_addr(local.bind);
    let backup = match mode {
        Mode::Node {
            roaming: true,
            backup,
        } if !progress.tried_relay => backup,
        _ => None,
    };
    let [via, standby] = helpers;
    if (standby.is_some() != (backup == Some(Backup::MeetDual)))
        || (standby.is_some() && via.is_none())
    {
        return Ok(End::Rejected);
    }
    let (meeting, via) = if matches!(backup, Some(Backup::Meet | Backup::MeetDual)) {
        (via, None)
    } else {
        (None, via.cloned())
    };
    let route = super::Route {
        listen: listen.clone(),
        remote: pin.addr.clone(),
        local_peer: me,
        remote_peer: pin.peer,
        serving: backup == Some(Backup::Reserve),
        via: via.filter(|_| backup.is_some()),
        #[cfg(test)]
        disconnect_before_ack: false,
    };
    let mut control = Link::new(
        progress.route.protocol(),
        route.via.is_some(),
        meeting.is_some(),
    );
    if let Some(change) = &progress.change {
        change.enable(&mut control);
    }
    // The overlap can own two endpoints at once. Moving both swarms by
    // value through nested futures exhausts the Windows CLI thread stack.
    let mut swarm = Box::new(path::build(key, &route, control, path::Channel::Control)?);
    let mut relay_until = None;
    let listener = swarm.listen_on(listen.clone())?;
    let mut dial = None;
    let mut link = None;
    let mut observed = None;
    let mut pending = None;
    let mut due = Instant::now() + Duration::from_secs(10);
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    let mut replies = 0u32;
    let mut finishing = false;
    let mut current_status = "verified";
    loop {
        tokio::select! {
            biased;
            _ = sleep_until(relay_until.map_or(due, |end: Instant| end.min(due))) => {
                if relay_until.is_some_and(|end| Instant::now() >= end) {
                    return Err("relay window ended".into());
                }
                if finishing {
                    return Ok(End::Complete);
                }
                if link.is_none() || pending.is_some() {
                    return Err("link timed out".into());
                }
                let nonce: Nonce = rand::random();
                let id = swarm.behaviour_mut().rpc.heartbeat.send_request(&pin.peer, nonce);
                pending = Some((id, nonce));
                due = Instant::now() + DEADLINE;
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { listener_id, address }
                    if listener_id == listener && address == listen && dial.is_none() => {
                    let opts = DialOpts::peer_id(pin.peer).addresses(vec![pin.addr.clone()]);
                    let opts = if punch { opts.override_role().allocate_new_port().build() } else { opts.build() };
                    dial = Some(opts.connection_id());
                    swarm.dial(opts)?;
                    if progress.refreshed {
                        status("direct_retry");
                        println!("[WAN] FRESH CONTACT ATTEMPT");
                    }
                }
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                    if link.is_some() {
                        return Err("duplicate link".into());
                    }
                    observed = progress.route.candidate(pin, local, peer_id, &endpoint);
                    #[cfg(any(test, feature = "demo-quic-fixture"))]
                    if mode == Mode::Probe && observed.as_ref() != Some(pin) {
                        return Ok(End::Rejected);
                    }
                    if observed.is_none() {
                        if progress.proof.is_some() {
                            return Ok(End::Rejected);
                        }
                        return Err("unexpected link".into());
                    }
                    if let Some(plan) = progress.change.take() {
                        progress.attempted = true;
                        if observed.as_ref() != Some(pin) || endpoint.is_relayed() {
                            return Ok(End::Rejected);
                        }
                        live::initial_path(dial == Some(connection_id), punch);
                        // Continue the normal heartbeat on exactly the retained
                        // connection. No file or persistent route is modified.
                        let kept = match Box::pin(plan.run(key, local, pin, swarm, connection_id)).await {
                            Err(error) if error.is::<live::Rejected>() => return Ok(End::Rejected),
                            result => result?,
                        };
                        swarm = kept.swarm;
                        link = Some(kept.id);
                        current_status = kept.status;
                    } else {
                        link = Some(connection_id);
                    }
                    due = Instant::now();
                }
                SwarmEvent::OutgoingConnectionError { connection_id, error, .. }
                    if link.is_none() && dial == Some(connection_id) => {
                    if matches!(error, DialError::WrongPeerId { .. }) {
                        return Ok(End::Rejected);
                    }
                    if !path::timed_out(&route, &error) {
                        return Err("link unavailable".into());
                    }
                    if progress.refreshed {
                        println!("[WAN] FRESH CONTACT HANDSHAKE TIMED OUT");
                    }
                    if let Some(helper) = meeting {
                        let result = meet::follow(&mut swarm, key, local, pin, helper, standby, progress).await;
                        // Ask QUIC to close the endpoint before dropping
                        // the swarm. Its UDP port is needed by the next
                        // attempt within the existing contact lifetime.
                        swarm.remove_listener(listener);
                        return result;
                    }
                    let via = route.via.as_ref().ok_or("no approved backup")?;
                    // One circuit attempt per approval. A late direct link, a
                    // failed identity check or a different relay aborts setup.
                    progress.tried_relay = true;
                    status("relaying");
                    link = Some(tokio::time::timeout(
                        Duration::from_secs(20), path::circuit(&mut swarm, &route, via)
                    ).await??);
                    due = Instant::now();
                    relay_until = Some(due + Duration::from_secs(30));
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } if link == Some(connection_id) => {
                    if finishing { return Ok(End::Complete); }
                    return Err("link closed".into());
                }
                SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } =>
                    return Err("listener ended".into()),
                SwarmEvent::Behaviour(EndpointEvent::Rpc(LinkEvent::Heartbeat(rr::Event::Message { peer, connection_id, message })))
                    if peer == pin.peer && link == Some(connection_id) => match message {
                    rr::Message::Request { request, channel, .. } => {
                        swarm.behaviour_mut().rpc.heartbeat.send_response(channel, progress.route.pong(request))
                            .map_err(|_| "heartbeat response failed")?;
                        #[cfg(test)]
                        if relay_until.is_none() {
                            progress.direct_requests += 1;
                        }
                    }
                    rr::Message::Response { request_id, response } => {
                        if relay_until.is_some() {
                            if !progress.route.confirm_relay(&mut pending, request_id, response, due) {
                                return Ok(End::Rejected);
                            }
                            progress.failures = 0;
                            #[cfg(test)]
                            { progress.relay_replies += 1; }
                            status("relayed");
                            due = Instant::now() + PERIOD;
                            continue;
                        }
                        let candidate = observed.as_ref().ok_or("missing endpoint")?;
                        let Some(change) = progress.route.confirm(
                            &mut pending, request_id, response, due, local, candidate
                        ) else {
                            return Ok(End::Rejected);
                        };
                        if change.local {
                            println!("[WAN] LOCAL MAPPING CHANGED");
                        }
                        if change.remote {
                            println!("[WAN] PEER ADDRESS VERIFIED");
                        }
                        progress.failures = 0;
                        progress.history = meet::History::default();
                        if let Some(proof) = &progress.proof {
                            proof.send_replace(Instant::now());
                        } else {
                            status(current_status);
                        }
                        match mode {
                            Mode::Node { .. } => { finishing = false; }
                            #[cfg(any(test, feature = "demo-quic-fixture"))]
                            Mode::Probe => {
                                replies = replies.saturating_add(1);
                                if replies >= 2 {
                                    finishing = true;
                                }
                            }
                            #[cfg(any(test, feature = "demo-quic-fixture"))]
                            Mode::Check | Mode::Move | Mode::Follow => {
                                if replies == 0 {
                                    progress.epochs = progress.epochs.saturating_add(1);
                                }
                                replies = replies.saturating_add(1);
                                progress.moved |= match mode {
                                    Mode::Move => change.local,
                                    Mode::Follow => change.remote,
                                    _ => false,
                                };
                                let interrupt = mode == Mode::Move || (mode == Mode::Check && punch);
                                if interrupt && progress.epochs == 1 && replies == 2 {
                                    progress.rebind = mode == Mode::Move;
                                    println!("[WAN] TEST DISCONNECT");
                                    swarm.disconnect_peer_id(pin.peer).map_err(|_| "cannot interrupt")?;
                                }
                                if progress.epochs >= 2 && replies >= 2 {
                                    if mode != Mode::Check && !progress.moved {
                                        return Err("unconfirmed endpoint change".into());
                                    }
                                    println!("[WAN] RECONNECTED");
                                    finishing = true;
                                }
                            }
                        }
                        due = Instant::now() + if finishing { Duration::from_secs(1) } else { PERIOD };
                    }
                },
                SwarmEvent::Behaviour(EndpointEvent::Rpc(LinkEvent::Heartbeat(rr::Event::OutboundFailure { .. }))) =>
                    return Err("heartbeat failed".into()),
                _ => {}
            }
        }
    }
}

#[cfg(feature = "demo-quic-fixture")]
async fn control_line(limit: usize) -> Result<String, Error> {
    use std::io::BufRead;
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let mut line = Vec::new();
        let mut reader = std::io::stdin().lock().take((limit + 1) as u64);
        if reader.read_until(b'\n', &mut line).is_ok() {
            let _ = send.send(line);
        }
    })?;
    let line = receive.await?;
    if line.len() > limit {
        return Err("oversized contact".into());
    }
    let raw = std::str::from_utf8(&line).map_err(|_| "invalid contact")?;
    let value = raw.strip_suffix('\n').ok_or("missing contact")?;
    Ok(value.strip_suffix('\r').unwrap_or(value).to_owned())
}

#[cfg(feature = "demo-quic-fixture")]
#[tokio::main(flavor = "current_thread")]
pub(crate) async fn check(args: Vec<std::ffi::OsString>) -> Result<(), Error> {
    let usage = "wan-link-check auto|loopback [--move [--prepared|--live [--watch-contact <absolute-file>]]|--follow [--prepared|--live [--watch-contact <absolute-file>]]|--meet-check|--meet-move [--standby|--prepared]|--meet-follow [--standby]] or wan-link-check lan --bind <private-ipv4/prefix>";
    let [transport, flags @ ..] = args.as_slice() else {
        return Err(usage.into());
    };
    let lan = match (transport.to_str(), flags) {
        (Some("lan"), [flag, host]) if flag == "--bind" => {
            Some(Lan::parse(host.to_str().ok_or(usage)?)?)
        }
        (Some("auto" | "loopback"), _) => None,
        _ => return Err(usage.into()),
    };
    let (flags, live, watch_contact) = match flags {
        [role, option, extra @ ..]
            if option == "--live"
                && lan.is_none()
                && matches!(role.to_str(), Some("--move" | "--follow")) =>
        {
            let file = match extra {
                [] => None,
                [flag, file] if flag == "--watch-contact" && local_path(Path::new(file)) => {
                    Some(PathBuf::from(file))
                }
                _ => return Err(usage.into()),
            };
            (&flags[..1], true, file)
        }
        _ => (flags, false, None),
    };
    let (flags, prepared) = match flags {
        [role, option]
            if option == "--prepared"
                && lan.is_none()
                && matches!(role.to_str(), Some("--move" | "--follow" | "--meet-move")) =>
        {
            (&flags[..1], true)
        }
        _ => (flags, false),
    };
    let (mode, meeting) = match flags {
        _ if lan.is_some() => (Mode::Check, None),
        [] => (Mode::Check, None),
        [flag] if flag == "--move" => (Mode::Move, None),
        [flag] if flag == "--follow" => (Mode::Follow, None),
        [flag] if flag == "--meet-check" => (Mode::Probe, Some(Backup::Meet)),
        [flag, extra @ ..] if flag == "--meet-move" || flag == "--meet-follow" => {
            let mode = if flag == "--meet-move" {
                Mode::Move
            } else {
                Mode::Follow
            };
            let backup = match extra {
                [] => Backup::Meet,
                [option] if option == "--standby" => Backup::MeetDual,
                _ => return Err(usage.into()),
            };
            (mode, Some(backup))
        }
        _ => return Err(usage.into()),
    };
    let local = transport == "loopback";
    let direct = lan
        .map(|subnet| subnet.ip)
        .or(local.then_some(Ipv4Addr::LOCALHOST));
    let seconds = if meeting == Some(Backup::MeetDual) {
        110
    } else {
        75
    };
    let mut stop = crate::node_shutdown::Signals::install()?;
    let test = async {
        let key = Keypair::generate_ed25519();
        if live {
            return live::run(&key, local, mode == Mode::Move, watch_contact).await;
        }
        if prepared {
            return probe::prepared(&key, local, mode, meeting).await;
        }
        let (tx, mut rx) = watch::channel(None);
        let limit = match meeting {
            Some(Backup::MeetDual) => MAX_CONTACT * 3,
            Some(_) => MAX_CONTACT * 2,
            None => MAX_CONTACT,
        };
        let input = async {
            let value = control_line(limit).await?;
            let approved = match lan {
                Some(subnet) => subnet.approval(&value)?,
                None => probe::approval(&value, local, meeting)?,
            };
            tx.send(Some(approved)).map_err(|_| "contact rejected")?;
            std::future::pending::<Result<(), Error>>().await
        };
        let run = async {
            if meeting.is_some() {
                let socket = Candidate::reserve(0, local).await?;
                socket.announce(key.public().to_peer_id())?;
                let (here, approved) = socket.ready(&mut rx).await?;
                probe::exercise(&key, here, approved, mode).await
            } else {
                supervise(&key, 0, direct, rx, mode).await
            }
        };
        tokio::select! {
            result = input => result,
            result = run => result
        }
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(seconds), test) => result.map_err(|_| "link check expired")?,
        _ = stop.wait() => Err("link check interrupted".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    fn destination(peer: PeerId, socket: SocketAddrV4) -> Pin {
        Pin {
            peer,
            addr: quic_addr(socket),
        }
    }

    #[test]
    fn bounded_contacts_require_the_preapproved_peer_and_transport() {
        let id = peer();
        let s = format!("/ip4/192.0.2.1/udp/9010/quic-v1/p2p/{id}");
        assert!(contact(&format!("{s}\r\n"), id, false).is_some());
        assert!(contact(&s, peer(), false).is_none());
        assert!(contact(&s, id, true).is_none());
        for bad in [
            format!("{s}\n{s}"),
            format!("{s}/p2p-circuit"),
            format!(" {s}"),
            format!("{s}\n\n"),
            s.replace("/udp/", "/tcp/"),
            s.replace("9010", "80"),
            s.replace("192.0.2.1", "127.0.0.1"),
            s.replace("192.0.2.1", "10.0.0.1"),
        ] {
            assert!(contact(&bad, id, false).is_none());
        }
        assert!(!local_path(Path::new("other.contact")));
        #[cfg(windows)]
        assert!(!local_path(Path::new(r"\\host\share\other.contact")));
    }

    #[test]
    fn backup_requires_two_independent_pins_and_explicit_roaming_role() {
        let p = peer();
        let via = peer();
        let one = format!("/ip4/192.0.2.1/udp/9010/quic-v1/p2p/{p}");
        let two = format!("/ip4/192.0.2.2/udp/9012/quic-v1/p2p/{via}");
        let file = format!("{one}\r\n{two}\r\n");
        assert_eq!(relay_mode(None, false), Some(None));
        assert_eq!(relay_mode(Some("0".as_ref()), true), Some(None));
        assert_eq!(
            relay_mode(Some("reserve".as_ref()), true),
            Some(Some(Backup::Reserve))
        );
        assert_eq!(
            relay_mode(Some("dial".as_ref()), true),
            Some(Some(Backup::Dial))
        );
        assert_eq!(relay_mode(Some("dial".as_ref()), false), None);
        assert_eq!(relay_mode(Some("1".as_ref()), true), None);
        assert!(Approval::parse(&one, p, false, Some(Backup::Dial))
            .unwrap()
            .via
            .is_none());
        assert_eq!(
            Approval::parse(&file, p, false, Some(Backup::Dial))
                .unwrap()
                .via
                .unwrap()
                .peer,
            via
        );
        assert!(Approval::parse(&file, p, false, None).is_none());
        for bad in [
            format!("{one}\n\n"),
            format!("{file}{two}"),
            format!("{one}\n{one}"),
            file.replace(&via.to_string(), &p.to_string()),
            file.replace("192.0.2.2/udp/9012", "192.0.2.1/udp/9010"),
            file.replace("192.0.2.2", "127.0.0.1"),
            file.replace("9012", "443"),
            file.replace(&two, &(two.clone() + "/p2p-circuit")),
        ] {
            assert!(Approval::parse(&bad, p, false, Some(Backup::Dial)).is_none());
        }
    }

    #[test]
    fn only_a_dual_approval_accepts_exactly_two_distinct_helpers() {
        let p = peer();
        let h = peer();
        let s = peer();
        let addr = |port, key| format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{key}");
        let other = addr(5300, p);
        let primary = addr(5301, h);
        let second = addr(5302, s);
        let two = format!("{other}\n{primary}");
        let three = format!("{two}\n{second}");
        let dual = Some(Backup::MeetDual);
        assert_eq!(relay_mode(Some("meet-dual".as_ref()), false), None);
        assert_eq!(relay_mode(Some("meet-dual".as_ref()), true), Some(dual));
        for mode in [
            None,
            Some(Backup::Reserve),
            Some(Backup::Dial),
            Some(Backup::Meet),
        ] {
            assert!(Approval::parse(&three, p, true, mode).is_none());
        }
        let approved = Approval::parse(&three, p, true, dual).unwrap();
        assert_eq!(approved.via.as_ref().unwrap().peer, h);
        assert_eq!(approved.standby.as_ref().unwrap().peer, s);
        assert_eq!(
            Approval::parse(&format!("{three}\n").replace('\n', "\r\n"), p, true, dual),
            Some(approved.clone())
        );
        let local = Local {
            bind: "127.0.0.1:6101".parse().unwrap(),
            public: "127.0.0.1:6102".parse().unwrap(),
        };
        let me = peer();
        assert!(!approved.conflicts(me, local, &approved.direct));
        assert!(approved.conflicts(s, local, &approved.direct));
        let collision = destination(p, "127.0.0.1:5302".parse().unwrap());
        assert!(approved.conflicts(me, local, &collision));
        for bad in [
            other.clone(),
            two.clone(),
            format!("{two}\n"),
            format!("{three}\n\n"),
            format!("{three}\n{second}"),
            format!("{two}\n{primary}"),
            format!("{two}\n{}", addr(5302, h)),
            format!("{two}\n{}", addr(5302, p)),
            format!("{two}\n{}", addr(5300, s)),
            format!("{two}\n{}", addr(5301, s)),
            format!("{two}\n{}", addr(80, s)),
            format!("{two}\n{second}/p2p-circuit"),
            format!("{two}\n{}", "x".repeat(MAX_CONTACT + 1)),
        ] {
            assert!(Approval::parse(&bad, p, true, dual).is_none());
        }
    }

    #[tokio::test]
    async fn changing_the_standby_replaces_the_whole_approval_and_removing_it_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dual.contact");
        let p = peer();
        let h = peer();
        let s = peer();
        let prefix = format!(
            "/ip4/127.0.0.1/udp/6200/quic-v1/p2p/{p}\n/ip4/127.0.0.1/udp/6201/quic-v1/p2p/{h}\n"
        );
        let file = |port| format!("{prefix}/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{s}\n");
        let (tx, mut rx) = watch::channel(None);
        std::fs::write(&path, file(6202)).unwrap();
        let observer = tokio::spawn(observe(
            path.clone(),
            p,
            Scope::Loopback,
            Some(Backup::MeetDual),
            tx,
        ));
        let first = timeout(Duration::from_secs(5), rx.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap()
            .clone()
            .unwrap();
        std::fs::write(&path, file(6203)).unwrap();
        timeout(Duration::from_secs(5), rx.changed())
            .await
            .unwrap()
            .unwrap();
        let next = rx.borrow_and_update().clone().unwrap();
        assert_eq!(next.direct, first.direct);
        assert_eq!(next.via, first.via);
        assert_ne!(next.standby, first.standby);
        std::fs::write(&path, prefix).unwrap();
        timeout(Duration::from_secs(5), rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(rx.borrow().is_none());
        observer.abort();
        let _ = observer.await;
    }

    #[tokio::test]
    async fn changing_only_the_relay_or_removing_the_approval_revokes_the_route() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.contact");
        let p = peer();
        let relay = peer();
        let file = |port| {
            format!("/ip4/192.0.2.1/udp/5000/quic-v1/p2p/{p}\n/ip4/192.0.2.2/udp/{port}/quic-v1/p2p/{relay}")
        };
        std::fs::write(&path, file(9000)).unwrap();
        let (tx, mut rx) = watch::channel(None);
        let watcher = tokio::spawn(observe(path.clone(), p, Scope::Wan, Some(Backup::Dial), tx));
        let next = async |rx: &mut watch::Receiver<Option<Approval>>| {
            timeout(Duration::from_secs(5), rx.changed())
                .await
                .unwrap()
                .unwrap();
            rx.borrow_and_update().clone()
        };
        let original = next(&mut rx).await.unwrap();
        std::fs::write(&path, file(9001)).unwrap();
        let changed = next(&mut rx).await.unwrap();
        assert_eq!(original.direct, changed.direct);
        assert_ne!(original.via, changed.via);
        std::fs::remove_file(&path).unwrap();
        assert!(next(&mut rx).await.is_none());
        watcher.abort();
        let _ = watcher.await;
    }

    #[tokio::test]
    async fn two_silent_direct_targets_trigger_one_pinned_circuit_and_fresh_echoes() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let hub = Keypair::generate_ed25519();
        let left = Candidate::reserve(0, true).await.unwrap();
        let right = Candidate::reserve(0, true).await.unwrap();
        let center = Candidate::reserve(0, true).await.unwrap();
        let silent = Candidate::reserve(0, true).await.unwrap();
        let pa = destination(a.public().to_peer_id(), left.bind);
        let pb = destination(b.public().to_peer_id(), right.bind);
        let via = destination(hub.public().to_peer_id(), center.bind);
        let here = |c: &Candidate| Local {
            bind: c.bind,
            public: c.public,
        };
        let (la, lb) = (here(&left), here(&right));
        // Reserve a real UDP socket but never respond to direct handshakes.
        // The relay still checks the exact real endpoints of both roles.
        let aimed_at_a = destination(pa.peer, silent.bind);
        let aimed_at_b = destination(pb.peer, silent.bind);
        let mode = |role| Mode::Node {
            roaming: true,
            backup: Some(role),
        };
        let (ma, mb) = (mode(Backup::Reserve), mode(Backup::Dial));
        let (mut sa, mut sb) = (Progress::new(ma), Progress::new(mb));
        drop((left, right, center));
        let service =
            super::super::hub::serve_on(true, pa, pb, hub, via.addr.clone(), via.addr.clone());
        let clients = async {
            let pair = tokio::try_join!(
                connected(&a, la, &aimed_at_b, [Some(&via), None], &mut sa, ma),
                connected(&b, lb, &aimed_at_a, [Some(&via), None], &mut sb, mb),
            );
            panic!("control channel ended before expiry: {:?}", pair.err());
        };
        tokio::select! {
            result = service => panic!("relay ended early: {result:?}"),
            _ = clients => unreachable!(),
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
        for state in [sa, sb] {
            assert!(state.tried_relay);
            assert!(state.relay_replies >= 2);
            assert!(!state.route.local_changed(la));
        }
    }

    #[test]
    fn replies_are_current_single_use_and_bound_to_the_request() {
        let at = Instant::now();
        let expected = Some((9u8, [2; 16]));
        let mut pending = expected;
        assert!(fresh_reply(&mut pending, 9, [2; 16], at + PERIOD, at));
        assert!(!fresh_reply(&mut pending, 9, [2; 16], at + PERIOD, at));
        for (id, value, now) in [
            (8, [2; 16], at),
            (9, [1; 16], at),
            (9, [2; 16], at + PERIOD),
        ] {
            let mut original = expected;
            assert!(!fresh_reply(&mut original, id, value, at + PERIOD, now));
            assert!(original.is_none());
        }
    }

    #[test]
    fn retries_saturate_without_spinning() {
        let mut p = Progress::new(Mode::Check);
        for delay in [2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(p.retry(), Duration::from_secs(delay));
        }
        p.failures = u32::MAX;
        assert_eq!(p.retry(), Duration::from_secs(60));
    }

    #[tokio::test]
    async fn identical_atomic_reissue_is_one_change_and_stable_reads_are_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval");
        let replacement = dir.path().join("replacement");
        let id = peer();
        let value = format!("/ip4/127.0.0.1/udp/6200/quic-v1/p2p/{id}\n");
        std::fs::write(&path, &value).unwrap();
        std::fs::write(&replacement, &value).unwrap();
        // Keep both size and modification time equal across replacement.
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&replacement)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        let (tx, mut rx) = watch::channel(None);
        let observer = observe(path.clone(), id, Scope::Loopback, None, tx);
        let check = async {
            let original = rx.wait_for(Option::is_some).await.unwrap().clone();
            let quiet = Duration::from_millis(2500);
            std::fs::write(&path, &value).unwrap();
            assert!(timeout(quiet, rx.changed()).await.is_err());
            std::fs::rename(&replacement, &path).unwrap();
            timeout(Duration::from_secs(5), rx.changed())
                .await
                .expect("identical replacement must invalidate the old session")
                .unwrap();
            assert!(rx.borrow_and_update().as_ref() == original.as_ref());
            assert!(timeout(quiet, rx.changed()).await.is_err());

            // Changing the pins in place is still a rotation, even when
            // object identity, length and modification time are unchanged.
            let updated = value.replacen("/udp/6200/", "/udp/6201/", 1);
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.write_all(updated.as_bytes()).unwrap();
            file.set_modified(modified).unwrap();
            drop(file);
            timeout(Duration::from_secs(5), rx.changed())
                .await
                .unwrap()
                .unwrap();
            let latest = rx.borrow_and_update();
            assert!(latest
                .as_ref()
                .is_some_and(|p| p.direct.full().to_string() == updated.trim()));
        };
        tokio::select! {
            _ = observer => panic!("watcher stopped"),
            _ = check => {},
            _ = tokio::time::sleep(Duration::from_secs(14)) => panic!("no file decision"),
        }
    }

    #[tokio::test]
    async fn rotation_revokes_the_previous_address_and_cannot_rotate_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.contact");
        let id = peer();
        let record = |id, port| format!("/ip4/192.0.2.1/udp/{port}/quic-v1/p2p/{id}");
        let (tx, mut rx) = watch::channel(None);
        std::fs::write(&path, record(id, 8080)).unwrap();
        let watcher = tokio::spawn(observe(path.clone(), id, Scope::Wan, None, tx));
        let changed = async |rx: &mut watch::Receiver<Option<Approval>>| {
            timeout(Duration::from_secs(5), rx.changed())
                .await
                .unwrap()
                .unwrap();
            rx.borrow_and_update()
                .as_ref()
                .map(|p| p.direct.full().to_string())
        };
        assert_eq!(changed(&mut rx).await, Some(record(id, 8080)));
        std::fs::write(&path, record(id, 8081)).unwrap();
        assert_eq!(changed(&mut rx).await, Some(record(id, 8081)));
        std::fs::write(&path, record(peer(), 8081)).unwrap();
        assert_eq!(changed(&mut rx).await, None);
        watcher.abort();
        let _ = watcher.await;
        std::fs::write(&path, vec![b'x'; MAX_CONTACT + 1]).unwrap();
        assert!(read_contact(&path, id, Scope::Wan, None).is_none());
        std::fs::remove_file(&path).unwrap();
        assert!(read_contact(&path, id, Scope::Wan, None).is_none());
    }

    #[tokio::test]
    async fn suspend_neighbor_releases_verified_udp_and_does_not_resume_on_reissue() {
        use crate::p2p::{neighbor::Supervisor, parse_local_control_command};
        let dir = tempfile::tempdir().unwrap();
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let left = Candidate::reserve(0, true).await.unwrap();
        let right = Candidate::reserve(0, true).await.unwrap();
        let (here, there) = (left.bind, right.bind);
        let file = dir.path().join("neighbor");
        let remote = destination(b.public().to_peer_id(), there);
        let contact = remote.full().to_string();
        std::fs::write(&file, &contact).unwrap();
        let link = NodeLink {
            peer: remote.peer,
            path: file.clone(),
            scope: Scope::Loopback,
            roaming: false,
            backup: None,
        };
        let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
        let local = TEST_STATUS.scope(tx, link.run(&a, here.port(), None, None));
        let mut supervisor = Supervisor::new(Some(local));
        let (_hold, rx) = watch::channel(Some(Approval::direct(destination(
            a.public().to_peer_id(),
            here,
        ))));
        let partner = supervise(
            &b,
            there.port(),
            Some(Ipv4Addr::LOCALHOST),
            rx,
            Mode::Node {
                roaming: false,
                backup: None,
            },
        );
        tokio::pin!(partner);
        drop((left, right));
        timeout(Duration::from_secs(18), async {
            loop {
                tokio::select! {
                    _ = supervisor.run() => panic!("supervisor ended"),
                    _ = &mut partner => panic!("partner ended"),
                    event = events.recv() => if event.unwrap() == "verified" { break },
                }
            }
        })
        .await
        .unwrap();

        let request = parse_local_control_command(
            r#"{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"suspend_neighbor","payload":{"query":""}}"#
        ).unwrap();
        assert_eq!(supervisor.suspend(&request).status, "neighbor_suspended");
        assert!(events.is_closed());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), contact);
        // QUIC may drain asynchronously. Test actual port reuse separately
        // from the local acknowledgement that the supervisor was dropped.
        let socket = timeout(Duration::from_secs(12), async {
            loop {
                match UdpSocket::bind(here).await {
                    Ok(socket) => break socket,
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                        sleep(Duration::from_millis(100)).await
                    }
                    Err(err) => panic!("bind failed: {:?}", err.kind()),
                }
            }
        })
        .await
        .unwrap();
        drop(socket);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, contact).unwrap();
        assert!(timeout(Duration::from_millis(2300), supervisor.run())
            .await
            .is_err());
        assert!(UdpSocket::bind(here).await.is_ok());
        assert_eq!(supervisor.suspend(&request).status, "neighbor_suspended");
    }

    #[tokio::test]
    async fn two_supervisors_reauthenticate_over_quic_after_disconnect() {
        exercise(Mode::Check, Mode::Check).await;
    }

    #[tokio::test]
    async fn former_listener_can_move_without_a_second_contact_exchange() {
        exercise(Mode::Move, Mode::Follow).await;
    }

    #[tokio::test]
    async fn former_dialer_can_move_without_a_second_contact_exchange() {
        exercise(Mode::Follow, Mode::Move).await;
    }

    async fn exercise(first: Mode, second: Mode) {
        let mut a = Keypair::generate_ed25519();
        let mut b = Keypair::generate_ed25519();
        if a.public().to_peer_id() > b.public().to_peer_id() {
            std::mem::swap(&mut a, &mut b);
        }
        let left = Candidate::reserve(0, true).await.unwrap();
        let right = Candidate::reserve(0, true).await.unwrap();
        let pa = destination(a.public().to_peer_id(), left.bind);
        let pb = destination(b.public().to_peer_id(), right.bind);
        let (aport, bport) = (left.bind.port(), right.bind.port());
        let (_a_tx, a_rx) = watch::channel(Some(Approval::direct(pb)));
        let (_b_tx, b_rx) = watch::channel(Some(Approval::direct(pa)));
        drop((left, right));
        timeout(Duration::from_secs(25), async {
            tokio::try_join!(
                supervise(&a, aport, Some(Ipv4Addr::LOCALHOST), a_rx, first),
                supervise(&b, bport, Some(Ipv4Addr::LOCALHOST), b_rx, second),
            )
        })
        .await
        .unwrap()
        .unwrap();
    }
}
