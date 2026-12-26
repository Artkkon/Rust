//! Opt-in availability of one explicitly trusted DH neighbour. The only
//! protocol on this swarm is an echoed random challenge. It cannot consume
//! a read grant, act as a relay or cause a hosting operation.
mod mobility;
use super::{
    super::stun,
    grant,
    path::{quic_addr, Pin},
    Error,
};
use futures::StreamExt;
use libp2p::{
    allow_block_list::{AllowedPeers, Behaviour as Allow},
    connection_limits::{self, ConnectionLimits},
    identity::Keypair,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{dial_opts::DialOpts, DialError, NetworkBehaviour, SwarmEvent},
    PeerId, StreamProtocol, SwarmBuilder,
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

const PERIOD: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_CONTACT: usize = 160;
type Nonce = [u8; 16];

#[derive(NetworkBehaviour)]
struct Link {
    allowed: Allow<AllowedPeers>,
    limits: connection_limits::Behaviour,
    heartbeat: rr::cbor::Behaviour<Nonce, Pong>,
}

impl Link {
    fn new(peer: PeerId, protocol: StreamProtocol) -> Self {
        let mut allowed = Allow::default();
        allowed.allow_peer(peer);
        let limits = ConnectionLimits::default()
            .with_max_pending_incoming(Some(2))
            .with_max_pending_outgoing(Some(1))
            .with_max_established(Some(1));
        Self {
            allowed,
            limits: connection_limits::Behaviour::new(limits),
            heartbeat: rr::cbor::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(64)
                    .set_response_size_maximum(80),
                [(protocol, rr::ProtocolSupport::Full)],
                rr::Config::default()
                    .with_request_timeout(DEADLINE)
                    .with_max_concurrent_streams(2),
            ),
        }
    }
}

fn contact(text: &str, peer: PeerId, local: bool) -> Option<Pin> {
    if text.len() > MAX_CONTACT {
        return None;
    }
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let pin = Pin::parse(text, local).ok()?;
    (pin.peer == peer).then_some(pin)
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

fn read_contact(path: &Path, peer: PeerId, local: bool) -> Option<Pin> {
    let file = crate::owner_file_access::open_regular(path, false).ok()?;
    let mut value = String::new();
    file.take((MAX_CONTACT + 1) as u64)
        .read_to_string(&mut value)
        .ok()?;
    contact(&value, peer, local)
}

// A removed, malformed or differently pinned contact revokes the live link.
// Never learn a replacement identity from an address, STUN or an inbound dial.
async fn observe(path: PathBuf, peer: PeerId, local: bool, out: watch::Sender<Option<Pin>>) {
    loop {
        let file = path.clone();
        let mut read = tokio::task::spawn_blocking(move || read_contact(&file, peer, local));
        // Revoke on stalled storage. Keep at most one filesystem read in flight.
        let next = match tokio::time::timeout(Duration::from_secs(3), &mut read).await {
            Ok(result) => result.ok().flatten(),
            Err(_) => {
                out.send_replace(None);
                let _ = read.await;
                continue;
            }
        };
        out.send_if_modified(|old| {
            if old.as_ref().map(|p| &p.addr) == next.as_ref().map(|p| &p.addr) {
                return false;
            }
            *old = next;
            true
        });
        sleep(Duration::from_secs(2)).await;
    }
}

fn status(name: &str) {
    println!("DH_WAN_STATUS:{name}");
}

pub(crate) fn for_node(
    action: &crate::p2p::NodeAction,
    key: &Keypair,
    port: u16,
) -> impl std::future::Future<Output = ()> + 'static {
    let args = (
        std::env::var_os("DECENTRALHOST_WAN_PEER"),
        std::env::var_os("DECENTRALHOST_WAN_CONTACT"),
    );
    let roam = std::env::var_os("DECENTRALHOST_WAN_ROAM");
    let enabled = matches!(action, crate::p2p::NodeAction::ListenOnly)
        && (args.0.is_some() || args.1.is_some() || roam.is_some());
    let key = enabled.then(|| key.clone());
    async move {
        if let Some(key) = key {
            let roaming = match roam.as_deref() {
                None => Some(false),
                Some(v) if v == "0" => Some(false),
                Some(v) if v == "1" => Some(true),
                _ => None,
            };
            let path = args.1.map(PathBuf::from).filter(|p| local_path(p));
            let peer = args
                .0
                .as_deref()
                .and_then(|s| s.to_str())
                .and_then(|s| super::literal_peer(s).ok())
                .filter(|id| *id != key.public().to_peer_id() && grant::peer_key(*id).is_ok());
            if let (Some(peer), Some(path), Some(roaming), true) =
                (peer, path, roaming, port >= 1024)
            {
                let (tx, rx) = watch::channel(None);
                tokio::select! {
                    _ = observe(path, peer, false, tx) => {},
                    _ = supervise(&key, port, false, rx, Mode::Node { roaming }) => {},
                }
            }
            status("rejected");
        }
        std::future::pending::<()>().await
    }
}

struct Candidate {
    socket: UdpSocket,
    bind: SocketAddrV4,
    public: SocketAddrV4,
}

impl Candidate {
    async fn reserve(port: u16, local: bool) -> Result<Self, Error> {
        if local {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await?;
            let std::net::SocketAddr::V4(bind) = socket.local_addr()? else {
                return Err("IPv4 required".into());
            };
            return Ok(Self {
                socket,
                bind,
                public: bind,
            });
        }
        let (socket, bind, public) = stun::candidate_on_port(Ipv4Addr::UNSPECIFIED, port).await?;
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

    async fn ready(self, remote: &mut watch::Receiver<Option<Pin>>) -> Result<(Local, Pin), Error> {
        let wait = async {
            let pin = remote
                .wait_for(Option::is_some)
                .await?
                .clone()
                .ok_or("no contact")?;
            Ok::<_, Error>(pin)
        };
        let pin = if self.bind.ip().is_loopback() {
            wait.await?
        } else {
            stun::hold(&self.socket, self.public, wait).await?
        };
        if pin.addr == quic_addr(self.public) || pin.addr == quic_addr(self.bind) {
            return Err("contact endpoint collision".into());
        }
        Ok((
            Local {
                bind: self.bind,
                public: self.public,
            },
            pin,
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Node {
        roaming: bool,
    },
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Check,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Move,
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    Follow,
}

impl Mode {
    fn roaming(self) -> bool {
        match self {
            Self::Node { roaming } => roaming,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Check => false,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            Self::Move | Self::Follow => true,
        }
    }
}

struct Progress {
    route: Route,
    failures: u32,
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
            failures: 0,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            epochs: 0,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            rebind: false,
            #[cfg(any(test, feature = "demo-quic-fixture"))]
            moved: false,
        }
    }

    fn retry(&mut self) -> Duration {
        let delay = (2u64 << self.failures.min(5)).min(60);
        self.failures = self.failures.saturating_add(1);
        Duration::from_secs(delay)
    }
}

async fn supervise(
    key: &Keypair,
    mut port: u16,
    local: bool,
    mut remote: watch::Receiver<Option<Pin>>,
    mode: Mode,
) -> Result<(), Error> {
    let mut progress = Progress::new(mode);
    let mut last_public = None;
    loop {
        // Use a separate watch cursor. wait_for consumes changes even if the
        // file was revoked and reapproved during STUN with identical bytes.
        let approval = remote.clone();
        let prepare = async {
            let candidate = Candidate::reserve(port, local).await?;
            port = candidate.bind.port();
            if last_public != Some(candidate.public) {
                candidate.announce(key.public().to_peer_id())?;
                last_public = Some(candidate.public);
            }
            if remote.borrow().is_none() {
                status("waiting");
            }
            candidate.ready(&mut remote).await
        };
        let prepared = prepare.await;
        if approval.has_changed()? {
            progress = Progress::new(mode);
        }
        if let Ok((local, approved)) = prepared {
            let pin = progress.route.target(&approved);
            if pin.peer != approved.peer || pin.peer == key.public().to_peer_id() {
                return Err("self contact".into());
            }
            if pin.addr == quic_addr(local.public) || pin.addr == quic_addr(local.bind) {
                status("rejected");
                remote.changed().await?;
                progress = Progress::new(mode);
                continue;
            }
            status("connecting");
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
                result = connected(key, local, &pin, &mut progress, mode) => match result {
                    Ok(End::Complete) => return Ok(()),
                    Ok(End::Rejected) => {
                        status("rejected");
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
            port = 0;
        }
        status("reconnecting");
        tokio::select! {
            result = remote.changed() => { result?; progress = Progress::new(mode); },
            _ = sleep(progress.retry()) => {}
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
    Complete,
    Rejected,
}

async fn connected(
    key: &Keypair,
    local: Local,
    pin: &Pin,
    progress: &mut Progress,
    mode: Mode,
) -> Result<End, Error> {
    let me = key.public().to_peer_id();
    // Deterministic role selection lets both sides start independently.
    // After a local address change we must initiate to the last verified
    // endpoint. The stationary node still has our old address.
    let punch = me < pin.peer && !progress.route.local_changed(local);
    let mut swarm = SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_quic_config(|mut c| {
            c.handshake_timeout = Duration::from_secs(8);
            c
        })
        .with_behaviour(|_| Link::new(pin.peer, progress.route.protocol()))?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(16))
                .with_max_negotiating_inbound_streams(2)
        })
        .with_connection_timeout(Duration::from_secs(9))
        .build();
    let listen = quic_addr(local.bind);
    let listener = swarm.listen_on(listen.clone())?;
    let mut dial = None;
    let mut link = None;
    let mut observed = None;
    let mut pending = None;
    let mut due = Instant::now() + Duration::from_secs(10);
    #[cfg(any(test, feature = "demo-quic-fixture"))]
    let mut replies = 0u32;
    let mut finishing = false;
    loop {
        tokio::select! {
            biased;
            _ = sleep_until(due) => {
                if finishing {
                    return Ok(End::Complete);
                }
                if link.is_none() || pending.is_some() {
                    return Err("link timed out".into());
                }
                let nonce: Nonce = rand::random();
                let id = swarm.behaviour_mut().heartbeat.send_request(&pin.peer, nonce);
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
                }
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                    if link.is_some() {
                        return Err("duplicate link".into());
                    }
                    observed = progress.route.candidate(pin, local, peer_id, &endpoint);
                    if observed.is_none() {
                        return Err("unexpected link".into());
                    }
                    link = Some(connection_id);
                    due = Instant::now();
                }
                SwarmEvent::OutgoingConnectionError { connection_id, error, .. }
                    if link.is_none() && dial == Some(connection_id) => {
                    if matches!(error, DialError::WrongPeerId { .. }) {
                        return Ok(End::Rejected);
                    }
                    return Err("link unavailable".into());
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } if link == Some(connection_id) => {
                    if finishing { return Ok(End::Complete); }
                    return Err("link closed".into());
                }
                SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } =>
                    return Err("listener ended".into()),
                SwarmEvent::Behaviour(LinkEvent::Heartbeat(rr::Event::Message { peer, connection_id, message }))
                    if peer == pin.peer && link == Some(connection_id) => match message {
                    rr::Message::Request { request, channel, .. } => {
                        swarm.behaviour_mut().heartbeat.send_response(channel, progress.route.pong(request))
                            .map_err(|_| "heartbeat response failed")?;
                    }
                    rr::Message::Response { request_id, response } => {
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
                        status("verified");
                        match mode {
                            Mode::Node { .. } => { finishing = false; }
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
                SwarmEvent::Behaviour(LinkEvent::Heartbeat(rr::Event::OutboundFailure { .. })) =>
                    return Err("heartbeat failed".into()),
                _ => {}
            }
        }
    }
}

#[cfg(feature = "demo-quic-fixture")]
#[tokio::main(flavor = "current_thread")]
pub(crate) async fn check(args: Vec<std::ffi::OsString>) -> Result<(), Error> {
    use std::io::BufRead;
    let usage = "wan-link-check auto|loopback [--move|--follow]";
    let mode = match args.as_slice() {
        [_] => Mode::Check,
        [_, flag] if flag == "--move" => Mode::Move,
        [_, flag] if flag == "--follow" => Mode::Follow,
        _ => return Err(usage.into()),
    };
    let local = match &args[..1] {
        [mode] if mode == "auto" => false,
        [mode] if mode == "loopback" => true,
        _ => return Err(usage.into()),
    };
    let mut stop = crate::node_shutdown::Signals::install()?;
    let test = async {
        let key = Keypair::generate_ed25519();
        let (tx, rx) = watch::channel(None);
        let input = async {
            let (send, receive) = tokio::sync::oneshot::channel();
            std::thread::Builder::new().spawn(move || {
                let mut line = Vec::new();
                let mut reader = std::io::stdin().lock().take((MAX_CONTACT + 1) as u64);
                if reader.read_until(b'\n', &mut line).is_ok() {
                    let _ = send.send(line);
                }
            })?;
            let line = receive.await?;
            if line.len() > MAX_CONTACT {
                return Err("oversized contact".into());
            }
            let raw = std::str::from_utf8(&line).map_err(|_| "invalid contact")?;
            let value = raw.strip_suffix('\n').ok_or("missing contact")?;
            let pin = Pin::parse(value.strip_suffix('\r').unwrap_or(value), local)?;
            tx.send(Some(pin)).map_err(|_| "contact rejected")?;
            std::future::pending::<Result<(), Error>>().await
        };
        tokio::select! {
            result = input => result,
            result = supervise(&key, 0, local, rx, mode) => result
        }
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(75), test) => result.map_err(|_| "link check expired")?,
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
    async fn rotation_revokes_the_previous_address_and_cannot_rotate_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.contact");
        let id = peer();
        let record = |id, port| format!("/ip4/192.0.2.1/udp/{port}/quic-v1/p2p/{id}");
        let (tx, mut rx) = watch::channel(None);
        std::fs::write(&path, record(id, 8080)).unwrap();
        let watcher = tokio::spawn(observe(path.clone(), id, false, tx));
        let changed = async |rx: &mut watch::Receiver<Option<Pin>>| {
            timeout(Duration::from_secs(5), rx.changed())
                .await
                .unwrap()
                .unwrap();
            rx.borrow_and_update()
                .as_ref()
                .map(|p| p.full().to_string())
        };
        assert_eq!(changed(&mut rx).await, Some(record(id, 8080)));
        std::fs::write(&path, record(id, 8081)).unwrap();
        assert_eq!(changed(&mut rx).await, Some(record(id, 8081)));
        std::fs::write(&path, record(peer(), 8081)).unwrap();
        assert_eq!(changed(&mut rx).await, None);
        watcher.abort();
        let _ = watcher.await;
        std::fs::write(&path, vec![b'x'; MAX_CONTACT + 1]).unwrap();
        assert!(read_contact(&path, id, false).is_none());
        std::fs::remove_file(&path).unwrap();
        assert!(read_contact(&path, id, false).is_none());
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
        let (_a_tx, a_rx) = watch::channel(Some(pb));
        let (_b_tx, b_rx) = watch::channel(Some(pa));
        drop((left, right));
        timeout(Duration::from_secs(25), async {
            tokio::try_join!(
                supervise(&a, aport, true, a_rx, first),
                supervise(&b, bport, true, b_rx, second),
            )
        })
        .await
        .unwrap()
        .unwrap();
    }
}
