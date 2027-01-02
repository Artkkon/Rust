//! Select a single authenticated connection *before* any demo RPC is sent.
//! Nothing in the data state machine can restart negotiation via the relay.
use super::{grant, Error, Reply, Request, Route};
use futures::StreamExt;
use libp2p::{
    allow_block_list::{AllowedPeers, Behaviour as Allow},
    core::{transport::TransportError, ConnectedPoint},
    identity::Keypair,
    multiaddr::Protocol,
    noise, quic, relay, request_response as rr,
    swarm::{
        behaviour::toggle::Toggle,
        dial_opts::{DialOpts, PeerCondition},
        ConnectionId, DialError, NetworkBehaviour, SwarmEvent,
    },
    yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, Transport,
};
use std::{
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

pub(super) const CONTROL_HANDSHAKE: Duration = Duration::from_secs(8);

pub(super) fn quic_addr(addr: SocketAddrV4) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(*addr.ip()))
        .with(Protocol::Udp(addr.port()))
        .with(Protocol::QuicV1)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Pin {
    pub peer: PeerId,
    pub addr: Multiaddr,
}
impl Pin {
    pub(super) fn parse(text: &str, local: bool) -> Result<Self, &'static str> {
        Self::parse_scoped(text, |ip| {
            if local {
                ip == Ipv4Addr::LOCALHOST
            } else {
                super::stun::wan_target(ip)
            }
        })
    }

    pub(super) fn parse_scoped(
        text: &str,
        allows: impl FnOnce(Ipv4Addr) -> bool,
    ) -> Result<Self, &'static str> {
        let bad = "expected a pinned QUIC v1 address";
        let mut addr: Multiaddr = text.parse().map_err(|_| bad)?;
        if addr.to_string() != text {
            return Err(bad);
        }
        let Some(Protocol::P2p(peer)) = addr.pop() else {
            return Err(bad);
        };
        grant::peer_key(peer).map_err(|_| bad)?;
        match addr.iter().collect::<Vec<_>>().as_slice() {
            [Protocol::Ip4(ip), Protocol::Udp(p), Protocol::QuicV1]
                if *p >= 1024
                    && ip.octets()[0] != 0
                    && ip.octets()[0] < 224
                    && !ip.is_link_local()
                    && allows(*ip) =>
            {
                Ok(Self { peer, addr })
            }
            _ => Err(bad),
        }
    }

    // Both pins have already passed canonical QUIC address and scope checks.
    pub(super) fn next_port(&self, next: &Self) -> bool {
        self.peer == next.peer
            && self.addr != next.addr
            && matches!((self.addr.iter().next(), next.addr.iter().next()),
                (Some(Protocol::Ip4(a)), Some(Protocol::Ip4(b))) if a == b)
    }

    pub(super) fn matches(&self, peer: PeerId, addr: &Multiaddr) -> bool {
        peer == self.peer && (addr == &self.addr || addr == &self.full())
    }
    pub(super) fn full(&self) -> Multiaddr {
        self.addr.clone().with(Protocol::P2p(self.peer))
    }
    fn circuit(&self) -> Multiaddr {
        self.full().with(Protocol::P2pCircuit)
    }
}

// Either's Error::source skips the inner error. Retain the typed cause instead
// of inferring timeouts from libp2p's display text.
#[derive(Debug)]
struct DirectError(quic::Error);
impl fmt::Display for DirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for DirectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
pub(super) fn timed_out(route: &Route, error: &DialError) -> bool {
    handshake_timeout(error, |addr| route.accepts(route.remote_peer, addr))
}

pub(super) fn helper_timed_out(pin: &Pin, error: &DialError) -> bool {
    handshake_timeout(error, |addr| pin.matches(pin.peer, addr))
}

fn handshake_timeout(error: &DialError, accepts: impl FnOnce(&Multiaddr) -> bool) -> bool {
    let DialError::Transport(failures) = error else {
        return false;
    };
    let [(addr, TransportError::Other(e))] = failures.as_slice() else {
        return false;
    };
    if !accepts(addr) {
        return false;
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = e.get_ref().map(|e| e as _);
    while let Some(err) = cause {
        if let Some(q) = err.downcast_ref::<quic::Error>() {
            return matches!(q, quic::Error::HandshakeTimedOut);
        }
        cause = err.source();
    }
    false
}

pub(super) type Ready = rr::cbor::Behaviour<[u8; 16], [u8; 16]>;
pub(super) fn readiness(support: rr::ProtocolSupport) -> Ready {
    rr::cbor::Behaviour::with_codec(
        rr::cbor::codec::Codec::default()
            .set_request_size_maximum(64)
            .set_response_size_maximum(64),
        [(
            StreamProtocol::new("/decentral-host/demo-relay-ready/1.0.0"),
            support,
        )],
        rr::Config::default()
            .with_request_timeout(Duration::from_secs(16))
            .with_max_concurrent_streams(1),
    )
}

#[derive(NetworkBehaviour)]
pub(super) struct Endpoint<B: NetworkBehaviour> {
    allowed: Allow<AllowedPeers>,
    relay: Toggle<relay::client::Behaviour>,
    ready: Toggle<Ready>,
    pub rpc: B,
}
pub(super) enum Channel {
    Snapshot,
    Control,
}

pub(super) fn build<B: NetworkBehaviour + Send>(
    key: &Keypair,
    route: &Route,
    rpc: B,
    channel: Channel,
) -> Result<Swarm<Endpoint<B>>, Error> {
    let control = matches!(channel, Channel::Control);
    let mut allowed = Allow::default();
    allowed.allow_peer(route.remote_peer);
    let enabled = route.via.is_some();
    let swarm = SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_other_transport(|key| {
            let mut cfg = quic::Config::new(key);
            if control {
                cfg.handshake_timeout = CONTROL_HANDSHAKE;
            }
            quic::tokio::Transport::new(cfg).map_err(DirectError)
        })?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|_, relay| Endpoint {
            allowed,
            relay: enabled.then_some(relay).into(),
            ready: enabled
                .then(|| readiness(rr::ProtocolSupport::Outbound))
                .into(),
            rpc,
        })?
        .with_swarm_config(|c| {
            if control {
                c.with_idle_connection_timeout(Duration::from_secs(16))
                    .with_max_negotiating_inbound_streams(2)
            } else {
                c.with_idle_connection_timeout(Duration::from_secs(30))
            }
        });
    Ok(if control {
        swarm
            .with_connection_timeout(Duration::from_secs(9))
            .build()
    } else {
        swarm.build()
    })
}

type SnapshotSwarm = Swarm<Endpoint<rr::cbor::Behaviour<Request, Reply>>>;

// Fixture diagnostics only. Wall time is for cross-host comparison, never
// for retry decisions. The monotonic origin is local to this connection.
struct Trace(Option<std::time::Instant>);

impl Trace {
    fn new() -> Self {
        Self(
            (cfg!(feature = "demo-quic-fixture")
                && std::env::var_os("DH_QUIC_TIMING").as_deref()
                    == Some(std::ffi::OsStr::new("1")))
            .then(std::time::Instant::now),
        )
    }

    fn mark(&self, stage: &str, attempt: u8) {
        if let Some(start) = self.0 {
            let elapsed = start.elapsed().as_micros();
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            println!("DH_QUIC_TIME {stage} {attempt} {wall} {elapsed}");
        }
    }
}

// Keep the socket and the approved pair across attempts. No read, claim
// or application request exists until connect returns an authenticated link.
fn dial_snapshot(
    swarm: &mut SnapshotSwarm,
    route: &Route,
    trace: &Trace,
    attempt: u8,
) -> Result<ConnectionId, Error> {
    let opts = DialOpts::peer_id(route.remote_peer)
        .condition(PeerCondition::Always)
        .addresses(vec![route.remote.clone()]);
    let opts = if route.serving {
        opts.override_role().allocate_new_port().build()
    } else {
        opts.build()
    };
    let id = opts.connection_id();
    swarm.dial(opts).map_err(|_| "cannot start direct QUIC")?;
    trace.mark(if route.serving { "punch" } else { "dial" }, attempt);
    Ok(id)
}

pub(super) async fn connect(
    swarm: &mut SnapshotSwarm,
    route: &Route,
    signed: bool,
) -> Result<(ConnectionId, &'static str), Error> {
    // A scheduled start is optional. When the client starts early its last
    // Initial retransmission can precede the publisher's first punch. Only
    // a matching handshake timeout can re-arm this same listener. Keep the
    // original fallback point for an approved relay and manual v1 reads.
    let attempts = if signed && route.via.is_none() { 3 } else { 1 };
    let mut attempt = 1;
    let trace = Trace::new();
    let listener = swarm.listen_on(route.listen.clone())?;
    trace.mark("bound", attempt);
    let mut dial_id = None;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if listener_id == listener && address == route.listen && dial_id.is_none() => {
                println!("[DEMO QUIC] READY");
                trace.mark("ready", attempt);
                dial_id = Some(dial_snapshot(swarm, route, &trace, attempt)?);
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } if dial_id.is_some()
                && !endpoint.is_relayed()
                && route.accepts(peer_id, endpoint.get_remote_address()) =>
            {
                trace.mark("authenticated", attempt);
                return Ok((connection_id, "DIRECT"));
            }
            SwarmEvent::OutgoingConnectionError {
                error: DialError::WrongPeerId { .. },
                ..
            } => return Err("direct QUIC peer identity mismatch".into()),
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(p),
                connection_id,
                error,
            } if p == route.remote_peer
                && Some(connection_id) == dial_id
                && timed_out(route, &error) =>
            {
                trace.mark("timeout", attempt);
                if attempt < attempts {
                    attempt += 1;
                    dial_id = Some(dial_snapshot(swarm, route, &trace, attempt)?);
                    println!("[DEMO QUIC] DIRECT RETRY");
                    continue;
                }
                println!("[DEMO QUIC] DIRECT TIMEOUT");
                let via = route.via.as_ref().ok_or("direct QUIC timed out")?;
                let id = circuit(swarm, route, via).await?;
                return Ok((id, "RELAY"));
            }
            SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::NewListenAddr { .. }
            | SwarmEvent::ExpiredListenAddr { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::Behaviour(_) => return Err("direct QUIC setup failed".into()),
            _ => {}
        }
    }
}

pub(super) fn dial_helper<B: NetworkBehaviour>(
    swarm: &mut Swarm<Endpoint<B>>,
    via: &Pin,
) -> Result<ConnectionId, Error> {
    swarm.behaviour_mut().allowed.allow_peer(via.peer);
    let opts = DialOpts::peer_id(via.peer)
        .addresses(vec![via.addr.clone()])
        .build();
    let id = opts.connection_id();
    swarm.dial(opts).map_err(|_| "pair helper unreachable")?;
    Ok(id)
}

// Remove the previous helper before admitting the next one on this socket.
// The allow-list also closes an existing authenticated connection.
pub(super) fn retire_helper<B: NetworkBehaviour>(swarm: &mut Swarm<Endpoint<B>>, peer: PeerId) {
    swarm.behaviour_mut().allowed.disallow_peer(peer);
}

pub(super) async fn circuit<B: NetworkBehaviour>(
    swarm: &mut Swarm<Endpoint<B>>,
    route: &Route,
    via: &Pin,
) -> Result<ConnectionId, Error> {
    swarm.behaviour_mut().allowed.allow_peer(via.peer);
    swarm.dial(via.full()).map_err(|_| "relay dial failed")?;
    let mut link = None;
    let mut reservation = None;
    let mut ready = false;
    let mut request = None;
    let nonce = rand::random();
    let destination = via.circuit().with(Protocol::P2p(route.remote_peer));
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } if link.is_none()
                && !endpoint.is_relayed()
                && via.matches(peer_id, endpoint.get_remote_address()) =>
            {
                link = Some(connection_id);
                println!("[DEMO QUIC] RELAY LINK VERIFIED");
                if route.serving {
                    reservation = Some(swarm.listen_on(via.circuit())?);
                } else {
                    request = Some(
                        swarm
                            .behaviour_mut()
                            .ready
                            .as_mut()
                            .ok_or("relay disabled")?
                            .send_request(&via.peer, nonce),
                    );
                }
            }
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if !ready
                && reservation == Some(listener_id)
                && address == via.circuit().with(Protocol::P2p(route.local_peer)) =>
            {
                ready = true;
                println!("[DEMO QUIC] RELAY RESERVED");
            }
            SwarmEvent::Behaviour(EndpointEvent::Ready(rr::Event::Message {
                peer,
                connection_id,
                message:
                    rr::Message::Response {
                        request_id,
                        response,
                    },
            })) if !ready
                && peer == via.peer
                && link == Some(connection_id)
                && request == Some(request_id)
                && response == nonce =>
            {
                ready = true;
                swarm
                    .dial(destination.clone())
                    .map_err(|_| "circuit dial failed")?;
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } if ready && peer_id == route.remote_peer && endpoint.is_relayed() => {
                let valid = match endpoint {
                    ConnectedPoint::Dialer { address, .. } => {
                        !route.serving && address == destination
                    }
                    ConnectedPoint::Listener {
                        local_addr,
                        send_back_addr,
                    } => {
                        route.serving
                            && local_addr == via.circuit()
                            && send_back_addr == Multiaddr::empty().with(Protocol::P2p(peer_id))
                    }
                };
                if !valid {
                    return Err("unexpected relay route".into());
                }
                return Ok(connection_id);
            }
            SwarmEvent::Behaviour(EndpointEvent::Relay(_)) => {}
            SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::NewListenAddr { .. }
            | SwarmEvent::ExpiredListenAddr { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::Behaviour(_) => return Err("pinned relay setup failed".into()),
            _ => {}
        }
    }
}
