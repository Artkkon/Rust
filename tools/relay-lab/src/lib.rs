//! Shared outbound clients. The only direct TCP destination is the pinned relay.
use futures::StreamExt;
use libp2p::{
    allow_block_list,
    core::{upgrade, ConnectedPoint},
    identity::Keypair,
    multiaddr::Protocol,
    noise,
    request_response::{self as rr, ProtocolSupport},
    swarm::{DialError, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, Transport,
};
use std::{
    io::ErrorKind,
    sync::{Arc, OnceLock},
    time::Duration,
};

#[cfg(test)]
mod tests;

pub type Result<T> = std::result::Result<T, &'static str>;
pub type Allow = allow_block_list::Behaviour<allow_block_list::AllowedPeers>;

pub fn allow(a: PeerId, b: PeerId) -> Allow {
    let mut list = Allow::default();
    list.allow_peer(a);
    list.allow_peer(b);
    list
}

pub const PAYLOAD_BYTES: usize = 32;
type Challenge = [u8; PAYLOAD_BYTES];

// The libp2p derive generates unreachable event arms for Infallible guards.
// Scope the exception to generated code, never to the event loops.
#[allow(unreachable_code)]
mod behaviours {
    use crate::{Allow, Challenge};
    use libp2p::{relay, request_response, swarm::NetworkBehaviour};

    #[derive(NetworkBehaviour)]
    pub(super) struct Client {
        pub(super) allowed: Allow,
        pub(super) relay: relay::client::Behaviour,
        pub(super) echo: request_response::cbor::Behaviour<Challenge, Challenge>,
    }
}
use behaviours::{Client, ClientEvent};

pub fn supported_ip(ip: std::net::Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_link_local()
}

#[derive(Clone)]
pub struct Relay {
    addr: Multiaddr,
    peer: PeerId,
    scope: &'static str,
}

impl Relay {
    pub fn pinned(addr: Multiaddr) -> Result<Self> {
        let parts: Vec<_> = addr.iter().collect();
        let [Protocol::Ip4(ip), Protocol::Tcp(port), Protocol::P2p(peer)] = parts.as_slice() else {
            return Err("expected one pinned IPv4/TCP relay");
        };
        if *port == 0 || !supported_ip(*ip) {
            return Err("unsupported relay endpoint");
        }
        let scope = if ip.is_loopback() {
            "loopback"
        } else if ip.is_private() {
            "private"
        } else {
            "other"
        };
        let peer = *peer;
        Ok(Self { addr, peer, scope })
    }

    fn via(&self) -> Multiaddr {
        self.addr.clone().with(Protocol::P2pCircuit)
    }
}

pub enum Role {
    Send,
    Receive,
}

pub struct Endpoint {
    swarm: Swarm<Client>,
    relay: Relay,
    other: PeerId,
    // Observations only. Authentication and routing use the swarm events below.
    tcp_result: Arc<OnceLock<std::result::Result<(), ErrorKind>>>,
    last_verified: Option<&'static str>,
}

fn tcp_failure(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::ConnectionRefused => "refused",
        ErrorKind::TimedOut => "timeout",
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => "unreachable",
        ErrorKind::PermissionDenied => "denied",
        _ => "other_error",
    }
}

fn dial_failure(error: DialError) -> &'static str {
    match error {
        DialError::WrongPeerId { .. } => "peer pin mismatch",
        DialError::Denied { .. } => "peer rejected",
        _ => "connection failed",
    }
}

impl Endpoint {
    pub fn new(key: Keypair, relay: Relay, other: PeerId, role: Role) -> Result<Self> {
        let me = key.public().to_peer_id();
        if me == other || relay.peer == me || relay.peer == other {
            return Err("three distinct pins required");
        }
        let direction = match role {
            Role::Send => ProtocolSupport::Outbound,
            Role::Receive => ProtocolSupport::Inbound,
        };
        let echo = rr::cbor::Behaviour::with_codec(
            rr::cbor::codec::Codec::default()
                .set_request_size_maximum(128)
                .set_response_size_maximum(128),
            [(StreamProtocol::new("/dh/lab/relay-echo/1"), direction)],
            rr::Config::default()
                .with_request_timeout(Duration::from_secs(5))
                .with_max_concurrent_streams(1),
        );
        // Observe the actual TCP stream before Noise, without a second probe connection.
        let noise = noise::Config::new(&key).map_err(|_| "client Noise")?;
        let tcp_result = Arc::new(OnceLock::new());
        let failed = Arc::clone(&tcp_result);
        let connected = Arc::clone(&tcp_result);
        let tcp = tcp::tokio::Transport::new(tcp::Config::default())
            .map_err(move |err| {
                let _ = failed.set(Err(err.kind()));
                err
            })
            .map(move |socket, _| {
                let _ = connected.set(Ok(()));
                println!("CONNECTED transport=tcp");
                socket
            })
            .upgrade(upgrade::Version::V1Lazy)
            .authenticate(noise)
            .multiplex(yamux::Config::default());
        let swarm = SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_other_transport(|_| tcp)
            .map_err(|_| "client transport")?
            .with_relay_client(noise::Config::new, yamux::Config::default)
            .map_err(|_| "circuit transport")?
            .with_behaviour(|_, behaviour| Client {
                allowed: allow(relay.peer, other),
                relay: behaviour,
                echo,
            })
            .map_err(|_| "client behaviour")?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(15)))
            .build();
        Ok(Self {
            swarm,
            relay,
            other,
            tcp_result,
            last_verified: None,
        })
    }

    /// Safe to report after an attempt, including cancellation by an outer deadline.
    /// No addresses, pins or transport error strings are copied into this output.
    pub fn diagnostic(&self) -> String {
        let (tcp, initial) = match self.tcp_result.get() {
            Some(Ok(())) => ("connected", "tcp_connected"),
            Some(Err(kind)) => (tcp_failure(*kind), "pins_checked"),
            None => ("pending", "pins_checked"),
        };
        let last = self.last_verified.unwrap_or(initial);
        format!("scope={} tcp={tcp} last={last}", self.relay.scope)
    }

    pub async fn reserve(&mut self) -> Result<()> {
        let via = self.relay.via();
        let route = via.clone().with(Protocol::P2p(*self.swarm.local_peer_id()));
        let listener = self.swarm.listen_on(via).map_err(|_| "reservation start")?;
        let mut connected = false;
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished {
                    peer_id, endpoint, ..
                } if peer_id == self.relay.peer && !endpoint.is_relayed() => {
                    connected = true;
                    self.last_verified = Some("relay_verified");
                    println!("VERIFIED receiver_to_relay noise=verified");
                }
                SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } if connected && listener_id == listener && address == route => {
                    self.last_verified = Some("reserved");
                    println!("RESERVED route=p2p-circuit");
                    return Ok(());
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    return Err(dial_failure(error))
                }
                SwarmEvent::ListenerClosed { .. }
                | SwarmEvent::ListenerError { .. }
                | SwarmEvent::ConnectionClosed { .. } => return Err("reservation failed"),
                SwarmEvent::NewListenAddr { .. } | SwarmEvent::ConnectionEstablished { .. } => {
                    return Err("unexpected reservation path")
                }
                _ => {}
            }
        }
    }

    pub async fn send(&mut self) -> Result<()> {
        let route = self.relay.via().with(Protocol::P2p(self.other));
        let nonce: Challenge = rand::random();
        let mut request = None;
        let mut connected = false;
        self.swarm.dial(route.clone()).map_err(|_| "circuit dial")?;
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished {
                    peer_id, endpoint, ..
                } if peer_id == self.relay.peer && !endpoint.is_relayed() => {
                    connected = true;
                    self.last_verified = Some("relay_verified");
                    println!("VERIFIED sender_to_relay noise=verified");
                }
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } => {
                    if !connected
                        || peer_id != self.other
                        || request.is_some()
                        || !matches!(endpoint, ConnectedPoint::Dialer { address, .. } if address == route)
                    {
                        return Err("unexpected outbound path");
                    }
                    self.last_verified = Some("circuit_verified");
                    println!("VERIFIED sender_to_receiver route=p2p-circuit");
                    let id = self
                        .swarm
                        .behaviour_mut()
                        .echo
                        .send_request(&self.other, nonce);
                    request = Some((connection_id, id));
                }
                SwarmEvent::Behaviour(ClientEvent::Echo(rr::Event::Message {
                    peer,
                    connection_id,
                    message:
                        rr::Message::Response {
                            request_id,
                            response,
                        },
                })) => {
                    if peer != self.other
                        || request != Some((connection_id, request_id))
                        || response != nonce
                    {
                        return Err("unexpected echo");
                    }
                    return Ok(());
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    return Err(dial_failure(error))
                }
                SwarmEvent::Behaviour(ClientEvent::Echo(rr::Event::OutboundFailure { .. }))
                | SwarmEvent::ConnectionClosed { .. } => return Err("sender lost route"),
                _ => {}
            }
        }
    }

    // ResponseSent means flushed locally. Keep driving the existing circuit
    // briefly for the sender to read the response before the CLI exits.
    pub async fn drain(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(self.swarm.select_next_some().await,
                    SwarmEvent::ConnectionClosed { peer_id, .. } if peer_id == self.other)
                {
                    break;
                }
            }
        })
        .await;
    }

    pub async fn receive(&mut self) -> Result<()> {
        let mut inbound = None;
        let mut answering = None;
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } => {
                    if peer_id != self.other
                        || !endpoint.is_relayed()
                        || !endpoint.is_listener()
                        || inbound.is_some()
                    {
                        return Err("unexpected inbound path");
                    }
                    self.last_verified = Some("circuit_verified");
                    inbound = Some(connection_id);
                }
                SwarmEvent::Behaviour(ClientEvent::Echo(rr::Event::Message {
                    peer,
                    connection_id,
                    message:
                        rr::Message::Request {
                            request_id,
                            request,
                            channel,
                        },
                })) => {
                    if answering.is_some() || peer != self.other || Some(connection_id) != inbound {
                        return Err("unexpected challenge");
                    }
                    self.swarm
                        .behaviour_mut()
                        .echo
                        .send_response(channel, request)
                        .map_err(|_| "echo send")?;
                    answering = Some(request_id);
                }
                SwarmEvent::Behaviour(ClientEvent::Echo(rr::Event::ResponseSent {
                    peer,
                    connection_id,
                    request_id,
                })) if peer == self.other
                    && Some(connection_id) == inbound
                    && Some(request_id) == answering =>
                {
                    println!("ECHO_SENT route=p2p-circuit");
                    return Ok(());
                }
                SwarmEvent::Behaviour(ClientEvent::Echo(rr::Event::InboundFailure { .. }))
                | SwarmEvent::ListenerClosed { .. }
                | SwarmEvent::ListenerError { .. }
                | SwarmEvent::ExpiredListenAddr { .. }
                | SwarmEvent::ConnectionClosed { .. } => return Err("receiver lost route"),
                _ => {}
            }
        }
    }
}
