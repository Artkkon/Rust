//! Two live, authenticated QUIC participants. No directory, data RPC,
//! arbitrary destination, or persistent identity. Polls never initiate dials.
use super::super::{grant, path, Candidate};
use super::{exchange, Challenge, Error, Pair, Pin, Poll, Proof, Report, VALID};
use futures::StreamExt;
use libp2p::{
    allow_block_list::{AllowedPeers, Behaviour as Allow},
    connection_limits::{self, ConnectionLimits},
    identity::Keypair,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{dial_opts::DialOpts, ConnectionId, NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, SwarmBuilder,
};
use std::{ffi::OsString, io::Write, time::Duration};
use tokio::time::Instant;

#[derive(NetworkBehaviour)]
struct Server {
    allowed: Allow<AllowedPeers>,
    limits: connection_limits::Behaviour,
    exchange: super::Exchange,
}

struct Question {
    ask: Challenge,
    expires: Instant,
    answer: Option<Proof>,
}

struct Live {
    id: ConnectionId,
    source: Multiaddr,
    epoch: Option<super::Nonce>,
    last: Option<Instant>,
    ready: bool,
    question: Option<Question>,
}

struct Desk {
    broker: PeerId,
    peers: [PeerId; 2],
    live: [Option<Live>; 2],
    local: bool,
}

impl Desk {
    fn index(&self, peer: PeerId) -> Result<usize, Error> {
        self.peers
            .iter()
            .position(|p| *p == peer)
            .ok_or_else(|| "unexpected participant".into())
    }

    fn attach(&mut self, peer: PeerId, id: ConnectionId, addr: &Multiaddr) -> Result<(), Error> {
        let i = self.index(peer)?;
        let mut source = addr.clone();
        if source.iter().last() == Some(Protocol::P2p(peer)) {
            source.pop();
        }
        if self.live[i].is_some()
            || self.live[1 - i]
                .as_ref()
                .is_some_and(|p| p.source == source)
        {
            return Err("duplicate pair connection".into());
        }
        let [Protocol::Ip4(ip), Protocol::Udp(port), Protocol::QuicV1] =
            source.iter().collect::<Vec<_>>()[..]
        else {
            return Err("direct QUIC source required".into());
        };
        super::checked_pin(peer, std::net::SocketAddrV4::new(ip, port), self.local)?;
        self.live[i] = Some(Live {
            id,
            source,
            epoch: None,
            last: None,
            ready: false,
            question: None,
        });
        Ok(())
    }

    fn detach(&mut self, peer: PeerId, id: ConnectionId) {
        if let Ok(i) = self.index(peer) {
            if self.live[i].as_ref().is_some_and(|c| c.id == id) {
                self.live[i] = None;
                if let Some(other) = &mut self.live[1 - i] {
                    other.question = None;
                    other.ready = false;
                }
            }
        }
    }

    fn poll(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        request: Poll,
        now: Instant,
    ) -> Result<Report, Error> {
        let i = self.index(peer)?;
        let partner = self.peers[1 - i];
        let [left, right] = &mut self.live;
        let (mine, other) = if i == 0 { (left, right) } else { (right, left) };
        let here = mine
            .as_mut()
            .filter(|x| x.id == id)
            .ok_or("unregistered connection")?;
        if here.epoch.is_some_and(|epoch| epoch != request.ask.epoch)
            || here
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(300))
            || request.partner != grant::peer_key(partner)?.to_bytes()
        {
            return Err("invalid registration".into());
        }
        here.last = Some(now);
        here.ready = request.ready;
        let retry = here.ready
            && other.as_ref().is_some_and(|c| {
                c.ready
                    && c.last
                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(3))
            });
        here.epoch = Some(request.ask.epoch);
        let theirs = other
            .as_mut()
            .and_then(|c| c.question.as_mut())
            .filter(|q| now < q.expires);
        let mut ask = None;
        if let Some(q) = theirs {
            // A response racing question rotation or disconnect is obsolete.
            if let Some(answer) = request.answer.filter(|p| p.challenge == q.ask) {
                let pair = Pair {
                    broker: self.broker,
                    signer: peer,
                    recipient: partner,
                };
                if answer.epoch != request.ask.epoch
                    || pair.verify(&answer, self.local)?.addr != here.source
                {
                    return Err("contact differs from authenticated source".into());
                }
                q.answer = Some(answer);
            }
            if q.answer.is_none() {
                ask = Some(q.ask);
            }
        }
        let q = here.question.get_or_insert(Question {
            ask: request.ask,
            expires: now + VALID,
            answer: None,
        });
        if q.ask != request.ask {
            *q = Question {
                ask: request.ask,
                expires: now + VALID,
                answer: None,
            };
        }
        let answer = if now < q.expires {
            q.answer.take()
        } else {
            None
        };
        Ok(Report { retry, ask, answer })
    }
}

const USAGE: &str = "wan-meet auto|loopback|passive <first-pin> <second-pin> <45..300 seconds> [--listen <public-ipv4:port> (passive only)]";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Binding {
    Loopback,
    Auto,
    Passive,
    Public(std::net::SocketAddrV4),
}

impl Binding {
    fn parse(name: &std::ffi::OsStr, tail: &[OsString], me: PeerId) -> Result<Self, Error> {
        match (name.to_str(), tail) {
            (Some("loopback"), []) => Ok(Self::Loopback),
            (Some("auto"), []) => Ok(Self::Auto),
            (Some("passive"), []) => Ok(Self::Passive),
            (Some("passive"), [option, literal]) if option == "--listen" => {
                let text = literal.to_str().ok_or(USAGE)?;
                let socket: std::net::SocketAddrV4 = text.parse().map_err(|_| USAGE)?;
                if socket.to_string() != text {
                    return Err(USAGE.into());
                }
                super::checked_pin(me, socket, false)?;
                Ok(Self::Public(socket))
            }
            _ => Err(USAGE.into()),
        }
    }

    async fn addresses(self) -> Result<(Multiaddr, Multiaddr), Error> {
        // With an explicit public socket the listen and advertised addresses
        // must be identical. No wildcard, port forwarding or STUN override.
        if let Self::Public(socket) = self {
            let addr = path::quic_addr(socket);
            return Ok((addr.clone(), addr));
        }
        let socket = Candidate::reserve(0, self == Self::Loopback).await?;
        Ok((path::quic_addr(socket.bind), path::quic_addr(socket.public)))
    }
}

#[tokio::main(flavor = "current_thread")]
pub(crate) async fn run(args: Vec<OsString>) -> Result<(), Error> {
    let [mode, first, second, seconds, tail @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let key = Keypair::generate_ed25519();
    let binding = Binding::parse(mode, tail, key.public().to_peer_id())?;
    let local = binding == Binding::Loopback;
    let seconds = seconds
        .to_str()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|t| (45..=300).contains(t))
        .ok_or(USAGE)?;
    let a = Pin::parse(first.to_str().ok_or(USAGE)?, local)?;
    let b = Pin::parse(second.to_str().ok_or(USAGE)?, local)?;
    if a.peer == b.peer || a.addr == b.addr {
        return Err(USAGE.into());
    }
    let mut stop = crate::node_shutdown::Signals::install()?;
    let task = async {
        let (bind, public) = binding.addresses().await?;
        serve([a, b], key, binding, bind, public).await
    };
    tokio::select! {
        result=task=>result,
        _=tokio::time::sleep(Duration::from_secs(seconds))=>{
            println!("MEET EXPIRED");
            Ok(())
        },
        _=stop.wait()=>Err("pair meeting interrupted".into())
    }
}

pub(super) async fn serve(
    pins: [Pin; 2],
    key: Keypair,
    binding: Binding,
    listen: Multiaddr,
    public: Multiaddr,
) -> Result<(), Error> {
    if pins
        .iter()
        .any(|p| p.addr == public || p.addr == listen || p.peer == key.public().to_peer_id())
    {
        return Err("pair collision".into());
    }
    let mut desk = Desk {
        broker: key.public().to_peer_id(),
        peers: [pins[0].peer, pins[1].peer],
        live: [None, None],
        local: binding == Binding::Loopback,
    };
    let mut allowed = Allow::default();
    for p in desk.peers {
        allowed.allow_peer(p);
    }
    let active = binding == Binding::Auto;
    let limits = ConnectionLimits::default()
        .with_max_pending_incoming(Some(4))
        .with_max_pending_outgoing(Some(if active { 2 } else { 0 }))
        .with_max_established(Some(2))
        .with_max_established_per_peer(Some(1));
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic_config(|mut c| {
            c.handshake_timeout = Duration::from_secs(30);
            c
        })
        .with_behaviour(|_| Server {
            allowed,
            limits: connection_limits::Behaviour::new(limits),
            exchange: exchange(rr::ProtocolSupport::Inbound),
        })?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(14))
                .with_max_negotiating_inbound_streams(2)
        })
        .with_connection_timeout(Duration::from_secs(31))
        .build();
    let listener = swarm.listen_on(listen.clone())?;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if listener_id == listener && address == listen => {
                println!("MEET {}", public.clone().with(Protocol::P2p(desk.broker)));
                std::io::stdout().flush()?;
                if active {
                    // Only operator-supplied initial destinations can initiate a punch.
                    for pin in &pins {
                        swarm.dial(
                            DialOpts::peer_id(pin.peer)
                                .addresses(vec![pin.addr.clone()])
                                .override_role()
                                .allocate_new_port()
                                .build(),
                        )?;
                    }
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                if endpoint.is_relayed()
                    || desk
                        .attach(peer_id, connection_id, endpoint.get_remote_address())
                        .is_err()
                {
                    swarm.close_connection(connection_id);
                } else {
                    println!("MEET PARTICIPANT AUTHENTICATED");
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                ..
            } => {
                desk.detach(peer_id, connection_id);
                println!("MEET PARTICIPANT DISCONNECTED");
            }
            SwarmEvent::Behaviour(ServerEvent::Exchange(rr::Event::Message {
                peer,
                connection_id,
                message:
                    rr::Message::Request {
                        request, channel, ..
                    },
            })) => match desk.poll(peer, connection_id, request, Instant::now()) {
                Ok(reply) => {
                    let _ = swarm.behaviour_mut().exchange.send_response(channel, reply);
                }
                Err(_) => {
                    desk.detach(peer, connection_id);
                    swarm.close_connection(connection_id);
                }
            },
            SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } => {
                return Err("pair listener closed".into())
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Local;
    use super::*;
    use std::net::SocketAddrV4;

    #[tokio::test]
    async fn passive_helper_requires_an_explicit_literal_for_a_fixed_public_binding() {
        let me = Keypair::generate_ed25519().public().to_peer_id();
        let parse = |mode: &str, extra: &[&str]| {
            let args = extra.iter().map(OsString::from).collect::<Vec<_>>();
            Binding::parse(mode.as_ref(), &args, me)
        };
        assert_eq!(parse("auto", &[]).unwrap(), Binding::Auto);
        assert_eq!(parse("loopback", &[]).unwrap(), Binding::Loopback);
        assert_eq!(parse("passive", &[]).unwrap(), Binding::Passive);
        assert!(parse("passive", &["--listen"]).is_err());
        assert!(parse("passive", &["--listen", "1.1.1.1:4050", "extra"]).is_err());
        for mode in ["auto", "loopback", "unknown"] {
            assert!(parse(mode, &["--listen", "1.1.1.1:4050"]).is_err());
        }
        for bad in [
            "0.0.0.0:4000",
            "127.0.0.1:4000",
            "10.0.0.1:4000",
            "169.254.1.1:4000",
            "100.64.0.1:4000",
            "192.0.2.1:4000",
            "198.18.1.2:4000",
            "1.1.1.1:0",
            "1.1.1.1:80",
            "1.1.1.1:04050",
            "host:4050",
            "[::]:4050",
        ] {
            assert!(parse("passive", &["--listen", bad]).is_err());
        }
        // Pure address construction only. Never bind or contact this example.
        let fixed = parse("passive", &["--listen", "1.1.1.1:4050"]).unwrap();
        let (bind, public) = fixed.addresses().await.unwrap();
        assert_eq!(bind, public);
        assert_eq!(bind, path::quic_addr("1.1.1.1:4050".parse().unwrap()));
    }

    fn ask(ordinal: u8) -> Challenge {
        Challenge {
            epoch: [ordinal; 16],
            nonce: [ordinal + 10; 16],
        }
    }

    fn poll(partner: PeerId, n: u8, answer: Option<Proof>) -> Poll {
        Poll {
            partner: grant::peer_key(partner).unwrap().to_bytes(),
            ready: false,
            ask: ask(n),
            answer,
        }
    }

    #[test]
    fn retry_needs_fresh_readiness_from_both_current_connections() {
        let id = || Keypair::generate_ed25519().public().to_peer_id();
        let (a, b) = (id(), id());
        let mut desk = Desk {
            broker: id(),
            peers: [a, b],
            live: [None, None],
            local: true,
        };
        let ca = ConnectionId::new_unchecked(1);
        let cb = ConnectionId::new_unchecked(2);
        let addr = |port| path::quic_addr(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port));
        desk.attach(a, ca, &addr(4201)).unwrap();
        desk.attach(b, cb, &addr(4202)).unwrap();
        let now = Instant::now();
        let ready = |partner, epoch| Poll {
            ready: true,
            ..poll(partner, epoch, None)
        };
        assert!(!desk.poll(a, ca, ready(b, 1), now).unwrap().retry);
        assert!(!desk.poll(b, cb, poll(a, 2, None), now).unwrap().retry);
        // The first participant's earlier readiness has just expired.
        let later = now + Duration::from_secs(3);
        assert!(!desk.poll(b, cb, ready(a, 2), later).unwrap().retry);
        assert!(desk.poll(a, ca, ready(b, 1), later).unwrap().retry);
        desk.detach(b, cb);
        let next = ConnectionId::new_unchecked(3);
        desk.attach(b, next, &addr(4202)).unwrap();
        assert!(!desk.poll(b, next, ready(a, 2), later).unwrap().retry);
    }

    #[test]
    fn only_a_current_matching_connection_can_answer_for_its_observed_socket() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let (first, second) = (a.public().to_peer_id(), b.public().to_peer_id());
        let broker = Keypair::generate_ed25519().public().to_peer_id();
        let mut desk = Desk {
            broker,
            peers: [first, second],
            live: [None, None],
            local: true,
        };
        let now = Instant::now();
        let ca = ConnectionId::new_unchecked(1);
        let cb = ConnectionId::new_unchecked(2);
        let here: SocketAddrV4 = "127.0.0.1:4310".parse().unwrap();
        let there: SocketAddrV4 = "127.0.0.1:4311".parse().unwrap();
        let peer = Pair {
            broker,
            signer: second,
            recipient: first,
        };
        let signed = |endpoint| {
            peer.sign(
                &b,
                Local {
                    bind: endpoint,
                    public: endpoint,
                },
                [2; 16],
                ask(1),
            )
            .unwrap()
        };
        assert!(desk.attach(broker, ca, &path::quic_addr(here)).is_err());
        desk.attach(first, ca, &path::quic_addr(here)).unwrap();
        assert!(desk.attach(first, cb, &path::quic_addr(there)).is_err());
        assert!(desk.attach(second, cb, &path::quic_addr(here)).is_err());
        desk.attach(second, cb, &path::quic_addr(there)).unwrap();
        assert!(desk.poll(first, cb, poll(second, 1, None), now).is_err());
        assert!(desk.poll(first, ca, poll(broker, 1, None), now).is_err());
        assert!(desk
            .poll(first, ca, poll(second, 1, None), now)
            .unwrap()
            .answer
            .is_none());
        assert!(desk.poll(first, ca, poll(second, 1, None), now).is_err());
        assert!(desk
            .poll(second, cb, poll(first, 2, Some(signed(here))), now)
            .is_err());
        let later = now + Duration::from_secs(1);
        desk.poll(second, cb, poll(first, 2, Some(signed(there))), later)
            .unwrap();
        let proof = desk
            .poll(first, ca, poll(second, 1, None), later)
            .unwrap()
            .answer
            .unwrap();
        assert_eq!(
            peer.verify(&proof, true).unwrap().addr,
            path::quic_addr(there)
        );
        assert!(desk
            .poll(
                first,
                ca,
                poll(second, 1, None),
                later + Duration::from_secs(1)
            )
            .unwrap()
            .answer
            .is_none());
        let later = now + Duration::from_secs(3);
        desk.poll(second, cb, poll(first, 2, Some(signed(there))), later)
            .unwrap();
        desk.detach(second, cb);
        assert!(desk
            .poll(first, ca, poll(second, 1, None), later)
            .unwrap()
            .answer
            .is_none());
        assert!(desk.poll(second, cb, poll(first, 2, None), later).is_err());
        let new_id = ConnectionId::new_unchecked(3);
        desk.attach(second, new_id, &path::quic_addr(there))
            .unwrap();
        desk.detach(second, cb);
        let expired = later + VALID;
        assert!(desk
            .poll(second, new_id, poll(first, 2, Some(signed(there))), expired)
            .unwrap()
            .ask
            .is_none());
        assert!(desk
            .poll(first, ca, poll(second, 1, None), expired)
            .unwrap()
            .answer
            .is_none());
    }
}
