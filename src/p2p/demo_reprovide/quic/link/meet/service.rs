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
use std::{
    ffi::{OsStr, OsString},
    io::Write,
    net::SocketAddrV4,
    time::Duration,
};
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
    // A verified response belongs to its signer on this connection. The
    // other peer can rotate its challenge immediately after consuming it.
    proved_until: Option<Instant>,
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

    fn attach(&mut self, peer: PeerId, id: ConnectionId, addr: &Multiaddr) -> Result<usize, Error> {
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
            proved_until: None,
        });
        Ok(i)
    }

    fn detach(&mut self, peer: PeerId, id: ConnectionId) {
        if let Ok(i) = self.index(peer) {
            if self.live[i].as_ref().is_some_and(|c| c.id == id) {
                self.live[i] = None;
                if let Some(other) = &mut self.live[1 - i] {
                    other.question = None;
                    other.proved_until = None;
                    other.ready = false;
                }
            }
        }
    }

    fn paired(&self, now: Instant) -> bool {
        self.live.iter().all(|slot| {
            slot.as_ref()
                .and_then(|c| c.proved_until)
                .is_some_and(|expires| now < expires)
        })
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
                here.proved_until = Some(q.expires);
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

const USAGE: &str = "wan-meet auto|loopback|passive <first-pin> <second-pin> <45..300 seconds> [--listen <public-ipv4:port> | --bind <private-ipv4:port> --advertise <public-ipv4:port>] [--require-pair] (addresses for passive only, require-pair for passive or loopback) or wan-meet auto|loopback <first-pin> <second-pin> <45..300 seconds> --next <first-peer-next-pin>";

fn literal(value: &OsStr) -> Result<SocketAddrV4, Error> {
    let text = value.to_str().ok_or(USAGE)?;
    let socket: SocketAddrV4 = text.parse().map_err(|_| USAGE)?;
    if socket.port() < 1024 || socket.to_string() != text {
        return Err(USAGE.into());
    }
    Ok(socket)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Binding {
    Loopback,
    Auto,
    Passive,
    Public(SocketAddrV4),
    Forwarded {
        bind: SocketAddrV4,
        advertised: SocketAddrV4,
    },
}

impl Binding {
    fn options(name: &OsStr, tail: &[OsString], me: PeerId) -> Result<(Self, bool), Error> {
        let (addresses, require_pair) = match tail {
            [args @ .., flag] if flag == "--require-pair" => (args, true),
            _ => (tail, false),
        };
        let binding = Self::parse(name, addresses, me)?;
        if binding == Self::Auto && require_pair {
            return Err(USAGE.into());
        }
        Ok((binding, require_pair))
    }

    fn parse(name: &OsStr, tail: &[OsString], me: PeerId) -> Result<Self, Error> {
        match (name.to_str(), tail) {
            (Some("loopback"), []) => Ok(Self::Loopback),
            (Some("auto"), []) => Ok(Self::Auto),
            (Some("passive"), []) => Ok(Self::Passive),
            (Some("passive"), [option, address]) if option == "--listen" => {
                let socket = literal(address)?;
                super::checked_pin(me, socket, false)?;
                Ok(Self::Public(socket))
            }
            (Some("passive"), [first, inside, second, outside])
                if first == "--bind" && second == "--advertise" =>
            {
                let bind = literal(inside)?;
                if !bind.ip().is_private() {
                    return Err(USAGE.into());
                }
                let advertised = literal(outside)?;
                super::checked_pin(me, advertised, false)?;
                Ok(Self::Forwarded { bind, advertised })
            }
            _ => Err(USAGE.into()),
        }
    }

    async fn addresses(self) -> Result<(Multiaddr, Multiaddr), Error> {
        // A mapping supplied by the operator is never a dial target for
        // this process. Do not query STUN or fall back to another port.
        if let Self::Forwarded { bind, advertised } = self {
            return Ok((path::quic_addr(bind), path::quic_addr(advertised)));
        }
        if let Self::Public(socket) = self {
            let addr = path::quic_addr(socket);
            return Ok((addr.clone(), addr));
        }
        let socket = Candidate::reserve(0, self == Self::Loopback).await?;
        Ok((path::quic_addr(socket.bind), path::quic_addr(socket.public)))
    }
}

// Per-run evidence only. Reconnecting the same peer cannot fill the
// other slot. Proofs must overlap before we latch the successful meeting.
#[derive(Default)]
struct Admission {
    seen: [bool; 2],
    paired: bool,
    prepared: Option<Prepared>,
}

// Only the startup command can supply a second destination. An overlapping
// pair must still be fresh at disconnect. Retain the stationary connection
// and both epochs, never any proofs across the change.
struct Prepared {
    next: Pin,
    switched: Option<(ConnectionId, [super::Nonce; 2])>,
    verified: bool,
}

impl Prepared {
    fn new(a: &Pin, b: &Pin, next: Pin) -> Result<Self, Error> {
        if !a.next_port(&next) || next.addr == b.addr {
            return Err("invalid prepared contact".into());
        }
        Ok(Self {
            next,
            switched: None,
            verified: false,
        })
    }

    fn switch(
        &mut self,
        desk: &Desk,
        peer: PeerId,
        id: ConnectionId,
        now: Instant,
    ) -> Option<&Pin> {
        let [Some(a), Some(b)] = &desk.live else {
            return None;
        };
        if self.switched.is_some() || peer != self.next.peer || a.id != id || !desk.paired(now) {
            return None;
        }
        self.switched = Some((b.id, [a.epoch?, b.epoch?]));
        Some(&self.next)
    }

    fn accepts(&self, pins: &[Pin; 2], peer: PeerId, addr: &Multiaddr) -> bool {
        if self.switched.is_some() {
            self.next.matches(peer, addr)
        } else {
            pins.iter().any(|pin| pin.matches(peer, addr))
        }
    }

    fn permits(&self, i: usize, id: ConnectionId, epoch: super::Nonce) -> bool {
        self.switched
            .is_none_or(|(stationary, epochs)| epochs[i] == epoch && (i == 0 || id == stationary))
    }
}

impl Admission {
    fn observe(&mut self, desk: &Desk, now: Instant) {
        if !desk.paired(now) {
            return;
        }
        if !self.paired {
            self.paired = true;
            println!("MEET PAIR PROOFS VERIFIED");
        }
        if let Some(plan) = &mut self.prepared {
            if plan.switched.is_some() && !plan.verified {
                plan.verified = true;
                println!("MEET PREPARED PAIR VERIFIED");
            }
        }
    }

    fn expired(&self, require_pair: bool) -> Result<(), Error> {
        let count = self.seen.iter().filter(|&&seen| seen).count();
        println!("MEET DISTINCT PARTICIPANTS {count}/2");
        println!("MEET EXPIRED");
        if self.prepared.as_ref().is_some_and(|p| !p.verified) {
            return Err("prepared pair not confirmed".into());
        }
        if require_pair && !self.paired {
            return Err("meeting expired without overlapping pair proofs".into());
        }
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
pub(crate) async fn run(args: Vec<OsString>) -> Result<(), Error> {
    let [mode, first, second, seconds, tail @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let key = Keypair::generate_ed25519();
    let (tail, next) = match tail {
        [flag, next] if flag == "--next" && matches!(mode.to_str(), Some("auto" | "loopback")) => {
            (&tail[..0], Some(next))
        }
        _ => (tail, None),
    };
    let (binding, require_pair) = Binding::options(mode, tail, key.public().to_peer_id())?;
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
    let mut admission = Admission::default();
    if let Some(next) = next {
        let next = Pin::parse(next.to_str().ok_or(USAGE)?, local)?;
        admission.prepared = Some(Prepared::new(&a, &b, next)?);
    }
    let task = async {
        let (bind, public) = binding.addresses().await?;
        serve_observed([a, b], key, binding, bind, public, &mut admission).await
    };
    let expired = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(seconds), task) => result,
        _ = stop.wait() => return Err("pair meeting interrupted".into()),
    };
    match expired {
        Ok(result) => result,
        Err(_) => admission.expired(require_pair),
    }
}

#[cfg(test)]
pub(super) async fn serve(
    pins: [Pin; 2],
    key: Keypair,
    binding: Binding,
    listen: Multiaddr,
    public: Multiaddr,
) -> Result<(), Error> {
    serve_observed(
        pins,
        key,
        binding,
        listen,
        public,
        &mut Admission::default(),
    )
    .await
}

fn punch(pin: &Pin) -> DialOpts {
    DialOpts::peer_id(pin.peer)
        .addresses(vec![pin.addr.clone()])
        .override_role()
        .allocate_new_port()
        .build()
}

async fn serve_observed(
    pins: [Pin; 2],
    key: Keypair,
    binding: Binding,
    listen: Multiaddr,
    public: Multiaddr,
    admission: &mut Admission,
) -> Result<(), Error> {
    if pins
        .iter()
        .chain(admission.prepared.iter().map(|plan| &plan.next))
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
        .with_max_pending_outgoing(Some(if active {
            2
        } else {
            u32::from(admission.prepared.is_some())
        }))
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
                if active
                    && admission
                        .prepared
                        .as_ref()
                        .is_none_or(|p| p.switched.is_none())
                {
                    // Only operator-supplied initial destinations can initiate a punch.
                    for pin in &pins {
                        swarm.dial(punch(pin))?;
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
                    || admission
                        .prepared
                        .as_ref()
                        .is_some_and(|p| !p.accepts(&pins, peer_id, endpoint.get_remote_address()))
                {
                    swarm.close_connection(connection_id);
                    continue;
                }
                match desk.attach(peer_id, connection_id, endpoint.get_remote_address()) {
                    Ok(index) => {
                        admission.seen[index] = true;
                        println!("MEET PARTICIPANT AUTHENTICATED");
                    }
                    Err(_) => {
                        swarm.close_connection(connection_id);
                    }
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                ..
            } => {
                let retry = admission
                    .prepared
                    .as_mut()
                    .and_then(|p| p.switch(&desk, peer_id, connection_id, Instant::now()));
                desk.detach(peer_id, connection_id);
                println!("MEET PARTICIPANT DISCONNECTED");
                if let Some(next) = retry {
                    swarm.dial(punch(next))?;
                    println!("MEET PREPARED CONTACT ATTEMPT");
                }
            }
            SwarmEvent::Behaviour(ServerEvent::Exchange(rr::Event::Message {
                peer,
                connection_id,
                message:
                    rr::Message::Request {
                        request, channel, ..
                    },
            })) => {
                if let Some(plan) = &admission.prepared {
                    if !plan.permits(desk.index(peer)?, connection_id, request.ask.epoch) {
                        desk.detach(peer, connection_id);
                        swarm.close_connection(connection_id);
                        continue;
                    }
                }
                match desk.poll(peer, connection_id, request, Instant::now()) {
                    Ok(reply) => {
                        admission.observe(&desk, Instant::now());
                        let _ = swarm.behaviour_mut().exchange.send_response(channel, reply);
                    }
                    Err(_) => {
                        desk.detach(peer, connection_id);
                        swarm.close_connection(connection_id);
                    }
                }
            }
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

    #[tokio::test]
    async fn forwarded_binding_is_explicit_passive_and_never_relaxes_peer_pins() {
        let me = Keypair::generate_ed25519().public().to_peer_id();
        let parse = |mode: &str, extra: &[&str]| {
            let args = extra.iter().map(OsString::from).collect::<Vec<_>>();
            Binding::options(mode.as_ref(), &args, me)
        };
        // Parse and derive addresses only, no DNS, bind or dial.
        let public = "1.1.1.1:45000";
        let private = "192.168.10.8:4050";
        let flags = ["--bind", private, "--advertise", public, "--require-pair"];
        let (forwarded, strict) = parse("passive", &flags).unwrap();
        assert!(strict);
        let (listen, advertised) = forwarded.addresses().await.unwrap();
        assert_eq!(listen, path::quic_addr(private.parse().unwrap()));
        assert_eq!(advertised, path::quic_addr(public.parse().unwrap()));
        assert!(Pin::parse(&listen.with(Protocol::P2p(me)).to_string(), false).is_err());
        assert_eq!(parse("passive", &flags[..4]).unwrap(), (forwarded, false));
        assert_eq!(
            parse("loopback", &["--require-pair"]).unwrap(),
            (Binding::Loopback, true)
        );
        assert_eq!(
            parse("passive", &["--require-pair"]).unwrap(),
            (Binding::Passive, true)
        );
        assert!(!parse("passive", &["--listen", public]).unwrap().1);
        assert!(parse("auto", &["--require-pair"]).is_err());
        for mode in ["loopback", "auto"] {
            assert!(parse(mode, &flags[..4]).is_err());
        }
        for args in [
            &flags[..2],
            &flags[2..4],
            &["--listen", private, "--advertise", public],
            &["--advertise", public, "--bind", private],
            &[
                "--bind",
                private,
                "--advertise",
                public,
                "--require-pair",
                "--require-pair",
            ],
        ] {
            assert!(parse("passive", args).is_err());
        }
        for invalid in [
            "0.0.0.0:4000",
            "127.0.0.1:4000",
            "169.254.1.1:4000",
            "100.64.0.1:4000",
            "224.0.0.1:4000",
            "192.0.2.1:4000",
            "host:4000",
            "[::1]:4000",
            "10.0.0.1:1023",
            "10.0.0.1:04050",
            "1.1.1.1:80",
            "1.1.1.1:045000",
        ] {
            assert!(parse("passive", &["--bind", invalid, "--advertise", public]).is_err());
            assert!(parse("passive", &["--bind", private, "--advertise", invalid]).is_err());
        }
        assert!(parse("passive", &["--bind", public, "--advertise", public]).is_err());
        assert!(parse("passive", &["--bind", private, "--advertise", private]).is_err());
    }

    #[test]
    fn prepared_attempt_requires_live_pair_and_is_consumed_once() {
        let peer = || Keypair::generate_ed25519().public().to_peer_id();
        let (a, b) = (peer(), peer());
        let pin = |peer, port| Pin {
            peer,
            addr: path::quic_addr(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port)),
        };
        let pins = [pin(a, 4310), pin(b, 4311)];
        let next = pin(a, 4312);
        for bad in [pins[0].clone(), pin(a, 4311), pin(b, 4312)] {
            assert!(Prepared::new(&pins[0], &pins[1], bad).is_err());
        }
        let mut plan = Prepared::new(&pins[0], &pins[1], next.clone()).unwrap();
        let ca = ConnectionId::new_unchecked(1);
        let cb = ConnectionId::new_unchecked(2);
        let other = ConnectionId::new_unchecked(3);
        let mut desk = Desk {
            broker: peer(),
            peers: [a, b],
            live: [None, None],
            local: true,
        };
        let now = Instant::now();
        let expires = now + VALID;
        assert!(plan.accepts(&pins, a, &pins[0].addr));
        assert!(!plan.accepts(&pins, a, &next.addr));
        desk.attach(a, ca, &pins[0].addr).unwrap();
        desk.live[0].as_mut().unwrap().epoch = Some([1; 16]);
        desk.live[0].as_mut().unwrap().proved_until = Some(expires);
        assert!(plan.switch(&desk, a, ca, now).is_none());
        desk.attach(b, cb, &pins[1].addr).unwrap();
        desk.live[1].as_mut().unwrap().epoch = Some([2; 16]);
        assert!(plan.switch(&desk, a, ca, now).is_none());
        desk.live[1].as_mut().unwrap().proved_until = Some(expires);
        assert!(plan.switch(&desk, a, ca, expires).is_none());
        assert!(plan.switch(&desk, b, cb, now).is_none());
        assert!(plan.switch(&desk, a, other, now).is_none());
        assert!(plan.switch(&desk, a, ca, now) == Some(&next));
        assert!(plan.switch(&desk, a, ca, now).is_none());
        assert!(plan.accepts(&pins, a, &next.addr));
        assert!(!plan.accepts(&pins, a, &pins[0].addr));
        assert!(!plan.accepts(&pins, b, &pins[1].addr));
        assert!(plan.permits(0, other, [1; 16]));
        assert!(!plan.permits(0, other, [3; 16]));
        assert!(plan.permits(1, cb, [2; 16]));
        assert!(!plan.permits(1, other, [2; 16]));
        desk.detach(a, ca);
        let mut admission = Admission {
            prepared: Some(plan),
            paired: true,
            seen: [true, true],
        };
        admission.observe(&desk, now);
        assert!(admission.expired(false).is_err());
    }

    #[test]
    fn admission_needs_overlapping_proofs_on_the_same_two_live_connections() {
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
        let mut evidence = Admission::default();
        assert!(evidence.expired(false).is_ok());
        assert!(evidence.expired(true).is_err());
        let ca = ConnectionId::new_unchecked(1);
        let cb = ConnectionId::new_unchecked(2);
        let here: SocketAddrV4 = "127.0.0.1:4310".parse().unwrap();
        let there: SocketAddrV4 = "127.0.0.1:4311".parse().unwrap();
        let old = ConnectionId::new_unchecked(3);
        evidence.seen[desk.attach(first, old, &path::quic_addr(here)).unwrap()] = true;
        desk.detach(first, old);
        evidence.seen[desk.attach(first, ca, &path::quic_addr(here)).unwrap()] = true;
        assert_eq!(evidence.seen, [true, false]);
        assert!(evidence.expired(true).is_err());
        evidence.seen[desk.attach(second, cb, &path::quic_addr(there)).unwrap()] = true;
        assert!(evidence.expired(true).is_err());

        let now = Instant::now();
        let sign = |key: &Keypair, recipient, bind, n, other| {
            Pair {
                broker,
                signer: key.public().to_peer_id(),
                recipient,
            }
            .sign(key, Local { bind, public: bind }, [n; 16], ask(other))
            .unwrap()
        };
        desk.poll(first, ca, poll(second, 1, None), now).unwrap();
        let answer = sign(&b, first, there, 2, 1);
        desk.poll(second, cb, poll(first, 2, Some(answer)), now)
            .unwrap();
        evidence.observe(&desk, now);
        assert!(evidence.expired(true).is_err());
        let later = now + Duration::from_secs(1);
        let report = desk.poll(first, ca, poll(second, 1, None), later).unwrap();
        assert!(report.answer.is_some());
        // A consumes B's reply and rotates its nonce before its own answer
        // reaches the desk. Both proofs are still within the original TTL.
        let answer = sign(&a, second, here, 1, 2);
        let mut rotated = poll(second, 1, Some(answer));
        rotated.ask.nonce = [99; 16];
        let later = later + Duration::from_secs(1);
        desk.poll(first, ca, rotated, later).unwrap();
        evidence.observe(&desk, later);
        assert!(evidence.expired(true).is_ok());
        assert!(!desk.paired(now + VALID));
        desk.detach(first, ca);
        desk.attach(first, old, &path::quic_addr(here)).unwrap();
        assert!(!desk.paired(later));
        assert!(desk.live[1].as_ref().unwrap().proved_until.is_none());
        // The helper reports historical success, not current reachability.
        assert!(evidence.expired(true).is_ok());
    }

    #[tokio::test]
    async fn two_clients_verify_the_pair_through_a_distinct_loopback_port() {
        use super::super::super::{probe::exercise, Approval, Mode};

        // Only these two local clients can use this in-process UDP fixture.
        // Each has a separate translated source socket at the helper. The
        // advertised socket never accepts a connection on behalf of the helper.
        let reserve = || Candidate::reserve(0, true);
        let inside = reserve().await.unwrap();
        let outside = reserve().await.unwrap();
        let left = reserve().await.unwrap();
        let right = reserve().await.unwrap();
        let map_a = reserve().await.unwrap();
        let map_b = reserve().await.unwrap();
        let here = Local {
            bind: left.bind,
            public: map_a.bind,
        };
        let there = Local {
            bind: right.bind,
            public: map_b.bind,
        };
        let listener = inside.bind;
        // Inject local addresses below the CLI policy. No other interface
        // is used, and production --bind still rejects loopback.
        let (listen, advertised) = Binding::Forwarded {
            bind: listener,
            advertised: outside.bind,
        }
        .addresses()
        .await
        .unwrap();
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let helper = Keypair::generate_ed25519();
        let pa = super::super::checked_pin(a.public().to_peer_id(), here.public, true).unwrap();
        let pb = super::super::checked_pin(b.public().to_peer_id(), there.public, true).unwrap();
        let via = Pin {
            peer: helper.public().to_peer_id(),
            addr: advertised.clone(),
        };
        let approval = |direct| Approval {
            direct,
            via: Some(via.clone()),
            standby: None,
        };
        let (to_a, to_b) = (approval(pa.clone()), approval(pb.clone()));
        let mut admission = Admission::default();
        drop((inside, left, right));
        let forward = async {
            let (mut front, mut back_a, mut back_b) = ([0; 2048], [0; 2048], [0; 2048]);
            loop {
                tokio::select! {
                    packet = outside.socket.recv_from(&mut front) => {
                        let (n, src) = packet.unwrap();
                        let mapped = if src == here.bind.into() { &map_a }
                            else if src == there.bind.into() { &map_b }
                            else { continue };
                        mapped.socket.send_to(&front[..n], listener).await.unwrap();
                    }
                    packet = map_a.socket.recv_from(&mut back_a) => {
                        let (n, src) = packet.unwrap();
                        if src == listener.into() {
                            outside.socket.send_to(&back_a[..n], here.bind).await.unwrap();
                        }
                    }
                    packet = map_b.socket.recv_from(&mut back_b) => {
                        let (n, src) = packet.unwrap();
                        if src == listener.into() {
                            outside.socket.send_to(&back_b[..n], there.bind).await.unwrap();
                        }
                    }
                }
            }
        };
        let clients = async {
            tokio::try_join!(
                exercise(&a, here, to_b, Mode::Probe),
                exercise(&b, there, to_a, Mode::Probe),
            )
        };
        tokio::select! {
            _ = serve_observed([pa, pb], helper, Binding::Loopback, listen, advertised, &mut admission)
                => panic!("helper ended early"),
            _ = forward => panic!("local mapping stopped"),
            result = clients => assert!(result.is_ok(), "both clients must verify the pair"),
            _ = tokio::time::sleep(Duration::from_secs(20)) => panic!("two replies required"),
        }
        assert_eq!(admission.seen, [true; 2]);
        assert!(admission.expired(true).is_ok());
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
