//! An opt-in, single port change on a live diagnostic pair. There is no
//! address field on the wire. The offer is scoped to the approved peer and
//! IPv4, and is consumed on the original authenticated connection only.
use super::{
    control_line, path, probe, quic_addr, read_contact, Approval, Candidate, Error, Local, Nonce,
    Pin, Scope, DEADLINE, MAX_CONTACT,
};
use futures::StreamExt;
use libp2p::{
    connection_limits::{self, ConnectionLimits},
    identity::Keypair,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        ConnectionId, NetworkBehaviour, SwarmEvent,
    },
    PeerId, StreamProtocol, Swarm,
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    io::{Read, Write},
    net::SocketAddrV4,
    path::PathBuf,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout, timeout_at, Instant};

const GRANT: Duration = Duration::from_secs(18);
// v1 could report completion on a local flush alone. Never negotiate it
// for a run that promises a receipt from the remote peer.
const PROTOCOL: StreamProtocol = StreamProtocol::new("/decentral-host/wan-live-port/2.0.0");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Step {
    Hello,
    Initial,
    Offer,
    Open,
    Probe,
    Verify,
    Overlap,
    Commit,
    After,
    Finish,
    AckNew,
    Stay,
    ConfirmOld,
    AckOld,
}
use Step::*;

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Switched,
    OriginalVerified,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    step: Step,
    port: Option<u16>,
    epoch: Nonce,
    nonce: Nonce,
    previous: Option<Nonce>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    epoch: Nonce,
    echo: Nonce,
    challenge: Nonce,
}

// The next request must echo the previous response's fresh challenge, even
// when crossing between sockets. Each approval has fresh random epochs.
struct Session {
    epoch: Nonce,
    peer_epoch: Option<Nonce>,
    previous: Option<Nonce>,
}
impl Session {
    fn new() -> Self {
        Self {
            epoch: rand::random(),
            peer_epoch: None,
            previous: None,
        }
    }

    fn request(&self, step: Step, port: Option<u16>) -> Request {
        Request {
            step,
            port,
            epoch: self.epoch,
            nonce: rand::random(),
            previous: self.previous,
        }
    }

    fn record(&mut self, peer_epoch: Nonce, next: Nonce) -> Result<(), Error> {
        if self.peer_epoch.is_some_and(|known| known != peer_epoch) {
            return Err("live session changed".into());
        }
        self.peer_epoch = Some(peer_epoch);
        self.previous = Some(next);
        Ok(())
    }

    fn answer(&mut self, req: Request, step: Step) -> Result<Reply, Error> {
        if req.step != step
            || (step == Offer) != req.port.is_some()
            || req.previous != self.previous
            || (step == Hello) != self.previous.is_none()
        {
            return Err("unexpected live challenge".into());
        }
        let challenge = rand::random();
        self.record(req.epoch, challenge)?;
        Ok(Reply {
            epoch: self.epoch,
            echo: req.nonce,
            challenge,
        })
    }

    fn receive(&mut self, req: Request, reply: Reply) -> Result<(), Error> {
        if reply.echo != req.nonce || req.previous != self.previous {
            return Err("mismatched live response".into());
        }
        self.record(reply.epoch, reply.challenge)
    }
}

fn next_pin(original: &Pin, port: u16, here: Local) -> Result<Pin, Error> {
    let Some(Protocol::Ip4(ip)) = original.addr.iter().next() else {
        return Err("missing original IPv4".into());
    };
    let addr = quic_addr(SocketAddrV4::new(ip, port));
    let next = Pin {
        peer: original.peer,
        addr,
    };
    if port < 1024
        || !original.next_port(&next)
        || next.addr == quic_addr(here.bind)
        || next.addr == quic_addr(here.public)
    {
        return Err("invalid live port".into());
    }
    Ok(next)
}

fn consume_port(next: &mut Option<Pin>, expires: Instant, now: Instant) -> Result<Pin, Error> {
    let pin = next.take().ok_or("missing live approval")?;
    if now >= expires {
        return Err("expired live port".into());
    }
    Ok(pin)
}

// Optional second condition on the original stdin approval. There is only
// one reader. A checkpoint waits for a new read, even during a periodic poll.
struct FileChecks(Option<mpsc::Sender<oneshot::Sender<()>>>);

impl FileChecks {
    async fn check(&self) -> Result<(), Error> {
        if let Some(checks) = &self.0 {
            let (send, receive) = oneshot::channel();
            checks
                .send(send)
                .await
                .map_err(|_| "contact watcher closed")?;
            receive.await?;
        }
        Ok(())
    }
}

// Use the node's bounded regular-file reader, scope and file identity.
// The file can only withdraw permission. Never dial an address learned here.
async fn watch_contact(
    file: Option<PathBuf>,
    approved: &Approval,
    local: bool,
    mut checks: mpsc::Receiver<oneshot::Sender<()>>,
) {
    let Some(file) = file else {
        return std::future::pending().await;
    };
    let scope = if local { Scope::Loopback } else { Scope::Wan };
    let peer = approved.direct.peer;
    let mut original = None;
    loop {
        let notify = tokio::select! {
            biased;
            msg = checks.recv() => match msg {
                Some(reply) => Some(reply),
                None => return,
            },
            _ = sleep(Duration::from_millis(200)) => None,
        };
        let path = file.clone();
        let read = tokio::task::spawn_blocking(move || read_contact(&path, peer, scope, None));
        let Ok(Ok(Some((current, identity)))) = timeout(Duration::from_secs(3), read).await else {
            return;
        };
        if current != *approved || original.as_ref().is_some_and(|id| id != &identity) {
            return;
        }
        original = Some(identity);
        if let Some(reply) = notify {
            if reply.send(()).is_err() {
                return;
            }
        }
    }
}

#[derive(NetworkBehaviour)]
struct Control {
    limits: connection_limits::Behaviour,
    exchange: rr::cbor::Behaviour<Request, Reply>,
}

struct Wire {
    swarm: Swarm<path::Endpoint<Control>>,
    peer: PeerId,
}

enum Event {
    Message(ConnectionId, rr::Message<Request, Reply>),
    Sent(ConnectionId, rr::InboundRequestId),
    Closed(ConnectionId),
}

impl Wire {
    async fn listen(key: &Keypair, here: Local, peer: &Pin, moving: bool) -> Result<Self, Error> {
        let limits = ConnectionLimits::default()
            .with_max_pending_incoming(Some(2))
            .with_max_pending_outgoing(Some(1))
            .with_max_established_per_peer(Some(if moving { 1 } else { 2 }))
            .with_max_established(Some(if moving { 1 } else { 2 }));
        let support = if moving {
            rr::ProtocolSupport::Outbound
        } else {
            rr::ProtocolSupport::Inbound
        };
        let control = Control {
            limits: connection_limits::Behaviour::new(limits),
            exchange: rr::cbor::Behaviour::with_codec(
                rr::cbor::codec::Codec::default()
                    .set_request_size_maximum(256)
                    .set_response_size_maximum(192),
                [(PROTOCOL, support)],
                rr::Config::default()
                    .with_request_timeout(DEADLINE)
                    .with_max_concurrent_streams(2),
            ),
        };
        let route = super::super::Route {
            listen: quic_addr(here.bind),
            remote: peer.addr.clone(),
            local_peer: key.public().to_peer_id(),
            remote_peer: peer.peer,
            serving: false,
            via: None,
            #[cfg(test)]
            disconnect_before_ack: false,
        };
        let mut swarm = path::build(key, &route, control, path::Channel::Control)?;
        let listener = swarm.listen_on(route.listen.clone())?;
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr {
                    listener_id,
                    address,
                } if listener_id == listener && address == route.listen => {
                    return Ok(Self {
                        swarm,
                        peer: peer.peer,
                    })
                }
                SwarmEvent::ListenerError { .. }
                | SwarmEvent::ListenerClosed { .. }
                | SwarmEvent::ConnectionEstablished { .. } => {
                    return Err("live listener unavailable".into())
                }
                _ => {}
            }
        }
    }

    // None is reserved for the transport's typed handshake timeout on this
    // exact dial. An identity, protocol or listener error ends the exercise.
    async fn connect(&mut self, pin: &Pin, moving: bool) -> Result<Option<ConnectionId>, Error> {
        let dial = DialOpts::peer_id(self.peer)
            .condition(PeerCondition::Always)
            .addresses(vec![pin.addr.clone()]);
        let dial = if moving {
            dial.build()
        } else {
            dial.override_role().allocate_new_port().build()
        };
        let expected = dial.connection_id();
        self.swarm.dial(dial).map_err(|_| "live dial failed")?;
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } if connection_id == expected
                    && !endpoint.is_relayed()
                    && pin.matches(peer_id, endpoint.get_remote_address()) =>
                {
                    return Ok(Some(connection_id))
                }
                SwarmEvent::OutgoingConnectionError {
                    connection_id,
                    error,
                    ..
                } if connection_id == expected && path::helper_timed_out(pin, &error) => {
                    return Ok(None)
                }
                SwarmEvent::Behaviour(path::EndpointEvent::Rpc(ControlEvent::Exchange(
                    rr::Event::ResponseSent { .. },
                ))) => {}
                SwarmEvent::ConnectionEstablished { .. } => {
                    return Err("unexpected live endpoint".into())
                }
                SwarmEvent::ConnectionClosed { .. } => return Err("live connection closed".into()),
                SwarmEvent::OutgoingConnectionError { .. } => {
                    return Err("live handshake failed".into())
                }
                SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } => {
                    return Err("live listener closed".into())
                }
                SwarmEvent::Behaviour(_) => return Err("unexpected live control event".into()),
                _ => {}
            }
        }
    }

    async fn event(&mut self) -> Result<Event, Error> {
        loop {
            match self.swarm.select_next_some().await {
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    return Ok(Event::Closed(connection_id))
                }
                SwarmEvent::Behaviour(path::EndpointEvent::Rpc(ControlEvent::Exchange(
                    rr::Event::Message {
                        peer,
                        connection_id,
                        message,
                    },
                ))) if peer == self.peer => return Ok(Event::Message(connection_id, message)),
                SwarmEvent::Behaviour(path::EndpointEvent::Rpc(ControlEvent::Exchange(
                    rr::Event::ResponseSent {
                        peer,
                        connection_id,
                        request_id,
                    },
                ))) if peer == self.peer => return Ok(Event::Sent(connection_id, request_id)),
                SwarmEvent::ConnectionEstablished { .. }
                | SwarmEvent::OutgoingConnectionError { .. }
                | SwarmEvent::ListenerError { .. }
                | SwarmEvent::ListenerClosed { .. }
                | SwarmEvent::Behaviour(_) => return Err("unexpected live event".into()),
                _ => {}
            }
        }
    }

    // One mover swarm per socket. Peer-level request dispatch cannot choose
    // the other connection. The follower responds on the exact inbound stream.
    async fn ask(
        &mut self,
        id: ConnectionId,
        session: &mut Session,
        step: Step,
        port: Option<u16>,
    ) -> Result<(), Error> {
        let req = session.request(step, port);
        let sent = self
            .swarm
            .behaviour_mut()
            .rpc
            .exchange
            .send_request(&self.peer, req);
        match timeout(DEADLINE, self.event()).await?? {
            Event::Message(
                link,
                rr::Message::Response {
                    request_id,
                    response,
                },
            ) if link == id && sent == request_id => session.receive(req, response),
            _ => Err("wrong live response path".into()),
        }
    }

    async fn guard<T>(&mut self, work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        tokio::select! {
            biased;
            _ = self.event() => Err("live path lost during transition".into()),
            result = work => result,
        }
    }
}

async fn confirm_original(
    old: &mut Wire,
    first: ConnectionId,
    session: &mut Session,
    checks: &FileChecks,
) -> Result<Outcome, Error> {
    for step in [Stay, ConfirmOld] {
        old.ask(first, session, step, None).await?;
    }
    old.guard(checks.check()).await?;
    old.ask(first, session, AckOld, None).await?;
    Ok(Outcome::OriginalVerified)
}

// In both roles the first link is still required after two challenges on
// the second link. A final request crosses back to the original connection.
async fn move_port(
    key: &Keypair,
    here: Local,
    peer: &Pin,
    mut old: Wire,
    first: ConnectionId,
    checks: &FileChecks,
) -> Result<Outcome, Error> {
    let mut session = Session::new();
    for step in [Hello, Initial] {
        old.ask(first, &mut session, step, None).await?;
    }
    println!("[WAN] LIVE INITIAL VERIFIED");
    let spare = old
        .guard(Candidate::reserve(0, here.bind.ip().is_loopback()))
        .await?;
    let next = spare.location();
    if !probe::distinct_port(here, next)
        || peer.addr == quic_addr(next.public)
        || peer.addr == quic_addr(next.bind)
    {
        return Err("no distinct live port".into());
    }
    timeout(GRANT, async {
        old.ask(first, &mut session, Offer, Some(next.public.port()))
            .await?;
        println!("[WAN] LIVE PORT AGREED");
        // Give the operator a cancellation window and recheck STUN before
        // asking the other side to send anything to the second port.
        old.guard(spare.hold(async {
            sleep(Duration::from_secs(1)).await;
            Ok(())
        }))
        .await?;
        drop(spare);
        let mut new = old.guard(Wire::listen(key, next, peer, true)).await?;
        old.guard(checks.check()).await?;
        old.ask(first, &mut session, Open, None).await?;
        old.guard(checks.check()).await?;
        println!("[WAN] LIVE PORT ATTEMPT");
        let Some(second) = old.guard(new.connect(peer, true)).await? else {
            println!("[WAN] LIVE NEW HANDSHAKE TIMED OUT");
            drop(new);
            return confirm_original(&mut old, first, &mut session, checks).await;
        };
        for step in [Probe, Verify] {
            old.guard(new.ask(second, &mut session, step, None)).await?;
        }
        new.guard(old.ask(first, &mut session, Overlap, None))
            .await?;
        old.guard(new.guard(checks.check())).await?;
        old.guard(new.ask(second, &mut session, Commit, None))
            .await?;
        println!("[WAN] LIVE BOTH PATHS VERIFIED");
        drop(old);
        for step in [After, Finish] {
            new.ask(second, &mut session, step, None).await?;
        }
        new.guard(checks.check()).await?;
        new.ask(second, &mut session, AckNew, None).await?;
        Ok(Outcome::Switched)
    })
    .await?
}

fn path_for(step: Step, old: ConnectionId, new: Option<ConnectionId>) -> Option<ConnectionId> {
    match step {
        Hello | Initial | Offer | Open | Overlap | Stay | ConfirmOld | AckOld => Some(old),
        Probe | Verify | Commit | After | Finish | AckNew => new.filter(|id| *id != old),
    }
}

async fn follow(
    here: Local,
    peer: &Pin,
    mut wire: Wire,
    first: ConnectionId,
    checks: &FileChecks,
) -> Result<Outcome, Error> {
    let mut session = Session::new();
    let mut next = None;
    let mut second = None;
    let mut closed = false;
    let mut expires = Instant::now() + Duration::from_secs(15);
    let mut steps: &[Step] = &[
        Hello, Initial, Offer, Open, Probe, Verify, Overlap, Commit, After, Finish, AckNew,
    ];
    while let Some((&step, rest)) = steps.split_first() {
        steps = rest;
        let expected = path_for(step, first, second).ok_or("missing live connection")?;
        let (id, req, channel) = loop {
            match timeout_at(expires, wire.event()).await?? {
                Event::Sent(..) => continue,
                Event::Closed(link) if step == After && link == first && !closed => closed = true,
                Event::Message(
                    link,
                    rr::Message::Request {
                        request_id,
                        request,
                        channel,
                    },
                ) if link == expected => break (request_id, request, channel),
                _ => return Err("wrong live request path".into()),
            }
        };
        if Instant::now() >= expires {
            return Err("live approval expired".into());
        }
        let reply = session.answer(req, step)?;
        if matches!(step, Open | Commit | AckNew | AckOld) {
            timeout_at(expires, checks.check()).await??;
        }
        match step {
            Initial => println!("[WAN] LIVE INITIAL VERIFIED"),
            Offer => {
                let port = req.port.ok_or("missing live port")?;
                next = Some(next_pin(peer, port, here)?);
                expires = Instant::now() + GRANT;
                println!("[WAN] LIVE PORT AGREED");
            }
            Commit => println!("[WAN] LIVE BOTH PATHS VERIFIED"),
            After if !closed => {
                // Commit was received and the next request echoed its reply.
                // Wait for the old connection to actually leave this swarm.
                wire.swarm.close_connection(first);
                loop {
                    match timeout_at(expires, wire.event()).await?? {
                        Event::Closed(link) if link == first => break,
                        Event::Sent(..) => continue,
                        _ => return Err("original live path did not retire".into()),
                    }
                }
            }
            _ => {}
        }
        wire.swarm
            .behaviour_mut()
            .rpc
            .exchange
            .send_response(channel, reply)
            .map_err(|_| "live response failed")?;
        if step == Open {
            let pin = consume_port(&mut next, expires, Instant::now())?;
            println!("[WAN] LIVE PORT ATTEMPT");
            second = timeout_at(expires, wire.connect(&pin, false)).await??;
            if second.is_none() {
                println!("[WAN] LIVE NEW HANDSHAKE TIMED OUT");
                steps = &[Stay, ConfirmOld, AckOld];
            }
        }
        if matches!(step, Finish | ConfirmOld) {
            // Only a new request echoing this reply's challenge proves that
            // the mover received it. A local flush or a close cannot do so.
            expires = expires.min(Instant::now() + DEADLINE);
        }
        if matches!(step, AckNew | AckOld) {
            loop {
                match timeout_at(expires, wire.event()).await?? {
                    Event::Sent(link, sent) if link == expected && sent == id => break,
                    Event::Sent(..) => continue,
                    _ => return Err("final live response not sent".into()),
                }
            }
            // Allow the receipt response to drain, within the original grant.
            let drain = expires.min(Instant::now() + Duration::from_secs(1));
            match timeout_at(drain, wire.event()).await {
                Err(_) => {}
                Ok(Ok(Event::Closed(link))) if link == expected => {}
                _ => return Err("unexpected live completion".into()),
            }
            if step == AckOld {
                return Ok(Outcome::OriginalVerified);
            }
            return Ok(Outcome::Switched);
        }
    }
    Err("incomplete live exchange".into())
}

pub(super) async fn run(
    key: &Keypair,
    local: bool,
    moving: bool,
    file: Option<PathBuf>,
) -> Result<(), Error> {
    let me = key.public().to_peer_id();
    let socket = Candidate::reserve(0, local).await?;
    socket.announce(me)?;
    let value = socket.hold(control_line(MAX_CONTACT)).await?;
    let approved = probe::approval(&value, local, None)?;
    let peer = &approved.direct;
    let here = socket.location();
    if approved.conflicts(me, here, peer) {
        return Err("live contact collision".into());
    }
    drop(socket);
    // The approval exists only while the trusted input pipe stays open.
    // EOF, an I/O failure or any extra byte cancels both sockets together.
    let (revoke, revoked) = oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = std::io::stdin().lock().read_exact(&mut [0]);
        let _ = revoke.send(());
    })?;
    let (send, receive) = mpsc::channel(1);
    let checks = FileChecks(file.is_some().then_some(send));
    let exchange = async {
        checks.check().await?;
        if checks.0.is_some() {
            println!("[WAN] LIVE CONTACT WATCHED");
        }
        let mut wire = Wire::listen(key, here, peer, moving).await?;
        let first = wire
            .connect(peer, moving)
            .await?
            .ok_or("initial live handshake timed out")?;
        let outcome = if moving {
            move_port(key, here, peer, wire, first, &checks).await?
        } else {
            follow(here, peer, wire, first, &checks).await?
        };
        checks.check().await?;
        Ok::<_, Error>(outcome)
    };
    tokio::select! {
        biased;
        _ = revoked => {
            println!("[WAN] LIVE REVOKED");
            Err("live approval revoked".into())
        }
        _ = watch_contact(file, &approved, local, receive) => {
            println!("[WAN] LIVE REVOKED");
            Err("live contact withdrawn".into())
        }
        result = exchange => {
            let outcome = result?;
            println!("[WAN] LIVE LAST REPLY CONFIRMED");
            if outcome == Outcome::OriginalVerified {
                println!("[WAN] LIVE ORIGINAL VERIFIED");
                return Err("live switch incomplete".into());
            }
            if moving {
                println!("[WAN] LOCAL MAPPING CHANGED");
            } else {
                println!("[WAN] PEER ADDRESS VERIFIED");
            }
            println!("[WAN] LIVE SWITCH VERIFIED");
            std::io::stdout().flush()?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn idle_file_watch_revokes_on_change_without_waiting_for_a_protocol_step() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("approval");
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let pin = format!("/ip4/127.0.0.1/udp/6200/quic-v1/p2p/{peer}");
        let approved = probe::approval(&pin, true, None).unwrap();
        std::fs::write(&file, &pin).unwrap();
        let (send, receive) = mpsc::channel(1);
        let checks = FileChecks(Some(send));
        let observer = watch_contact(Some(file.clone()), &approved, true, receive);
        let change = async {
            checks.check().await.unwrap();
            checks.check().await.unwrap();
            // Same object and peer, different port. No more checkpoints.
            std::fs::write(&file, pin.replace("/6200/", "/6201/")).unwrap();
        };
        timeout(DEADLINE, async { tokio::join!(observer, change) })
            .await
            .unwrap();
        std::fs::write(&file, &pin).unwrap();
        assert!(checks.check().await.is_err());
    }

    #[tokio::test]
    async fn checkpoint_cannot_reuse_a_sample_after_identical_file_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("approval");
        let replacement = dir.path().join("replacement");
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let pin = format!("/ip4/127.0.0.1/udp/6200/quic-v1/p2p/{peer}");
        let approved = probe::approval(&pin, true, None).unwrap();
        std::fs::write(&file, &pin).unwrap();
        std::fs::write(&replacement, &pin).unwrap();
        let (send, receive) = mpsc::channel(1);
        let checks = FileChecks(Some(send));
        let observer = watch_contact(Some(file.clone()), &approved, true, receive);
        let change = async {
            checks.check().await.unwrap();
            std::fs::rename(&replacement, &file).unwrap();
            assert!(checks.check().await.is_err());
        };
        timeout(DEADLINE, async { tokio::join!(observer, change) })
            .await
            .unwrap();
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Scenario {
        LoseOriginalBeforeOverlap,
        LoseNewAfterCommit,
        NoReceiptOnNew,
        SilentAfterFinish,
        NoReceiptOnOriginal,
        VerifyOriginal,
    }

    async fn close_link(wire: &mut Wire, id: ConnectionId) -> Result<(), Error> {
        assert!(wire.swarm.close_connection(id));
        assert!(
            matches!(timeout(DEADLINE, wire.event()).await??, Event::Closed(link) if link == id)
        );
        Ok(())
    }

    // Drive the real follower with a mover that can stop at an exact step.
    // Keep the other connection alive until the follower makes its decision.
    async fn exercise(scenario: Scenario) {
        use Scenario::*;
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let reserve = || Candidate::reserve(0, true);
        let (left, right, spare, sink) = (
            reserve().await.unwrap(),
            reserve().await.unwrap(),
            reserve().await.unwrap(),
            reserve().await.unwrap(),
        );
        let (here, there, next) = (left.location(), right.location(), spare.location());
        let pa = Pin {
            peer: a.public().to_peer_id(),
            addr: quic_addr(here.public),
        };
        let pb = Pin {
            peer: b.public().to_peer_id(),
            addr: quic_addr(there.public),
        };
        // A bound, silent loopback UDP socket simulates loss only on the
        // additional route. No production flag can substitute this destination.
        let silent = Pin {
            peer: pb.peer,
            addr: quic_addr(sink.public),
        };
        let target = match scenario {
            VerifyOriginal | NoReceiptOnOriginal => &silent,
            _ => &pb,
        };
        drop((left, right, spare));
        let (done, wait) = tokio::sync::oneshot::channel();
        let mover = async {
            let mut old = Wire::listen(&a, here, &pb, true).await?;
            let first = old
                .connect(&pb, true)
                .await?
                .ok_or("first link timed out")?;
            let mut session = Session::new();
            for step in [Hello, Initial, Offer] {
                old.ask(
                    first,
                    &mut session,
                    step,
                    (step == Offer).then_some(next.public.port()),
                )
                .await?;
            }
            let mut new = Wire::listen(&a, next, target, true).await?;
            old.ask(first, &mut session, Open, None).await?;
            let second = old.guard(new.connect(target, true)).await?;
            if matches!(scenario, VerifyOriginal | NoReceiptOnOriginal) {
                assert!(second.is_none());
                drop(new);
                if scenario == VerifyOriginal {
                    let result =
                        confirm_original(&mut old, first, &mut session, &FileChecks(None)).await?;
                    assert_eq!(result, Outcome::OriginalVerified);
                } else {
                    for step in [Stay, ConfirmOld] {
                        old.ask(first, &mut session, step, None).await?;
                    }
                    close_link(&mut old, first).await?;
                }
                return Ok::<_, Error>(());
            }
            let second = second.ok_or("new link timed out")?;
            for step in [Probe, Verify] {
                old.guard(new.ask(second, &mut session, step, None)).await?;
            }
            if scenario == LoseOriginalBeforeOverlap {
                close_link(&mut old, first).await?;
                wait.await?;
                return Ok(());
            }
            new.guard(old.ask(first, &mut session, Overlap, None))
                .await?;
            old.guard(new.ask(second, &mut session, Commit, None))
                .await?;
            if scenario == LoseNewAfterCommit {
                close_link(&mut new, second).await?;
                wait.await?;
                return Ok(());
            }
            drop(old);
            for step in [After, Finish] {
                new.ask(second, &mut session, step, None).await?;
            }
            if scenario == SilentAfterFinish {
                timeout(DEADLINE + Duration::from_secs(3), wait).await??;
                return Ok(());
            }
            close_link(&mut new, second).await
        };
        let follower = async {
            let mut wire = Wire::listen(&b, there, &pa, false).await?;
            let first = wire
                .connect(&pa, false)
                .await?
                .ok_or("first peer timed out")?;
            let result = follow(there, &pa, wire, first, &FileChecks(None)).await;
            let _ = done.send(());
            result
        };
        let (sent, received) = timeout(Duration::from_secs(25), async {
            tokio::join!(mover, follower)
        })
        .await
        .unwrap();
        sent.unwrap();
        if scenario == VerifyOriginal {
            assert_eq!(received.unwrap(), Outcome::OriginalVerified);
        } else if scenario == SilentAfterFinish {
            assert!(received.unwrap_err().is::<tokio::time::error::Elapsed>());
        } else {
            assert_eq!(received.unwrap_err().to_string(), "wrong live request path");
        }
    }

    #[tokio::test]
    async fn unanswered_new_port_requires_two_fresh_replies_on_the_still_open_original() {
        exercise(Scenario::VerifyOriginal).await;
    }

    #[tokio::test]
    async fn losing_original_before_overlap_aborts_with_the_new_link_open() {
        exercise(Scenario::LoseOriginalBeforeOverlap).await;
    }

    #[tokio::test]
    async fn losing_new_after_commit_aborts_even_if_the_original_is_open() {
        exercise(Scenario::LoseNewAfterCommit).await;
    }

    #[tokio::test]
    async fn closing_after_finish_without_a_receipt_does_not_prove_the_switch() {
        exercise(Scenario::NoReceiptOnNew).await;
    }

    #[tokio::test]
    async fn holding_the_new_link_open_without_a_receipt_expires() {
        exercise(Scenario::SilentAfterFinish).await;
    }

    #[tokio::test]
    async fn closing_after_confirm_old_without_a_receipt_does_not_prove_recovery() {
        exercise(Scenario::NoReceiptOnOriginal).await;
    }

    #[test]
    fn port_is_single_use_expires_at_deadline_and_preserves_the_pinned_host() {
        let here = Local {
            bind: "127.0.0.1:4120".parse().unwrap(),
            public: "127.0.0.1:4121".parse().unwrap(),
        };
        let initial = Pin {
            peer: Keypair::generate_ed25519().public().to_peer_id(),
            addr: quic_addr("127.0.0.1:4122".parse().unwrap()),
        };
        for port in [0, 80, 1023, 4120, 4121, 4122] {
            assert!(next_pin(&initial, port, here).is_err());
        }
        let pin = next_pin(&initial, 4123, here).unwrap();
        assert_eq!(pin.peer, initial.peer);
        assert_eq!(pin.addr, quic_addr("127.0.0.1:4123".parse().unwrap()));
        let now = Instant::now();
        let expires = now + GRANT;
        let mut valid = Some(pin.clone());
        assert_eq!(consume_port(&mut valid, expires, now).unwrap(), pin);
        assert!(consume_port(&mut valid, expires, now).is_err());
        let mut stale = Some(pin);
        assert!(consume_port(&mut stale, expires, expires).is_err());
        assert!(stale.is_none());
    }

    #[test]
    fn stale_challenge_wrong_stage_and_session_restart_cannot_advance_either_side() {
        let (mut client, mut server) = (Session::new(), Session::new());
        let hello = client.request(Hello, None);
        let reply = server.answer(hello, Hello).unwrap();
        client.receive(hello, reply).unwrap();
        assert!(client.receive(hello, reply).is_err());
        assert!(server.answer(hello, Hello).is_err());
        let req = client.request(Initial, None);
        assert!(server.answer(req, Open).is_err());
        assert!(server
            .answer(
                Request {
                    port: Some(4123),
                    ..req
                },
                Initial
            )
            .is_err());
        assert!(server
            .answer(
                Request {
                    previous: None,
                    ..req
                },
                Initial
            )
            .is_err());
        let mut restarted = req;
        restarted.epoch[0] ^= 1;
        assert!(server.answer(restarted, Initial).is_err());
        let good = server.answer(req, Initial).unwrap();
        let mut bad = good;
        bad.epoch[0] ^= 1;
        assert!(client.receive(req, bad).is_err());
        let mut bad = good;
        bad.echo[0] ^= 1;
        assert!(client.receive(req, bad).is_err());
        client.receive(req, good).unwrap();
        assert!(server.answer(client.request(Offer, None), Offer).is_err());
        let offer = client.request(Offer, Some(4200));
        let reply = server.answer(offer, Offer).unwrap();
        client.receive(offer, reply).unwrap();
        assert!(server.answer(offer, Offer).is_err());
        assert!(server.answer(offer, Open).is_err());
    }

    #[test]
    fn receipt_requires_the_right_path_session_and_last_challenge_exactly_once() {
        for (last, ack, wrong) in [(Finish, AckNew, AckOld), (ConfirmOld, AckOld, AckNew)] {
            let (mut client, mut server) = (Session::new(), Session::new());
            let hello = client.request(Hello, None);
            client
                .receive(hello, server.answer(hello, Hello).unwrap())
                .unwrap();
            let req = client.request(last, None);
            let reply = server.answer(req, last).unwrap();
            // This request was made before receiving the last reply.
            assert!(server.answer(client.request(ack, None), ack).is_err());
            client.receive(req, reply).unwrap();
            assert!(server.answer(client.request(wrong, None), ack).is_err());
            let good = client.request(ack, None);
            let mut other = good;
            other.epoch[0] ^= 1;
            assert!(server.answer(other, ack).is_err());
            let accepted = server.answer(good, ack).unwrap();
            client.receive(good, accepted).unwrap();
            assert!(server.answer(good, ack).is_err());
            assert!(client.receive(good, accepted).is_err());
        }
    }

    #[test]
    fn overlap_must_cross_back_to_the_original_connection_before_commit() {
        let old = ConnectionId::new_unchecked(1);
        let new = ConnectionId::new_unchecked(2);
        for step in [
            Hello, Initial, Offer, Open, Overlap, Stay, ConfirmOld, AckOld,
        ] {
            assert_eq!(path_for(step, old, Some(new)), Some(old));
        }
        for step in [Probe, Verify, Commit, After, Finish, AckNew] {
            assert_eq!(path_for(step, old, None), None);
            assert_eq!(path_for(step, old, Some(old)), None);
            assert_eq!(path_for(step, old, Some(new)), Some(new));
        }
    }
}
