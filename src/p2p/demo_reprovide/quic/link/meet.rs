//! Pair-scoped contact exchange after a direct timeout. No generic relay.
//! A broker observes the source of each authenticated QUIC connection. Only
//! the other node can answer a fresh challenge for its own STUN endpoint.
mod service;
#[cfg(test)]
mod tests;

use super::{
    grant, mobility::Local, path, status, End, Error, Link, Nonce, Pin, Progress, DEADLINE,
};
use ed25519_dalek::Signature;
use futures::StreamExt;
use libp2p::{
    identity::Keypair, request_response as rr, swarm::SwarmEvent, PeerId, StreamProtocol, Swarm,
};
use serde::{Deserialize, Serialize};
pub(crate) use service::run;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

const DOMAIN: &[u8] = b"DecentralHost/WAN/pair-contact/v1\0";
const PROTOCOL: StreamProtocol = StreamProtocol::new("/decentral-host/wan-pair/1.0.0");
const VALID: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_secs(1);

pub(super) type Exchange = rr::cbor::Behaviour<Poll, Report>;
pub(super) fn exchange(support: rr::ProtocolSupport) -> Exchange {
    rr::cbor::Behaviour::with_codec(
        rr::cbor::codec::Codec::default()
            .set_request_size_maximum(768)
            .set_response_size_maximum(768),
        [(PROTOCOL, support)],
        rr::Config::default()
            .with_request_timeout(DEADLINE)
            .with_max_concurrent_streams(2),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    epoch: Nonce,
    nonce: Nonce,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    challenge: Challenge,
    epoch: Nonce,
    ip: [u8; 4],
    port: u16,
    signature: [[u8; 32]; 2],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Poll {
    partner: [u8; 32],
    ready: bool,
    ask: Challenge,
    answer: Option<Proof>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    retry: bool,
    ask: Option<Challenge>,
    answer: Option<Proof>,
}

// All three identities are independently pinned inline Ed25519 keys.
// The signing path takes the local socket from STUN, never from a request.
struct Pair {
    broker: PeerId,
    signer: PeerId,
    recipient: PeerId,
}

impl Pair {
    fn message(&self, proof: &Proof) -> Result<Vec<u8>, Error> {
        let mut bytes = DOMAIN.to_vec();
        for p in [self.broker, self.signer, self.recipient] {
            bytes.extend(grant::peer_key(p)?.to_bytes());
        }
        bytes.extend(proof.challenge.epoch);
        bytes.extend(proof.challenge.nonce);
        bytes.extend(proof.epoch);
        bytes.extend(proof.ip);
        bytes.extend(proof.port.to_be_bytes());
        Ok(bytes)
    }

    fn sign(
        &self,
        key: &Keypair,
        local: Local,
        epoch: Nonce,
        challenge: Challenge,
    ) -> Result<Proof, Error> {
        if key.public().to_peer_id() != self.signer {
            return Err("wrong contact signer".into());
        }
        let mut proof = Proof {
            challenge,
            epoch,
            ip: local.public.ip().octets(),
            port: local.public.port(),
            signature: [[0; 32]; 2],
        };
        let sig: [u8; 64] = key
            .sign(&self.message(&proof)?)?
            .try_into()
            .map_err(|_| "contact signature length")?;
        proof.signature[0].copy_from_slice(&sig[..32]);
        proof.signature[1].copy_from_slice(&sig[32..]);
        Ok(proof)
    }

    fn verify(&self, proof: &Proof, local: bool) -> Result<Pin, Error> {
        let signature = Signature::from_slice(proof.signature.as_flattened())?;
        grant::peer_key(self.signer)?
            .verify_strict(&self.message(proof)?, &signature)
            .map_err(|_| "invalid contact signature")?;
        let socket = SocketAddrV4::new(Ipv4Addr::from(proof.ip), proof.port);
        checked_pin(self.signer, socket, local)
    }
}

fn checked_pin(peer: PeerId, socket: SocketAddrV4, local: bool) -> Result<Pin, Error> {
    let [a, b, c, _] = socket.ip().octets();
    // In addition to the direct pin policy, exclude shared, documentation,
    // protocol-assignment and benchmarking ranges from network-supplied hints.
    if !local
        && matches!(
            (a, b, c),
            (100, 64..=127, _)
                | (192, 0, 0 | 2)
                | (192, 88, 99)
                | (198, 18..=19, _)
                | (198, 51, 100)
                | (203, 0, 113)
        )
    {
        return Err("non-public contact".into());
    }
    let full = path::quic_addr(socket).with(libp2p::multiaddr::Protocol::P2p(peer));
    Ok(Pin::parse(&full.to_string(), local)?)
}

// A proof is consumed once. A received contact is a single, short-lived
// dial candidate. Only a separate direct heartbeat can commit a direct path.
struct Pending {
    ask: Challenge,
    issued: Instant,
}
impl Pending {
    fn new(epoch: Nonce, now: Instant) -> Self {
        Self {
            ask: Challenge {
                epoch,
                nonce: rand::random(),
            },
            issued: now,
        }
    }
    fn until(&self) -> Instant {
        self.issued + VALID
    }
    fn accept(
        &mut self,
        peer: &Pair,
        proof: &Proof,
        local: bool,
        now: Instant,
    ) -> Result<Pin, Error> {
        if now >= self.until() || self.ask != proof.challenge {
            return Err("stale contact response".into());
        }
        let pin = peer.verify(proof, local)?;
        *self = Self::new(self.ask.epoch, now);
        Ok(pin)
    }
}

// Per approval, shared by both helpers. A cold pairing only establishes
// a baseline. A selected hint starts a bounded schedule for those endpoints.
// No challenge created before the next deadline can authorize that retry.
type Endpoints = (SocketAddrV4, libp2p::Multiaddr);

#[derive(Default)]
pub(super) struct History {
    pub(super) endpoints: Option<Endpoints>,
    next: Option<Retry>,
}

enum Retry {
    Second(Instant),
    Third(Instant),
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Observe,
    Propose,
    Wait,
    Exhausted,
}

impl Decision {
    fn status(&self) -> &'static str {
        match self {
            Self::Observe | Self::Propose => "paired",
            Self::Wait => "paired_wait",
            Self::Exhausted => "paired_limit",
        }
    }
}

impl History {
    pub(super) fn selected(&mut self, public: SocketAddrV4, pin: &Pin, now: Instant) {
        let pair = (public, pin.addr.clone());
        self.next = if self.endpoints.as_ref() != Some(&pair) {
            Some(Retry::Second(now + Duration::from_secs(20)))
        } else if matches!(self.next, Some(Retry::Second(_))) {
            Some(Retry::Third(now + Duration::from_secs(40)))
        } else {
            None
        };
        self.endpoints = Some(pair);
    }

    fn repeat(&self, issued: Instant) -> Decision {
        match self.next {
            Some(Retry::Second(at) | Retry::Third(at)) if issued >= at => Decision::Propose,
            Some(_) => Decision::Wait,
            None => Decision::Exhausted,
        }
    }
}

pub(super) struct Hint {
    pin: Pin,
    public: SocketAddrV4,
    pub(super) until: Instant,
}
impl Hint {
    pub(super) fn unchanged_pair(
        &self,
        port: u16,
        route: &super::Route,
        approved: Option<&Pin>,
    ) -> bool {
        approved == Some(&self.pin) && route.unchanged_pair(port, self.public, &self.pin)
    }

    pub(super) fn take(self, now: Instant, public: SocketAddrV4) -> Option<Pin> {
        (now < self.until && public == self.public).then_some(self.pin)
    }
}

// Proof freshness and helper reachability are different clocks. After a
// partner disappears, keep the working helper path briefly while it rebinds.
// A successful poll alone can never extend this window or authorize a dial.
const WAIT: Duration = Duration::from_secs(30);
// A healthy primary with only one participant must yield to the standby.
// After pairing, allow a little more time for a peer to re-register and
// complete a fresh round trip. Neither interval changes the proof TTL.
const PRIMARY_WAIT: Duration = Duration::from_secs(15);
const PRIMARY_REJOIN: Duration = Duration::from_secs(20);

struct Window {
    pending: Pending,
    stop: Instant,
    rejoin: Duration,
    paired: bool,
    offer: Option<Hint>,
}

impl Window {
    fn new(epoch: Nonce, now: Instant, has_standby: bool) -> Self {
        let (initial, rejoin) = if has_standby {
            (PRIMARY_WAIT, PRIMARY_REJOIN)
        } else {
            (WAIT, WAIT)
        };
        Self {
            pending: Pending::new(epoch, now),
            stop: now + initial,
            rejoin,
            paired: false,
            offer: None,
        }
    }

    fn rotate(&mut self, now: Instant) -> bool {
        if now < self.pending.until() {
            return false;
        }
        self.pending = Pending::new(self.pending.ask.epoch, now);
        self.offer = None;
        std::mem::take(&mut self.paired)
    }

    // Only called after a signed answer for the active challenge, epoch
    // and approved identities has passed all checks.
    fn confirmed(
        &mut self,
        progress: &mut Progress,
        local: Local,
        target: &Pin,
        candidate: Pin,
        issued: Instant,
        now: Instant,
    ) -> Decision {
        let endpoints = (local.public, candidate.addr.clone());
        let direct = progress.route.has_confirmed_direct();
        let decision = match &progress.history.endpoints {
            Some(previous) if previous != &endpoints => Decision::Propose,
            Some(_) if direct => progress.history.repeat(issued),
            None if direct || candidate.addr != target.addr => Decision::Propose,
            _ => Decision::Observe,
        };
        if decision == Decision::Propose {
            if self.offer.as_ref().is_none_or(|h| h.pin != candidate) {
                if candidate.addr != target.addr {
                    println!("[WAN] NEW PEER CONTACT VERIFIED");
                } else if !progress.route.local_changed(local) {
                    println!("[WAN] MEET PROPOSE SAME ADDRESS");
                }
            }
            // This proposal belongs to this meeting only. Nothing escapes
            // to the supervisor before both participants signal readiness.
            self.offer = Some(Hint {
                pin: candidate,
                public: local.public,
                until: self.pending.until(),
            });
        } else {
            self.offer = None;
            progress.history.endpoints.get_or_insert(endpoints);
        }
        self.stop = now + self.rejoin;
        self.paired = true;
        progress.failures = 0;
        decision
    }
}

fn failed(stage: &'static str) -> Error {
    println!("[WAN] MEET {stage}");
    stage.into()
}

struct Attempt<'a> {
    via: &'a Pin,
    other: Option<&'a Pin>,
    secondary: bool,
}

enum Finish {
    End(End),
    Unavailable(&'static str),
}

// A single QUIC listener and at most one helper connection. Never carry
// a helper's pending nonce, response, readiness or proposal to its successor.
pub(super) async fn follow(
    swarm: &mut Swarm<path::Endpoint<Link>>,
    key: &Keypair,
    local: Local,
    target: &Pin,
    via: &Pin,
    standby: Option<&Pin>,
    progress: &mut Progress,
) -> Result<End, Error> {
    let primary = Attempt {
        via,
        other: standby,
        secondary: false,
    };
    let next = match session(swarm, key, local, target, primary, progress).await? {
        Finish::End(end) => return Ok(end),
        Finish::Unavailable(reason) => {
            let next = standby.ok_or_else(|| failed(reason))?;
            println!("[WAN] MEET {reason}");
            next
        }
    };
    path::retire_helper(swarm, via.peer);
    let release = async {
        while swarm.is_connected(&via.peer) {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionClosed { peer_id, .. } if peer_id == via.peer => break,
                SwarmEvent::Behaviour(path::EndpointEvent::Rpc(super::LinkEvent::Meeting(
                    rr::Event::OutboundFailure { peer, .. } | rr::Event::Message { peer, .. },
                ))) if peer == via.peer => {}
                SwarmEvent::ListenerError { .. }
                | SwarmEvent::ListenerClosed { .. }
                | SwarmEvent::ConnectionEstablished { .. }
                | SwarmEvent::Behaviour(_)
                | SwarmEvent::OutgoingConnectionError { .. } => {
                    return Err(failed("RELEASE FAILED"));
                }
                _ => {}
            }
        }
        Ok::<(), Error>(())
    };
    tokio::time::timeout(Duration::from_secs(2), release)
        .await
        .map_err(|_| failed("RELEASE TIMED OUT"))??;
    println!("[WAN] MEET SWITCH TO STANDBY");
    let secondary = Attempt {
        via: next,
        other: Some(via),
        secondary: true,
    };
    match session(swarm, key, local, target, secondary, progress).await? {
        Finish::End(end) => Ok(end),
        Finish::Unavailable(reason) => {
            println!("[WAN] MEET {reason}");
            Ok(End::HelpersExhausted)
        }
    }
}

async fn session(
    swarm: &mut Swarm<path::Endpoint<Link>>,
    key: &Keypair,
    local: Local,
    target: &Pin,
    attempt: Attempt<'_>,
    progress: &mut Progress,
) -> Result<Finish, Error> {
    let via = attempt.via;
    let me = key.public().to_peer_id();
    let outgoing = Pair {
        broker: via.peer,
        signer: me,
        recipient: target.peer,
    };
    let incoming = Pair {
        broker: via.peer,
        signer: target.peer,
        recipient: me,
    };
    let partner = grant::peer_key(target.peer)?.to_bytes();
    let epoch = progress.route.local_epoch().ok_or("roaming disabled")?;
    status(if attempt.secondary {
        "standby"
    } else {
        "meeting"
    });
    let dial = path::dial_helper(swarm, via).map_err(|_| failed("HELPER UNAVAILABLE"))?;
    let mut link = None;
    let mut waiting = None;
    let start = Instant::now();
    let mut due = start + Duration::from_secs(10);
    let mut window = Window::new(epoch, start, attempt.other.is_some() && !attempt.secondary);
    let mut answer = None;
    let mut first_report = true;
    loop {
        let wake = due.min(window.stop).min(window.pending.until());
        let event = tokio::select! {
            biased;
            _ = sleep_until(wake) => None,
            event = swarm.select_next_some() => Some(event),
        };
        let now = Instant::now();
        if window.rotate(now) {
            status("stale");
            println!("[WAN] MEET PROOF EXPIRED");
        }
        if now >= window.stop {
            return Ok(Finish::Unavailable("NO FRESH PROOF"));
        }
        let Some(event) = event else {
            // Rotating a challenge must not cancel an in-flight poll or
            // postpone its own deadline.
            if now < due {
                continue;
            }
            if link.is_none() {
                return Err(failed("HELPER UNAVAILABLE"));
            }
            if waiting.is_some() {
                return Ok(Finish::Unavailable("POLL TIMED OUT"));
            }
            let request = Poll {
                partner,
                ready: window.offer.is_some(),
                ask: window.pending.ask,
                answer: answer.take(),
            };
            let id = swarm
                .behaviour_mut()
                .rpc
                .meeting
                .as_mut()
                .ok_or("pair disabled")?
                .send_request(&via.peer, request);
            waiting = Some((id, window.pending.ask));
            due = now + DEADLINE;
            continue;
        };
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } if connection_id == dial
                && !endpoint.is_relayed()
                && via.matches(peer_id, endpoint.get_remote_address()) =>
            {
                if now >= due {
                    return Err(failed("HELPER UNAVAILABLE"));
                }
                println!("[WAN] MEET HELPER CONNECTED");
                link = Some(connection_id);
                due = now;
                window.pending = Pending::new(epoch, now);
            }
            SwarmEvent::Behaviour(path::EndpointEvent::Rpc(super::LinkEvent::Meeting(
                rr::Event::Message {
                    peer,
                    connection_id,
                    message:
                        rr::Message::Response {
                            request_id,
                            response,
                        },
                },
            ))) if peer == via.peer
                && Some(connection_id) == link
                && waiting.is_some_and(|(id, _)| id == request_id) =>
            {
                let (_, sent) = waiting.take().ok_or("missing poll")?;
                if now >= due {
                    return Ok(Finish::Unavailable("POLL TIMED OUT"));
                }
                if sent != window.pending.ask {
                    // The challenge rotated during this poll. Even a positive
                    // retry or a signed answer is for the previous window.
                    println!("[WAN] MEET OLD REPORT DISCARDED");
                    due = now + POLL;
                    continue;
                }
                if std::mem::take(&mut first_report) && response.answer.is_none() {
                    status("awaiting");
                }
                let requested = window.offer.as_ref().map(|h| h.pin.clone());
                if let Some(proof) = response.answer {
                    let issued = window.pending.issued;
                    let before = window.pending.until().min(due).min(window.stop);
                    let Ok(candidate) = window.pending.accept(
                        &incoming,
                        &proof,
                        local.bind.ip().is_loopback(),
                        now,
                    ) else {
                        return Ok(Finish::End(End::Rejected));
                    };
                    if Instant::now() >= before {
                        return Err(failed("LATE PROOF"));
                    }
                    if candidate.addr == via.addr
                        || attempt.other.is_some_and(|h| candidate.addr == h.addr)
                        || candidate.addr == path::quic_addr(local.public)
                        || candidate.addr == path::quic_addr(local.bind)
                        || !progress
                            .route
                            .confirm_meeting(proof.epoch, &candidate, target)
                    {
                        return Ok(Finish::End(End::Rejected));
                    }
                    let decision =
                        window.confirmed(progress, local, target, candidate, issued, now);
                    status(decision.status());
                }
                if response.retry
                    && window.offer.as_ref().is_some_and(|h| {
                        requested.as_ref() == Some(&h.pin) && h.until > now + Duration::from_secs(4)
                    })
                {
                    // Allow the other participant to poll before disconnect.
                    // Cancellation still drops the uncommitted proposal.
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    progress.hint = window.offer.take();
                    return Ok(Finish::End(End::Reprobe));
                }
                answer = response
                    .ask
                    .map(|ask| outgoing.sign(key, local, epoch, ask))
                    .transpose()?;
                due = now + POLL;
            }
            SwarmEvent::OutgoingConnectionError {
                error: libp2p::swarm::DialError::WrongPeerId { .. },
                ..
            } => return Ok(Finish::End(End::Rejected)),
            SwarmEvent::OutgoingConnectionError {
                connection_id,
                error,
                ..
            } if connection_id == dial => {
                if path::helper_timed_out(via, &error) {
                    return Ok(Finish::Unavailable("HELPER UNAVAILABLE"));
                }
                return Err(failed("HELPER SETUP FAILED"));
            }
            SwarmEvent::ConnectionClosed { connection_id, .. } if Some(connection_id) == link => {
                return Ok(Finish::Unavailable("HELPER CLOSED"));
            }
            // Closing the old transport may queue its request failure after
            // ConnectionClosed. It neither confirms nor cancels the next poll.
            SwarmEvent::Behaviour(path::EndpointEvent::Rpc(super::LinkEvent::Meeting(
                rr::Event::OutboundFailure { peer, .. } | rr::Event::Message { peer, .. },
            ))) if attempt.secondary && attempt.other.is_some_and(|h| h.peer == peer) => {}
            SwarmEvent::Behaviour(path::EndpointEvent::Rpc(super::LinkEvent::Meeting(
                rr::Event::OutboundFailure {
                    peer,
                    connection_id,
                    request_id,
                    error,
                },
            ))) if peer == via.peer
                && Some(connection_id) == link
                && waiting.is_some_and(|(id, _)| id == request_id) =>
            {
                if matches!(
                    error,
                    rr::OutboundFailure::Timeout | rr::OutboundFailure::ConnectionClosed
                ) {
                    return Ok(Finish::Unavailable("POLL FAILED"));
                }
                return Err(failed("POLL PROTOCOL FAILED"));
            }
            SwarmEvent::ConnectionEstablished { .. } => return Ok(Finish::End(End::Rejected)),
            SwarmEvent::Behaviour(_)
            | SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ListenerClosed { .. } => return Err(failed("TRANSPORT ENDED")),
            _ => {}
        }
    }
}
