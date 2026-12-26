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
    until: Instant,
}
impl Pending {
    fn new(epoch: Nonce, now: Instant) -> Self {
        Self {
            ask: Challenge {
                epoch,
                nonce: rand::random(),
            },
            until: now + VALID,
        }
    }
    fn accept(
        &mut self,
        peer: &Pair,
        proof: &Proof,
        local: bool,
        now: Instant,
    ) -> Result<Pin, Error> {
        if now >= self.until || self.ask != proof.challenge {
            return Err("stale contact response".into());
        }
        let pin = peer.verify(proof, local)?;
        *self = Self::new(self.ask.epoch, now);
        Ok(pin)
    }
}

pub(super) struct Hint {
    pin: Pin,
    until: Instant,
}
impl Hint {
    pub(super) fn take(self, now: Instant) -> Option<Pin> {
        (now < self.until).then_some(self.pin)
    }
}

pub(super) async fn follow(
    swarm: &mut Swarm<path::Endpoint<Link>>,
    key: &Keypair,
    local: Local,
    target: &Pin,
    via: &Pin,
    progress: &mut Progress,
) -> Result<End, Error> {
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
    let dial = path::dial_helper(swarm, via)?;
    let mut link = None;
    let mut waiting = None;
    let mut due = Instant::now() + Duration::from_secs(10);
    let mut pending = Pending::new(epoch, Instant::now());
    let mut answer = None;
    let mut confirmed = false;
    let mut ready = false;
    let start_by = Instant::now() + Duration::from_secs(30);
    status("meeting");
    loop {
        let expires = if confirmed { pending.until } else { start_by };
        let event = tokio::select! {
            biased;
            _ = sleep_until(due.min(expires)) => None,
            event = swarm.select_next_some() => Some(event),
        };
        let Some(event) = event else {
            let now = Instant::now();
            if link.is_none() || waiting.is_some() || now >= expires {
                return Err("contact exchange expired".into());
            }
            if now >= pending.until {
                pending = Pending::new(epoch, now);
            }
            let request = Poll {
                partner,
                ready,
                ask: pending.ask,
                answer: answer.take(),
            };
            waiting = Some(
                swarm
                    .behaviour_mut()
                    .rpc
                    .meeting
                    .as_mut()
                    .ok_or("pair disabled")?
                    .send_request(&via.peer, request),
            );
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
                link = Some(connection_id);
                due = Instant::now();
                pending = Pending::new(epoch, due);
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
                && Some(request_id) == waiting =>
            {
                waiting = None;
                let now = Instant::now();
                if now >= due || now >= expires {
                    return Err("late pair response".into());
                }
                let requested_retry = ready;
                if let Some(proof) = response.answer {
                    let before = pending.until.min(due);
                    if now >= before {
                        return Err("expired pair proof".into());
                    }
                    let Ok(candidate) =
                        pending.accept(&incoming, &proof, local.bind.ip().is_loopback(), now)
                    else {
                        return Ok(End::Rejected);
                    };
                    if Instant::now() >= before {
                        return Err("expired pair proof".into());
                    }
                    if candidate.addr == via.addr
                        || candidate.addr == path::quic_addr(local.public)
                        || candidate.addr == path::quic_addr(local.bind)
                        || !progress
                            .route
                            .confirm_meeting(proof.epoch, &candidate, target)
                    {
                        return Ok(End::Rejected);
                    }
                    let endpoints = (local.public, candidate.addr.clone());
                    let moved = match &progress.last_pair {
                        Some(previous) => previous != &endpoints,
                        None => {
                            progress.route.local_changed(local) || candidate.addr != target.addr
                        }
                    };
                    // One coordinated retry per changed pair, even if a NAT
                    // keeps both direct paths closed after the update.
                    if moved && candidate.addr != target.addr {
                        println!("[WAN] NEW PEER CONTACT VERIFIED");
                    }
                    ready |= moved;
                    progress.last_pair = Some(endpoints);
                    progress.hint = Some(Hint {
                        pin: candidate,
                        until: now + VALID,
                    });
                    progress.failures = 0;
                    confirmed = true;
                    status("paired");
                }
                if requested_retry
                    && response.retry
                    && progress
                        .hint
                        .as_ref()
                        .is_some_and(|h| h.until > now + Duration::from_secs(4))
                {
                    // A short overlap lets the other participant poll before
                    // disconnect. The approval watcher can still cancel this.
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    return Ok(End::Reprobe);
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
            } => return Ok(End::Rejected),
            SwarmEvent::Behaviour(_)
            | SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ListenerClosed { .. } => return Err("pair connection ended".into()),
            _ => {}
        }
    }
}
