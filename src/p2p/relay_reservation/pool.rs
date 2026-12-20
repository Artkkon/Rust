//! Bounded operator-pinned relay candidates, one reservation at a time.
use super::{super::BootstrapRetry, RelayReservation, INITIAL_RETRY, MAX_RETRY};
use libp2p::{
    swarm::{ConnectionId, DialError, NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, Swarm,
};
use rand::Rng;
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

const MAX_RELAYS: usize = 8;
const MAX_CONFIG_BYTES: usize = 4096;

struct Candidate {
    bootstrap: BootstrapRetry,
    reservation: RelayReservation,
    in_flight: Option<ConnectionId>,
}

impl Candidate {
    // Measure cooldown from the actual failure, not from a timer tick during
    // a slow handshake. Keep the first retry prompt and spread longer outages.
    fn retry_after_failure(&mut self, now: Instant) {
        let retry = &mut self.bootstrap;
        let base = retry.delay.as_secs();
        let seconds = match retry.delay {
            INITIAL_RETRY => base,
            MAX_RETRY => rand::thread_rng().gen_range(base - base / 10..=base),
            _ => rand::thread_rng().gen_range(base..=base + base / 4),
        };
        retry.due = now + Duration::from_secs(seconds);
        retry.delay = (retry.delay * 2).min(MAX_RETRY);
    }
}

pub(in crate::p2p) struct RelayPool {
    candidates: Vec<Candidate>,
    cursor: usize,
    active: Option<usize>,
}

impl RelayPool {
    pub(in crate::p2p) fn new(
        config: &str,
        local: PeerId,
        now: Instant,
    ) -> Result<Self, &'static str> {
        if config.is_empty()
            || config.len() > MAX_CONFIG_BYTES
            || config.split(';').count() > MAX_RELAYS
        {
            return Err("host-relay requires 1 to 8 bounded pinned addresses");
        }
        let mut candidates = Vec::new();
        let mut peers = HashSet::new();
        for part in config.split(';') {
            if part.is_empty() || part.trim() != part {
                return Err("relay list contains empty or whitespace-padded address");
            }
            let addr: Multiaddr = part.parse().map_err(|_| "invalid relay multiaddress")?;
            let reservation = RelayReservation::new(&addr, local, now)?;
            if !peers.insert(reservation.peer()) {
                return Err("relay list contains duplicate PeerId");
            }
            let bootstrap = BootstrapRetry::new(&addr, local, now)?
                .ok_or("relay address lacks a pinned PeerId")?;
            candidates.push(Candidate {
                bootstrap,
                reservation,
                in_flight: None,
            });
        }
        Ok(Self {
            candidates,
            cursor: 0,
            active: None,
        })
    }

    fn advance(&mut self, i: usize) {
        self.active = None;
        self.cursor = (i + 1) % self.candidates.len();
    }

    pub(in crate::p2p) fn tick<B: NetworkBehaviour>(&mut self, swarm: &mut Swarm<B>, now: Instant) {
        if let Some(i) = self.active {
            let r = &mut self.candidates[i].reservation;
            r.tick(swarm, now);
            if r.listener_id().is_none() {
                self.advance(i);
            }
            return;
        }
        let len = self.candidates.len();
        // Prefer an already connected and eligible candidate. Do not preempt
        // an existing pending/confirmed reservation to return to a priority peer.
        for n in 0..len {
            let i = (self.cursor + n) % len;
            let r = &mut self.candidates[i].reservation;
            if r.eligible(now) && swarm.is_connected(&r.peer()) {
                r.tick(swarm, now);
                if r.listener_id().is_some() {
                    self.active = Some(i);
                } else {
                    self.advance(i);
                }
                return;
            }
        }
        // At most one dial per periodic tick, each peer with its own bounded
        // retry policy. A blackholed first candidate cannot stall all others.
        for n in 0..len {
            let i = (self.cursor + n) % len;
            let c = &mut self.candidates[i];
            if c.in_flight.is_some() || !c.reservation.eligible(now) {
                continue;
            }
            if let Some(opts) = c
                .bootstrap
                .ready_dial(now, swarm.is_connected(&c.bootstrap.peer))
            {
                let id = opts.connection_id();
                match swarm.dial(opts) {
                    Ok(()) => {
                        c.in_flight = Some(id);
                        println!("[HOST-NAT] Dialing Relay candidate {}", i + 1);
                    }
                    // Another behaviour may already be dialing this peer.
                    // No dial was started, so don't consume a backoff step.
                    Err(DialError::DialPeerConditionFalse(_)) => {
                        c.bootstrap.due = now + INITIAL_RETRY;
                    }
                    Err(_) => {
                        c.retry_after_failure(now);
                        eprintln!("[HOST-NAT] Relay candidate {} dial rejected", i + 1);
                    }
                }
                self.cursor = (i + 1) % len;
                return;
            }
        }
    }

    pub(in crate::p2p) fn observe<B: NetworkBehaviour>(
        &mut self,
        swarm: &mut Swarm<B>,
        event: &SwarmEvent<B::ToSwarm>,
        now: Instant,
    ) {
        match event {
            SwarmEvent::ConnectionEstablished { connection_id, .. }
            | SwarmEvent::OutgoingConnectionError { connection_id, .. } => {
                // A different dial to the same peer cannot complete ours.
                if let Some((i, c)) = self
                    .candidates
                    .iter_mut()
                    .enumerate()
                    .find(|(_, c)| c.in_flight == Some(*connection_id))
                {
                    c.in_flight = None;
                    if let SwarmEvent::OutgoingConnectionError { error, .. } = event {
                        if !swarm.is_connected(&c.bootstrap.peer) {
                            c.retry_after_failure(now);
                        }
                        let reason = match error {
                            DialError::WrongPeerId { .. } => "peer_id_mismatch",
                            _ => "connection_failed",
                        };
                        eprintln!("[HOST-NAT] Relay candidate {} {reason}", i + 1);
                    }
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                if let Some(c) = self
                    .candidates
                    .iter_mut()
                    .find(|c| c.bootstrap.peer == *peer_id && c.in_flight.is_none())
                {
                    c.retry_after_failure(now);
                }
            }
            _ => {}
        }
        if let Some(i) = self.active {
            let c = &mut self.candidates[i];
            if c.reservation.observe(swarm, event, now) {
                // A transport that repeatedly closes before reservation is
                // still failing. Only a verified reservation resets its delay.
                c.bootstrap.delay = INITIAL_RETRY;
            }
            if c.reservation.listener_id().is_none() {
                self.advance(i);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{build_hosting_swarm, HostingBehaviour};
    use super::*;
    use futures::StreamExt;
    use libp2p::{identity::Keypair, relay};

    pub(super) fn route(peer: PeerId) -> String {
        format!("/ip4/127.0.0.1/tcp/12345/p2p/{peer}")
    }

    #[test]
    fn bounded_unique_pins_only() {
        let now = Instant::now();
        let local = PeerId::random();
        let a = PeerId::random();
        let b = PeerId::random();
        let valid = format!("{};{}", route(a), route(b));
        assert_eq!(
            RelayPool::new(&valid, local, now).unwrap().candidates.len(),
            2
        );
        for invalid in [
            "".to_owned(),
            format!("{};", route(a)),
            format!("{};{}", route(a), route(a)),
            format!("{};{}", route(a), route(local)),
            format!("{};/ip4/127.0.0.1/tcp/12345", route(a)),
            (0..9)
                .map(|_| route(PeerId::random()))
                .collect::<Vec<_>>()
                .join(";"),
            format!("{};/ip4/127.0.0.1/tcp/12346/p2p/{a}", route(a)),
        ] {
            assert!(RelayPool::new(&invalid, local, now).is_err());
        }
    }

    pub(super) async fn make_relay(deny: bool) -> (Swarm<HostingBehaviour>, Multiaddr) {
        let mut s = build_hosting_swarm(Keypair::generate_ed25519())
            .await
            .unwrap();
        let id = *s.local_peer_id();
        if deny {
            s.behaviour_mut().relay_server = relay::Behaviour::new(
                id,
                relay::Config {
                    max_reservations: 0,
                    ..Default::default()
                },
            );
        }
        s.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let addr = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = s.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        s.add_external_address(addr.clone());
        (s, addr.with(libp2p::multiaddr::Protocol::P2p(id)))
    }

    async fn exercise(deny_first: bool) {
        use std::time::Duration;
        let (mut a, aa) = make_relay(deny_first).await;
        let (mut b, ba) = make_relay(false).await;
        let a_id = *a.local_peer_id();
        let b_id = *b.local_peer_id();
        let mut c = build_hosting_swarm(Keypair::generate_ed25519())
            .await
            .unwrap();
        let client_id = *c.local_peer_id();
        c.dial(aa.clone()).unwrap();
        // Establish the first configured connection before driving the pool.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    _ = a.select_next_some() => {}
                    e = c.select_next_some() => if matches!(e, SwarmEvent::ConnectionEstablished{peer_id,..} if peer_id == a_id) {break;}
                }
            }
        }).await.unwrap();
        let mut pool = RelayPool::new(&format!("{aa};{ba}"), client_id, Instant::now()).unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        let mut first_ready = false;
        let mut first_attempted = false;
        let mut lost = false;
        let mut a_online = true;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                tokio::select! {
                    _ = tick.tick() => { pool.tick(&mut c, Instant::now()); first_attempted |= pool.active == Some(0); }
                    _ = a.select_next_some(), if a_online => {},
                    _ = b.select_next_some() => {},
                    e = c.select_next_some() => {
                        pool.observe(&mut c,&e,Instant::now());
                        if matches!(e, SwarmEvent::ConnectionClosed{peer_id,num_established:0,..} if peer_id == a_id) {lost=true;}
                        assert!(pool.candidates.iter().filter(|slot| slot.reservation.listener_id().is_some()).count() <= 1);
                        if let Some(i) = pool.active {
                            let r=&pool.candidates[i].reservation;
                            if r.listener.as_ref().is_some_and(|l| !l.addresses.is_empty()) {
                                if r.peer() == a_id {
                                    assert!(!deny_first);
                                    if !first_ready {
                                        first_ready = true;
                                        a.disconnect_peer_id(client_id).unwrap();
                                        // Keep polling until disconnect reaches the client; then stop A.
                                    }
                                } else if r.peer() == b_id {
                                    assert!(first_attempted);
                                    if !deny_first { assert!(first_ready && lost); }
                                    assert_eq!(i,1);
                                    break;
                                }
                            }
                        }
                        if lost && !deny_first {a_online=false;}
                    }
                }
            }
        }).await.expect("bounded relay fallback");
    }

    #[tokio::test]
    async fn actual_refusal_rotates_to_second_pinned_relay() {
        exercise(true).await;
    }

    #[tokio::test]
    async fn actual_disconnect_rotates_to_second_pinned_relay() {
        exercise(false).await;
    }
    #[tokio::test]
    async fn silent_first_endpoint_does_not_block_second() {
        use std::{net::TcpListener, time::Duration};
        // The TCP listener intentionally never accepts or conducts Noise.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let silent_pin = PeerId::random();
        let aa = format!(
            "/ip4/127.0.0.1/tcp/{}/p2p/{silent_pin}",
            silent.local_addr().unwrap().port()
        );
        let (mut b, ba) = make_relay(false).await;
        let b_id = *b.local_peer_id();
        let mut c = build_hosting_swarm(Keypair::generate_ed25519())
            .await
            .unwrap();
        let mut pool =
            RelayPool::new(&format!("{aa};{ba}"), *c.local_peer_id(), Instant::now()).unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                tokio::select! {
                    _ = tick.tick() => pool.tick(&mut c, Instant::now()),
                    _ = b.select_next_some() => {},
                    e = c.select_next_some() => {
                        pool.observe(&mut c, &e, Instant::now());
                        assert!(!c.is_connected(&silent_pin));
                        if let Some(i) = pool.active {
                            let r = &pool.candidates[i].reservation;
                            if r.listener.as_ref().is_some_and(|l|!l.addresses.is_empty()) {
                                assert_eq!(r.peer(), b_id);
                                let listener_id = r.listener_id().unwrap();
                                // Synthetic stale event must not drop the real listener.
                                let stale = SwarmEvent::ListenerClosed { listener_id: libp2p::core::transport::ListenerId::next(), addresses: Vec::new(), reason:Ok(()) };
                                pool.observe(&mut c, &stale, Instant::now());
                                assert_eq!(pool.active, Some(i));
                                assert_eq!(pool.candidates[i].reservation.listener_id(), Some(listener_id));
                                break;
                            }
                        }
                    }
                }
            }
        }).await.expect("silent endpoint must not block fallback");
        drop(silent);
    }
}

#[cfg(test)]
mod physical_lab;
#[cfg(test)]
mod retry_tests;
