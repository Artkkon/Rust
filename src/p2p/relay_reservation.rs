//! Lifecycle of one explicitly configured circuit-relay reservation.
//! A successful listen_on only allocates a listener. The relay transport
//! produces NewListenAddr after a reservation response, correlated by listener ID.
use libp2p::{
    core::transport::ListenerId,
    multiaddr::Protocol,
    swarm::{NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, Swarm,
};
use std::collections::HashSet;
use std::time::{Duration, Instant};

const INITIAL_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(60);
const PENDING_TIMEOUT: Duration = Duration::from_secs(30);

struct ReservationListener {
    id: ListenerId,
    deadline: Instant,
    addresses: HashSet<Multiaddr>,
}

pub(super) struct RelayReservation {
    peer: PeerId,
    local: PeerId,
    route: Multiaddr,
    listener: Option<ReservationListener>,
    due: Instant,
    delay: Duration,
}

impl RelayReservation {
    pub(super) fn new(
        bootstrap: &Multiaddr,
        local: PeerId,
        now: Instant,
    ) -> Result<Self, &'static str> {
        let mut components: Vec<_> = bootstrap.iter().collect();
        let Some(Protocol::P2p(peer)) = components.pop() else {
            return Err("host-relay requires a bootstrap ending in a pinned PeerId");
        };
        if peer == local
            || components.is_empty()
            || components
                .iter()
                .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit))
        {
            return Err("host-relay requires a direct remote relay address");
        }
        Ok(Self {
            peer,
            local,
            route: bootstrap.clone().with(Protocol::P2pCircuit),
            listener: None,
            due: now,
            delay: INITIAL_RETRY,
        })
    }

    /// Drive only the explicitly pinned relay, reusing the node's existing
    /// bootstrap reconnection policy. A stalled reservation cannot block the loop.
    pub(super) fn tick<B: NetworkBehaviour>(&mut self, swarm: &mut Swarm<B>, now: Instant) {
        if let Some(id) = self.pending_timeout(now) {
            self.failed(id, now);
            swarm.remove_listener(id);
            eprintln!("[HOST-NAT] Relay confirmation timed out; retry scheduled");
        }
        if let Some(addr) = self.attempt(now, swarm.is_connected(&self.peer())) {
            println!("[HOST-NAT] Requesting reservation from pinned Relay");
            match swarm.listen_on(addr) {
                Ok(id) => self.started(id, now),
                Err(error) => {
                    self.request_failed(now);
                    eprintln!("[HOST-NAT] Relay listen failed; retry scheduled: {error}");
                }
            }
        }
    }

    /// True only on the first confirmation of the current listener.
    pub(super) fn observe<B: NetworkBehaviour>(
        &mut self,
        swarm: &mut Swarm<B>,
        event: &SwarmEvent<B::ToSwarm>,
        now: Instant,
    ) -> bool {
        match event {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } => {
                if self.confirmed(*listener_id, address, now) {
                    println!("[HOST-NAT] Relay reservation confirmed: {address}");
                    return true;
                }
            }
            SwarmEvent::ExpiredListenAddr {
                listener_id,
                address,
            } => {
                if self.expired(*listener_id, address, now) {
                    swarm.remove_listener(*listener_id);
                    eprintln!("[HOST-NAT] Relay address expired; retry scheduled");
                }
            }
            SwarmEvent::ListenerClosed {
                listener_id,
                reason,
                ..
            } => {
                if self.failed(*listener_id, now) {
                    eprintln!("[HOST-NAT] Relay listener closed; retry scheduled: {reason:?}");
                }
            }
            SwarmEvent::ListenerError { listener_id, error } => {
                if self.failed(*listener_id, now) {
                    swarm.remove_listener(*listener_id);
                    eprintln!("[HOST-NAT] Relay listener error; retry scheduled: {error}");
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } if *peer_id == self.peer => {
                if let Some(id) = self.listener_id() {
                    self.failed(id, now);
                    swarm.remove_listener(id);
                    eprintln!("[HOST-NAT] Relay disconnected; retry scheduled");
                }
            }
            _ => {}
        }
        false
    }

    pub(super) fn peer(&self) -> PeerId {
        self.peer
    }

    fn eligible(&self, now: Instant) -> bool {
        self.listener.is_none() && now >= self.due
    }

    pub(super) fn attempt(&self, now: Instant, connected: bool) -> Option<Multiaddr> {
        (connected && self.eligible(now)).then(|| self.route.clone())
    }

    pub(super) fn started(&mut self, id: ListenerId, now: Instant) {
        debug_assert!(self.listener.is_none());
        self.listener = Some(ReservationListener {
            id,
            deadline: now + PENDING_TIMEOUT,
            addresses: HashSet::new(),
        });
    }

    pub(super) fn request_failed(&mut self, now: Instant) {
        debug_assert!(self.listener.is_none());
        self.due = now + self.delay;
        self.delay = (self.delay * 2).min(MAX_RETRY);
    }

    fn matches_address(&self, address: &Multiaddr) -> bool {
        let mut components: Vec<_> = address.iter().collect();
        components.pop() == Some(Protocol::P2p(self.local))
            && components.pop() == Some(Protocol::P2pCircuit)
            && components.pop() == Some(Protocol::P2p(self.peer))
            && !components.is_empty()
            && !components
                .iter()
                .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit))
    }

    /// Return true only when the current reservation becomes usable for the first time.
    /// Additional addresses and renewals do not create a second listener.
    pub(super) fn confirmed(&mut self, id: ListenerId, address: &Multiaddr, now: Instant) -> bool {
        if !self.matches_address(address) {
            return false;
        }
        let Some(listener) = self.listener.as_mut().filter(|l| l.id == id) else {
            return false;
        };
        let first = listener.addresses.is_empty();
        if first && now >= listener.deadline {
            return false;
        }
        listener.addresses.insert(address.clone());
        if first {
            self.delay = INITIAL_RETRY;
        }
        first
    }

    pub(super) fn listener_id(&self) -> Option<ListenerId> {
        self.listener.as_ref().map(|l| l.id)
    }

    pub(super) fn pending_timeout(&self, now: Instant) -> Option<ListenerId> {
        self.listener
            .as_ref()
            .filter(|l| l.addresses.is_empty() && now >= l.deadline)
            .map(|l| l.id)
    }

    /// Only the current listener may invalidate this reservation. Stale events
    /// from a cancelled attempt cannot touch a replacement listener.
    pub(super) fn failed(&mut self, id: ListenerId, now: Instant) -> bool {
        if self.listener_id() != Some(id) {
            return false;
        }
        self.listener = None;
        self.request_failed(now);
        true
    }

    pub(super) fn expired(&mut self, id: ListenerId, address: &Multiaddr, now: Instant) -> bool {
        let Some(listener) = self.listener.as_mut().filter(|l| l.id == id) else {
            return false;
        };
        if listener.addresses.remove(address) && listener.addresses.is_empty() {
            return self.failed(id, now);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (RelayReservation, Multiaddr, Instant) {
        let local = PeerId::random();
        let peer = PeerId::random();
        let now = Instant::now();
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/12345/p2p/{peer}")
            .parse()
            .unwrap();
        let reservation = RelayReservation::new(&addr, local, now).unwrap();
        let confirmed = addr.with(Protocol::P2pCircuit).with(Protocol::P2p(local));
        (reservation, confirmed, now)
    }

    #[test]
    fn requires_direct_pinned_remote_relay() {
        let local = PeerId::random();
        let remote = PeerId::random();
        let now = Instant::now();
        let base: Multiaddr = "/ip4/127.0.0.1/tcp/12345".parse().unwrap();
        assert!(RelayReservation::new(&base, local, now).is_err());
        assert!(
            RelayReservation::new(&base.clone().with(Protocol::P2p(local)), local, now).is_err()
        );
        let nested = base
            .clone()
            .with(Protocol::P2p(remote))
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(PeerId::random()));
        assert!(RelayReservation::new(&nested, local, now).is_err());
        assert!(RelayReservation::new(&base.with(Protocol::P2p(remote)), local, now).is_ok());
    }

    #[test]
    fn pending_is_not_ready_and_unrelated_events_do_not_confirm() {
        let (mut r, addr, now) = fixture();
        assert!(r.attempt(now, false).is_none());
        assert!(r.attempt(now, true).is_some());
        let id = ListenerId::next();
        r.started(id, now);
        assert!(r.attempt(now, true).is_none());
        assert!(!r.confirmed(ListenerId::next(), &addr, now));
        let mut wrong = addr.clone();
        wrong.pop();
        wrong.push(Protocol::P2p(PeerId::random()));
        assert!(!r.confirmed(id, &wrong, now));
        assert_eq!(r.pending_timeout(now + PENDING_TIMEOUT), Some(id));
        assert!(!r.confirmed(id, &addr, now + PENDING_TIMEOUT));
        assert!(r.confirmed(id, &addr, now));
        assert!(!r.confirmed(id, &addr, now));
        assert!(r.pending_timeout(now + PENDING_TIMEOUT).is_none());
        assert!(r.attempt(now + PENDING_TIMEOUT, true).is_none());
    }

    #[test]
    fn timeout_or_failure_retries_without_accepting_stale_listener() {
        let (mut r, addr, now) = fixture();
        let old = ListenerId::next();
        r.started(old, now);
        let after = now + PENDING_TIMEOUT;
        assert_eq!(r.pending_timeout(after), Some(old));
        assert!(r.failed(old, after));
        assert!(r.attempt(after, true).is_none());
        assert!(r.attempt(after + INITIAL_RETRY, true).is_some());
        let new = ListenerId::next();
        r.started(new, after + INITIAL_RETRY);
        assert!(!r.failed(old, after));
        assert!(!r.confirmed(old, &addr, after));
        assert!(r.confirmed(new, &addr, after + INITIAL_RETRY));
        assert!(!r.expired(old, &addr, after));
        assert_eq!(r.listener_id(), Some(new));
    }

    #[test]
    fn bounded_backoff_resets_on_confirmation() {
        let (mut r, addr, mut now) = fixture();
        for seconds in [2, 4, 8, 16, 32, 60, 60] {
            assert!(r.attempt(now, true).is_some());
            r.request_failed(now);
            assert!(r
                .attempt(now + Duration::from_millis(seconds * 1000 - 1), true)
                .is_none());
            now += Duration::from_secs(seconds);
        }
        let id = ListenerId::next();
        r.started(id, now);
        assert!(r.confirmed(id, &addr, now));
        assert!(r.failed(id, now));
        assert!(r.attempt(now + INITIAL_RETRY, true).is_some());
    }

    #[test]
    fn multiple_addresses_keep_reservation_until_last_expires() {
        let (mut r, addr, now) = fixture();
        let other: Multiaddr = format!(
            "/ip4/127.0.0.2/tcp/12345/p2p/{}/p2p-circuit/p2p/{}",
            r.peer, r.local
        )
        .parse()
        .unwrap();
        let id = ListenerId::next();
        r.started(id, now);
        assert!(r.confirmed(id, &addr, now));
        assert!(!r.confirmed(id, &other, now));
        assert!(!r.expired(id, &addr, now));
        assert!(!r.expired(id, &addr, now));
        assert!(r.expired(id, &other, now));
        assert_eq!(r.listener_id(), None);
        assert!(r.attempt(now + INITIAL_RETRY, true).is_some());
    }
    // Actual HostingBehaviour and the same state adapter used by run_p2p_node.
    // A private loopback address is explicitly advertised for this test only.
    async fn exercise_relay(deny: bool) {
        use super::super::{build_hosting_swarm, BootstrapRetry};
        use futures::StreamExt;
        use libp2p::{identity::Keypair, relay};
        let mut relay = build_hosting_swarm(Keypair::generate_ed25519())
            .await
            .unwrap();
        let relay_peer = *relay.local_peer_id();
        if deny {
            relay.behaviour_mut().relay_server = relay::Behaviour::new(
                relay_peer,
                relay::Config {
                    max_reservations: 0,
                    ..Default::default()
                },
            );
        }
        relay
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = relay.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .expect("relay loopback listener");
        relay.add_external_address(address.clone());
        let pinned = address.with(Protocol::P2p(relay_peer));
        let mut client = build_hosting_swarm(Keypair::generate_ed25519())
            .await
            .unwrap();
        let client_peer = *client.local_peer_id();
        let mut state = RelayReservation::new(&pinned, client_peer, Instant::now()).unwrap();
        let mut bootstrap = BootstrapRetry::new(&pinned, client_peer, Instant::now())
            .unwrap()
            .unwrap();
        let mut interval = tokio::time::interval(Duration::from_millis(25));
        let mut first = None;
        let mut requested = false;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = Instant::now();
                        if let Some(opts) = bootstrap.take_attempt(now, client.is_connected(&relay_peer)) {
                            let _ = client.dial(opts);
                        }
                        state.tick(&mut client, now);
                        requested |= state.listener_id().is_some();
                    }
                    event = client.select_next_some() => {
                        let now = Instant::now();
                        if matches!(&event, SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } if *peer_id == relay_peer) {
                            bootstrap.connection_lost(now);
                        }
                        state.observe(&mut client, &event, now);
                        if let Some(listener) = state.listener.as_ref().filter(|l| !l.addresses.is_empty()) {
                            assert!(!deny, "denied reservation must never be ready");
                            match first {
                                None => {
                                    first = Some(listener.id);
                                    // Drop the actual authenticated connection at the relay.
                                    relay.disconnect_peer_id(client_peer).unwrap();
                                }
                                Some(id) if id != listener.id => {
                                    assert!(requested);
                                    println!("PASS fresh reservation after actual connection loss");
                                    break;
                                }
                                _ => {}
                            }
                        }
                        if deny && requested && state.listener.is_none() {
                            assert!(state.attempt(now, true).is_none());
                            println!("PASS refused reservation never confirmed; retry delayed");
                            break;
                        }
                    }
                    _ = relay.select_next_some() => {}
                }
            }
        }).await.expect("reservation test deadline");
    }

    #[tokio::test]
    async fn actual_hosting_behaviour_reconnects_and_reserves_again() {
        exercise_relay(false).await;
    }

    #[tokio::test]
    async fn actual_hosting_behaviour_refused_reservation_is_not_ready() {
        exercise_relay(true).await;
    }
}

#[cfg(test)]
mod physical_lab;

mod pool;
pub(super) use pool::RelayPool;
