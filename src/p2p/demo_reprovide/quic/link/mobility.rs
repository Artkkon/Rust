//! Direct, in-memory continuity for a single operator approval. A meeting
//! can suggest one dial target. Only a direct QUIC connection and a fresh
//! heartbeat can commit a direct path.
use super::{fresh_reply, quic_addr, Nonce, Pin};
use libp2p::{core::ConnectedPoint, multiaddr::Protocol, PeerId, StreamProtocol};
use serde::{Deserialize, Serialize};
use std::net::SocketAddrV4;
use tokio::time::Instant;

const FIXED: StreamProtocol = StreamProtocol::new("/decentral-host/wan-heartbeat/1.0.0");
const ROAM: StreamProtocol = StreamProtocol::new("/decentral-host/wan-heartbeat/2.0.0");

// Preserve v1's bare echo byte array on the wire. v2 additionally carries
// the responder's random approval epoch, inside authenticated QUIC only.
// The epoch distinguishes restarts. It grants no permissions.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Pong {
    Fixed(Nonce),
    Roaming([Nonce; 2]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Local {
    pub bind: SocketAddrV4,
    pub public: SocketAddrV4,
}

struct Verified {
    original: libp2p::Multiaddr,
    local: Local,
    remote: Pin,
    epoch: Nonce,
}

pub(super) struct Route {
    epoch: Option<Nonce>,
    last: Option<Verified>,
    required_epoch: Option<Nonce>,
}

#[derive(Default, Debug, PartialEq)]
pub(super) struct Movement {
    pub local: bool,
    pub remote: bool,
}

impl Route {
    pub fn new(roaming: bool) -> Self {
        Self {
            epoch: roaming.then(rand::random),
            last: None,
            required_epoch: None,
        }
    }

    pub fn local_epoch(&self) -> Option<Nonce> {
        self.epoch
    }

    pub fn peer_epoch(&self) -> Option<Nonce> {
        self.last.as_ref().map(|v| v.epoch).or(self.required_epoch)
    }

    #[cfg(any(test, feature = "demo-quic-fixture"))]
    pub fn require_continuity(&mut self) -> Option<()> {
        self.required_epoch = Some(self.last.as_ref()?.epoch);
        Some(())
    }

    pub fn confirm_meeting(&mut self, epoch: Nonce, candidate: &Pin, target: &Pin) -> bool {
        let known = self.peer_epoch();
        if self.epoch.is_none()
            || candidate.peer != target.peer
            || known.map_or(candidate.addr != target.addr, |prior| prior != epoch)
        {
            return false;
        }
        self.required_epoch = Some(epoch);
        true
    }

    pub fn protocol(&self) -> StreamProtocol {
        if self.epoch.is_some() {
            ROAM
        } else {
            FIXED
        }
    }

    pub fn pong(&self, challenge: Nonce) -> Pong {
        match self.epoch {
            None => Pong::Fixed(challenge),
            Some(epoch) => Pong::Roaming([challenge, epoch]),
        }
    }

    pub fn target(&self, approved: &Pin) -> Pin {
        self.last.as_ref().map_or(approved, |v| &v.remote).clone()
    }

    pub fn has_confirmed_direct(&self) -> bool {
        self.last.is_some()
    }

    pub fn unchanged_pair(&self, port: u16, public: SocketAddrV4, pin: &Pin) -> bool {
        self.last.as_ref().is_some_and(|last| {
            last.local.bind.port() == port
                && last.local.public == public
                && last.original == pin.addr
                && last.remote == *pin
        })
    }

    pub fn local_changed(&self, local: Local) -> bool {
        self.last.as_ref().is_some_and(|v| v.local != local)
    }

    pub fn candidate(
        &self,
        target: &Pin,
        local: Local,
        peer: PeerId,
        endpoint: &ConnectedPoint,
    ) -> Option<Pin> {
        if peer != target.peer || endpoint.is_relayed() {
            return None;
        }
        let addr = endpoint.get_remote_address();
        if target.matches(peer, addr) {
            return Some(target.clone());
        }
        let previous = self.last.as_ref()?;
        if !endpoint.is_listener() || previous.remote.peer != peer {
            return None;
        }
        let full = addr.clone().with(Protocol::P2p(peer));
        let next = Pin::parse(&full.to_string(), local.bind.ip().is_loopback()).ok()?;
        if next.addr == quic_addr(local.public) || next.addr == quic_addr(local.bind) {
            return None;
        }
        Some(next)
    }

    // A verified circuit proves liveness only. No public socket, direct
    // approval epoch or learned destination is created or replaced here.
    pub fn confirm_relay<T: Eq>(
        &self,
        pending: &mut Option<(T, Nonce)>,
        id: T,
        pong: Pong,
        until: Instant,
    ) -> bool {
        let Pong::Roaming([echo, epoch]) = pong else {
            return false;
        };
        self.epoch.is_some()
            && fresh_reply(pending, id, echo, until, Instant::now())
            && self.last.as_ref().is_none_or(|v| v.epoch == epoch)
    }

    pub fn confirm<T: Eq>(
        &mut self,
        pending: &mut Option<(T, Nonce)>,
        id: T,
        pong: Pong,
        until: Instant,
        local: Local,
        remote: &Pin,
    ) -> Option<Movement> {
        let (echo, epoch) = match (self.epoch, pong) {
            (None, Pong::Fixed(echo)) => (echo, None),
            (Some(_), Pong::Roaming([echo, epoch])) => (echo, Some(epoch)),
            _ => return None,
        };
        if !fresh_reply(pending, id, echo, until, Instant::now()) {
            return None;
        }
        let mut moved = Movement::default();
        if let Some(epoch) = epoch {
            if self.required_epoch.is_some_and(|prior| prior != epoch) {
                return None;
            }
            if let Some(v) = &self.last {
                // A restart is acceptable at the unchanged, explicitly pinned
                // address. A learned path never authorizes a different run.
                let at_original = v.remote.addr == v.original && remote.addr == v.original;
                if remote.peer != v.remote.peer || (epoch != v.epoch && !at_original) {
                    return None;
                }
                moved.local = v.local.public != local.public;
                moved.remote = v.remote.addr != remote.addr;
            }
            let original = self
                .last
                .as_ref()
                .map_or(&remote.addr, |v| &v.original)
                .clone();
            self.last = Some(Verified {
                original,
                local,
                remote: remote.clone(),
                epoch,
            });
        }
        Some(moved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::{
        core::{transport::PortUse, Endpoint},
        identity::Keypair,
    };
    use std::{net::Ipv4Addr, time::Duration};

    const ECHO: Nonce = [1; 16];
    const RUN: Nonce = [2; 16];

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    fn local() -> Local {
        Local {
            bind: "10.0.0.1:5000".parse().unwrap(),
            public: "192.0.2.1:5000".parse().unwrap(),
        }
    }

    fn initial() -> Pin {
        Pin {
            peer: peer(),
            addr: quic_addr("192.0.2.2:6100".parse().unwrap()),
        }
    }

    fn inbound(addr: &str) -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: quic_addr(local().bind),
            send_back_addr: quic_addr(addr.parse().unwrap()),
        }
    }

    fn prove(route: &mut Route, pin: &Pin, echo: Nonce, epoch: Nonce) -> Option<Movement> {
        route.confirm(
            &mut Some((8, ECHO)),
            8,
            Pong::Roaming([echo, epoch]),
            Instant::now() + Duration::from_secs(2),
            local(),
            pin,
        )
    }

    #[test]
    fn only_a_current_response_can_promote_a_new_address() {
        let pin = initial();
        let mut route = Route::new(true);
        let incoming = inbound("198.51.100.8:7331");
        assert!(route
            .candidate(&pin, local(), pin.peer, &incoming)
            .is_none());
        assert_eq!(
            prove(&mut route, &pin, ECHO, RUN),
            Some(Movement::default())
        );
        let next = route.candidate(&pin, local(), pin.peer, &incoming).unwrap();
        assert_eq!(route.target(&pin).addr, pin.addr);
        assert!(prove(&mut route, &next, [3; 16], RUN).is_none());
        assert!(prove(&mut route, &next, ECHO, [9; 16]).is_none());
        assert!(route
            .confirm(
                &mut Some((1, ECHO)),
                1,
                Pong::Fixed(ECHO),
                Instant::now() + Duration::from_secs(2),
                local(),
                &next
            )
            .is_none());
        assert_eq!(route.target(&pin).addr, pin.addr);
        assert!(prove(&mut route, &next, ECHO, RUN).unwrap().remote);
        assert_eq!(route.target(&pin).addr, next.addr);
        let changed = inbound("198.51.100.8:7332");
        let port = route.candidate(&next, local(), pin.peer, &changed).unwrap();
        assert!(prove(&mut route, &port, ECHO, RUN).unwrap().remote);
        assert_eq!(route.target(&pin).addr, port.addr);
        assert!(!route.local_changed(local()));
        let mut here = local();
        here.bind.set_ip(Ipv4Addr::new(10, 0, 1, 1));
        assert!(route.local_changed(here));
        // Revocation and reapproval start without any learned endpoint.
        let fresh = Route::new(true);
        assert_eq!(fresh.target(&pin).addr, pin.addr);
        assert!(fresh.candidate(&pin, local(), pin.peer, &changed).is_none());
    }

    #[test]
    fn prepared_change_requires_same_run_even_at_the_original_address() {
        let pin = initial();
        let mut route = Route::new(true);
        assert!(route.require_continuity().is_none());
        prove(&mut route, &pin, ECHO, RUN).unwrap();
        route.require_continuity().unwrap();
        assert!(prove(&mut route, &pin, ECHO, [7; 16]).is_none());
        assert_eq!(route.peer_epoch(), Some(RUN));
        prove(&mut route, &pin, ECHO, RUN).unwrap();
    }

    #[test]
    fn restart_is_allowed_at_the_original_approval_but_cannot_claim_a_learned_path() {
        let pin = initial();
        let mut route = Route::new(true);
        prove(&mut route, &pin, ECHO, RUN).unwrap();
        let second = [7; 16];
        prove(&mut route, &pin, ECHO, second).unwrap();
        let migrated = route
            .candidate(&pin, local(), pin.peer, &inbound("198.51.100.8:7331"))
            .unwrap();
        assert!(prove(&mut route, &migrated, ECHO, RUN).is_none());
        assert!(prove(&mut route, &migrated, ECHO, second).unwrap().remote);
        assert!(prove(&mut route, &migrated, ECHO, RUN).is_none());
        assert!(prove(&mut route, &pin, ECHO, RUN).is_none());
        assert_eq!(route.target(&pin).addr, migrated.addr);
    }

    #[test]
    fn unapproved_sources_and_outgoing_substitutions_never_change_a_route() {
        let pin = initial();
        let mut route = Route::new(true);
        prove(&mut route, &pin, ECHO, RUN).unwrap();
        let other = inbound("198.51.100.8:7331");
        assert!(route.candidate(&pin, local(), peer(), &other).is_none());
        for addr in [
            "127.0.0.1:8000",
            "192.168.1.1:7100",
            "0.0.0.0:8000",
            "169.254.1.1:4500",
            "192.0.2.1:5000",
            "192.0.2.8:22",
            "224.0.0.1:8000",
        ] {
            assert!(route
                .candidate(&pin, local(), pin.peer, &inbound(addr))
                .is_none());
        }
        let outbound = ConnectedPoint::Dialer {
            address: other.get_remote_address().clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        assert!(route
            .candidate(&pin, local(), pin.peer, &outbound)
            .is_none());
        assert_eq!(route.target(&pin).addr, pin.addr);
    }

    #[test]
    fn relay_proves_liveness_without_learning_or_replacing_a_direct_approval() {
        let pin = initial();
        let mut route = Route::new(true);
        let check = |route: &Route, epoch, when| {
            let mut pending = Some((1, ECHO));
            let success = route.confirm_relay(&mut pending, 1, Pong::Roaming([ECHO, epoch]), when);
            assert!(!route.confirm_relay(&mut pending, 1, Pong::Roaming([ECHO, epoch]), when));
            success
        };
        let future = Instant::now() + Duration::from_secs(4);
        assert!(check(&route, RUN, future));
        assert!(route.last.is_none());
        assert!(!check(&route, RUN, Instant::now()));
        prove(&mut route, &pin, ECHO, RUN).unwrap();
        assert!(!check(&route, [4; 16], future));
        assert!(check(&route, RUN, future));
        assert_eq!(route.target(&pin), pin);
        assert!(!Route::new(false).confirm_relay(
            &mut Some((1, ECHO)),
            1,
            Pong::Roaming([ECHO, RUN]),
            future
        ));
    }

    #[test]
    fn fixed_mode_never_learns_and_protocols_do_not_downgrade() {
        let pin = initial();
        let mut fixed = Route::new(false);
        assert_ne!(fixed.protocol(), Route::new(true).protocol());
        assert!(prove(&mut fixed, &pin, ECHO, RUN).is_none());
        assert!(fixed
            .confirm(
                &mut Some((1, ECHO)),
                1,
                Pong::Fixed(ECHO),
                Instant::now() + Duration::from_secs(2),
                local(),
                &pin
            )
            .is_some());
        assert!(fixed
            .candidate(&pin, local(), pin.peer, &inbound("198.51.100.8:7331"))
            .is_none());
        assert_eq!(
            serde_json::to_value(fixed.pong(ECHO)).unwrap(),
            serde_json::to_value(ECHO).unwrap()
        );
    }
}
