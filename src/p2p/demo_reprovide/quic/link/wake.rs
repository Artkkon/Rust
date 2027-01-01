//! Shorten a sleeping roaming or preferred LAN retry on an interface event.
//! The existing wildcard TCP listener supplies the notifications. Neither an
//! address nor a new dial target crosses into the neighbour task.
use super::{live, stun, Approval, Error, NodeLink, Scope};
use libp2p::{core::transport::ListenerId, multiaddr::Protocol, swarm::SwarmEvent};
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    sync::watch,
    time::{sleep, Instant},
};

const MIN_DELAY: Duration = Duration::from_secs(8);
const STABLE: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(60);

enum Interest {
    Roaming,
    Local(Ipv4Addr),
}

#[derive(Default)]
pub(crate) struct Interfaces(Option<(Interest, watch::Sender<bool>)>);

pub(super) type Subscription = (Wake, live::CheckRequests);

impl Interfaces {
    pub(super) fn subscribe(&mut self, link: &NodeLink) -> Option<Subscription> {
        if !matches!(link.scope, Scope::Wan) || !link.roaming || link.backup.is_some() {
            return None;
        }
        Some(self.listen(Interest::Roaming))
    }

    pub(super) fn subscribe_lan(&mut self, ip: Ipv4Addr) -> Subscription {
        self.listen(Interest::Local(ip))
    }

    fn listen(&mut self, interest: Interest) -> Subscription {
        let (send, events) = watch::channel(false);
        self.0 = Some((interest, send));
        let (checks, requests) = live::FileChecks::channel();
        (
            Wake {
                events,
                checks,
                until: None,
            },
            requests,
        )
    }

    pub(crate) fn observe<T>(&self, tcp: ListenerId, event: &SwarmEvent<T>) {
        let Some((interest, send)) = &self.0 else {
            return;
        };
        let (addr, up) = match event {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if *listener_id == tcp => (address, true),
            SwarmEvent::ExpiredListenAddr {
                listener_id,
                address,
            } if *listener_id == tcp => (address, false),
            SwarmEvent::ListenerClosed { listener_id, .. } if *listener_id == tcp => {
                let _ = send.send(false);
                return;
            }
            _ => return,
        };
        let mut parts = addr.iter();
        let (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(_)), None) =
            (parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let relevant = match interest {
            Interest::Roaming => stun::wan_bind(ip),
            Interest::Local(expected) => ip == *expected,
        };
        if relevant {
            let _ = send.send(up);
        }
    }
}

pub(super) struct Wake {
    events: watch::Receiver<bool>,
    checks: live::FileChecks,
    until: Option<Instant>,
}

impl Wake {
    pub(super) fn advanced(&mut self) {
        self.until = Some(Instant::now() + COOLDOWN);
    }

    fn arm(
        &self,
        delay: Duration,
    ) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
        if delay < MIN_DELAY || self.until.is_some_and(|until| Instant::now() < until) {
            return None;
        }
        // Ignore the startup enumeration and events from a previous wait,
        // a running connection, a dial or a different approval.
        let mut events = self.events.clone();
        events.borrow_and_update();
        Some(Self::ready(events, self.checks.clone()))
    }

    async fn ready(mut events: watch::Receiver<bool>, checks: live::FileChecks) {
        let mut up = false;
        loop {
            tokio::select! {
                biased;
                result = events.changed() => {
                    if result.is_err() {
                        return std::future::pending().await;
                    }
                    up = *events.borrow_and_update();
                }
                _ = sleep(STABLE), if up => {
                    // Ask the single file watcher for a new read. Any change
                    // during that read invalidates this particular wake-up.
                    if checks.check().await.is_ok() && matches!(events.has_changed(), Ok(false)) {
                        return;
                    }
                    up = false;
                }
            }
        }
    }
}

// The selector may poll a different path many times while this pause is
// pending. Keep the deadline, stability window and checkpoint in one future.
// Only an early start returns the deadline it interrupted.
pub(super) fn pause(
    wake: Option<&Wake>,
    delay: Duration,
) -> impl std::future::Future<Output = Option<Instant>> + Send + 'static {
    let timer = sleep(delay);
    let deadline = timer.deadline();
    let signal = wake.and_then(|w| w.arm(delay));
    async move {
        let Some(signal) = signal else {
            timer.await;
            return None;
        };
        tokio::select! {
            biased;
            _ = timer => None,
            _ = signal => Some(deadline),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reason {
    ApprovalChanged,
    Timer,
    Interface,
}

// Only an approval change resets Progress. Link failures, peer epochs and the
// normal retry counter survive an early wake. A slow check cannot delay the
// original timer and a withdrawal has priority even if both are ready.
pub(super) async fn wait(
    remote: &mut watch::Receiver<Option<Approval>>,
    wake: Option<&mut Wake>,
    delay: Duration,
) -> Result<Reason, Error> {
    let wake = wake.filter(|_| remote.borrow().is_some());
    let pause = pause(wake.as_deref(), delay);
    tokio::select! {
        biased;
        result = remote.changed() => {
            result?;
            Ok(Reason::ApprovalChanged)
        }
        interrupted = pause => {
            if let Some(wake) = wake.filter(|_| interrupted.is_some()) {
                wake.advanced();
                Ok(Reason::Interface)
            } else {
                Ok(Reason::Timer)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::{observe_checked, Backup, Pin};
    use super::*;
    use libp2p::identity::Keypair;
    use tokio::time::timeout;

    const LONG: Duration = Duration::from_secs(60);

    fn link() -> NodeLink {
        NodeLink {
            peer: Keypair::generate_ed25519().public().to_peer_id(),
            path: "unused".into(),
            scope: Scope::Wan,
            roaming: true,
            backup: None,
        }
    }

    fn approval(link: &NodeLink) -> Approval {
        Approval::direct(Pin {
            peer: link.peer,
            addr: "/ip4/192.0.2.3/udp/6001/quic-v1".parse().unwrap(),
        })
    }

    fn added(id: ListenerId, address: &str) -> SwarmEvent<()> {
        SwarmEvent::NewListenAddr {
            listener_id: id,
            address: address.parse().unwrap(),
        }
    }

    #[test]
    fn preferred_lan_filters_the_exact_bind_before_notifying_the_selector() {
        let mut iface = Interfaces::default();
        let (mut wake, _requests) = iface.subscribe_lan("10.2.3.4".parse().unwrap());
        let tcp = ListenerId::next();
        let host = "/ip4/10.2.3.4/tcp/4100";
        iface.observe(tcp, &added(ListenerId::next(), host));
        for other in [
            "/ip4/10.2.3.5/tcp/4100",
            "/ip4/100.64.10.2/tcp/4100",
            "/ip4/10.2.3.4/tcp/5100/ws",
            "/ip4/10.2.3.4/udp/4100/quic-v1",
        ] {
            iface.observe(tcp, &added(tcp, other));
        }
        assert!(!wake.events.has_changed().unwrap());
        iface.observe(tcp, &added(tcp, host));
        assert!(*wake.events.borrow_and_update());
        let lost = |addr: &str| SwarmEvent::<()>::ExpiredListenAddr {
            listener_id: tcp,
            address: addr.parse().unwrap(),
        };
        iface.observe(tcp, &lost("/ip4/10.2.3.5/tcp/4100"));
        assert!(!wake.events.has_changed().unwrap());
        iface.observe(tcp, &lost(host));
        assert!(!*wake.events.borrow_and_update());
    }

    #[test]
    fn only_direct_roaming_accepts_private_or_shared_tcp_events_from_the_host_listener() {
        let mut iface = Interfaces::default();
        let mut config = link();
        config.roaming = false;
        assert!(iface.subscribe(&config).is_none());
        config.roaming = true;
        config.backup = Some(Backup::MeetDual);
        assert!(iface.subscribe(&config).is_none());
        config.backup = None;
        config.scope = Scope::Loopback;
        assert!(iface.subscribe(&config).is_none());
        let (mut wake, _requests) = iface.subscribe(&link()).unwrap();
        let id = ListenerId::next();
        let address = "/ip4/192.168.10.5/tcp/4100";
        iface.observe(id, &added(ListenerId::next(), address));
        for other in [
            "/ip4/127.0.0.1/tcp/4100",
            "/ip4/169.254.1.1/tcp/4100",
            "/ip4/192.0.2.3/tcp/4100",
            "/ip6/::1/tcp/4100",
            "/ip4/10.0.0.5/tcp/4100/ws",
            "/ip4/10.0.0.5/udp/4100/quic-v1",
        ] {
            iface.observe(id, &added(id, other));
        }
        assert!(!wake.events.has_changed().unwrap());
        for addr in [address, "/ip4/100.64.10.2/tcp/4100"] {
            iface.observe(id, &added(id, addr));
            assert!(*wake.events.borrow_and_update());
            iface.observe(
                id,
                &SwarmEvent::<()>::ExpiredListenAddr {
                    listener_id: id,
                    address: addr.parse().unwrap(),
                },
            );
            assert!(!*wake.events.borrow_and_update());
        }
    }

    #[tokio::test]
    async fn losing_lan_during_the_file_check_keeps_the_original_retry_deadline() {
        let mut iface = Interfaces::default();
        let (wake, mut requests) = iface.subscribe_lan("10.2.3.4".parse().unwrap());
        let tcp = ListenerId::next();
        let host = "/ip4/10.2.3.4/tcp/4100";
        let start = Instant::now();
        let retry = pause(Some(&wake), MIN_DELAY);
        tokio::pin!(retry);
        iface.observe(tcp, &added(tcp, host));
        let exercise = async {
            let ack = tokio::select! {
                ack = requests.recv() => ack.unwrap(),
                _ = &mut retry => panic!("retry before the check"),
            };
            iface.observe(
                tcp,
                &SwarmEvent::<()>::ExpiredListenAddr {
                    listener_id: tcp,
                    address: host.parse().unwrap(),
                },
            );
            ack.send(()).unwrap();
            assert!(retry.await.is_none());
            assert!(start.elapsed() >= MIN_DELAY);
        };
        timeout(MIN_DELAY + Duration::from_secs(1), exercise)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_burst_advances_only_one_retry_after_the_same_file_is_checked() {
        let mut iface = Interfaces::default();
        let mut config = link();
        let dir = tempfile::tempdir().unwrap();
        config.path = dir.path().join("approved");
        let grant = approval(&config);
        std::fs::write(&config.path, grant.direct.full().to_string()).unwrap();
        let (mut wake, requests) = iface.subscribe(&config).unwrap();
        let (tx, mut rx) = watch::channel(None);
        let watcher = observe_checked(
            config.path,
            config.peer,
            config.scope,
            None,
            tx,
            false,
            Some(requests),
        );
        let trial = async {
            rx.changed().await.unwrap();
            let id = ListenerId::next();
            let up = added(id, "/ip4/10.1.1.3/tcp/4100");
            // Enumeration before a sleeping retry is not a reason to dial.
            iface.observe(id, &up);
            let start = Instant::now();
            let reason = async {
                let retry = wait(&mut rx, Some(&mut wake), LONG);
                tokio::pin!(retry);
                assert!(futures::poll!(&mut retry).is_pending());
                for _ in 0..5 {
                    iface.observe(id, &up);
                }
                retry.await.unwrap()
            }
            .await;
            assert_eq!(reason, Reason::Interface);
            assert!(start.elapsed() >= STABLE);
            assert_eq!(rx.borrow().as_ref(), Some(&grant));
            assert!(wake.until.unwrap() > start + COOLDOWN);
            let retry = wait(&mut rx, Some(&mut wake), LONG);
            tokio::pin!(retry);
            assert!(futures::poll!(&mut retry).is_pending());
            iface.observe(id, &up);
            assert!(timeout(STABLE + Duration::from_millis(300), retry)
                .await
                .is_err());
        };
        tokio::select! {
            _ = watcher => panic!("watcher exited"),
            result = timeout(Duration::from_secs(12),trial) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn withdrawal_wins_even_with_an_in_flight_wake_checkpoint() {
        let mut iface = Interfaces::default();
        let config = link();
        let (mut wake, mut requests) = iface.subscribe(&config).unwrap();
        let (tx, mut rx) = watch::channel(Some(approval(&config)));
        let id = ListenerId::next();
        let change = async {
            let retry = wait(&mut rx, Some(&mut wake), LONG);
            tokio::pin!(retry);
            assert!(futures::poll!(&mut retry).is_pending());
            iface.observe(id, &added(id, "/ip4/10.8.0.5/tcp/4100"));
            let ack = tokio::select! {
                a=requests.recv()=>a.unwrap(),
                _=&mut retry=>panic!("advanced without reading the file"),
            };
            tx.send(None).unwrap();
            ack.send(()).unwrap();
            assert_eq!(retry.await.unwrap(), Reason::ApprovalChanged);
        };
        timeout(Duration::from_secs(7), change).await.unwrap();
        assert!(wake.until.is_none());
        assert!(rx.borrow().is_none());
    }

    #[tokio::test]
    async fn local_change_wakes_a_real_roaming_retry_and_only_heartbeat_confirms_it() {
        use super::super::{quic_addr, supervise, supervise_node, Candidate, Mode, TEST_STATUS};
        use std::{fs, net::Ipv4Addr};
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let left = Candidate::reserve(0, true).await.unwrap();
        let right = Candidate::reserve(0, true).await.unwrap();
        let port = left.bind.port();
        let other_port = right.bind.port();
        let here = Pin {
            peer: a.public().to_peer_id(),
            addr: quic_addr(left.public),
        };
        let there = Pin {
            peer: b.public().to_peer_id(),
            addr: quic_addr(right.public),
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");
        let contact = there.full().to_string();
        fs::write(&path, &contact).unwrap();

        // Simulate only the TCP interface event. Use real loopback sockets,
        // the regular file observer and the original retry schedule.
        let mut iface = Interfaces::default();
        let (wake, requests) = iface.subscribe(&link()).unwrap();
        let (tx, mut remote) = watch::channel(None);
        let watcher = observe_checked(
            path.clone(),
            there.peer,
            Scope::Loopback,
            None,
            tx,
            false,
            Some(requests),
        );
        let trial = async {
            remote.changed().await.unwrap();
            let mode = Mode::Node {
                roaming: true,
                backup: None,
            };
            let ip = Some(Ipv4Addr::LOCALHOST);
            let (events, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let local = TEST_STATUS.scope(
                events,
                supervise_node(&a, port, ip, remote, mode, None, Some(wake)),
            );
            let (_hold, peer) = watch::channel(Some(Approval::direct(here)));
            let exercise = async {
                // Three bind failures put this node in the eight-second wait.
                for _ in 0..3 {
                    assert_eq!(rx.recv().await, Some("reconnecting"));
                }
                let id = ListenerId::next();
                let up = added(id, "/ip4/10.1.1.3/tcp/4100");
                let started = Instant::now();
                drop((left, right));
                iface.observe(id, &up);
                let partner = supervise(&b, other_port, ip, peer, mode);
                let verify = async {
                    assert_eq!(rx.recv().await, Some("connecting"));
                    assert!(started.elapsed() >= STABLE);
                    assert_eq!(rx.recv().await, Some("verified"));
                    assert!(started.elapsed() < MIN_DELAY);
                    iface.observe(id, &up);
                    assert_eq!(rx.recv().await, Some("verified"));
                    assert!(fs::read_to_string(&path).unwrap() == contact);
                };
                tokio::select! {
                    _=partner => panic!("partner exited"),
                    _=verify => {}
                }
            };
            tokio::select! {
                _=local => panic!("supervisor exited"),
                _=exercise => {}
            }
        };
        tokio::select! {
            _ = watcher => panic!("watcher exited"),
            result = timeout(Duration::from_secs(23),trial) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn startup_expiration_and_missing_approval_cannot_schedule_a_dial() {
        let mut iface = Interfaces::default();
        let config = link();
        let (mut wake, mut checks) = iface.subscribe(&config).unwrap();
        let id = ListenerId::next();
        let addr = "/ip4/10.10.10.1/tcp/4100";
        let up = added(id, addr);
        for case in ["startup", "expired", "missing", "short"] {
            let approved = (case != "missing").then(|| approval(&config));
            let (tx, mut rx) = watch::channel(approved);
            iface.observe(id, &up);
            let delay = if case == "short" {
                Duration::from_secs(4)
            } else {
                LONG
            };
            let retry = wait(&mut rx, Some(&mut wake), delay);
            tokio::pin!(retry);
            assert!(futures::poll!(&mut retry).is_pending());
            if case != "startup" {
                iface.observe(id, &up);
            }
            if case == "expired" {
                assert!(futures::poll!(&mut retry).is_pending());
                iface.observe(
                    id,
                    &SwarmEvent::<()>::ExpiredListenAddr {
                        listener_id: id,
                        address: addr.parse().unwrap(),
                    },
                );
            }
            tokio::select! {
                _=&mut retry=>panic!("premature retry for {case}"),
                _=checks.recv()=>panic!("unexpected wake check for {case}"),
                _=sleep(STABLE+Duration::from_millis(150))=>{}
            }
            tx.send_replace(None);
            assert_eq!(retry.await.unwrap(), Reason::ApprovalChanged);
        }
    }
}
