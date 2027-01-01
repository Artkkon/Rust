//! Shorten a sleeping roaming retry after a local interface comes up.
//! The existing wildcard TCP listener supplies the notifications. Neither an
//! address nor a new dial target crosses into the neighbour task.
use super::{live, stun, Approval, Error, NodeLink, Scope};
use libp2p::{core::transport::ListenerId, multiaddr::Protocol, swarm::SwarmEvent};
use std::time::Duration;
use tokio::{
    sync::watch,
    time::{sleep, Instant},
};

const MIN_DELAY: Duration = Duration::from_secs(8);
const STABLE: Duration = Duration::from_secs(2);
const COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Interfaces(Option<watch::Sender<bool>>);

pub(super) type Subscription = (Wake, live::CheckRequests);

impl Interfaces {
    pub(super) fn subscribe(&mut self, link: &NodeLink) -> Option<Subscription> {
        if !matches!(link.scope, Scope::Wan) || !link.roaming || link.backup.is_some() {
            return None;
        }
        let (send, events) = watch::channel(false);
        self.0 = Some(send);
        let (checks, requests) = live::FileChecks::channel();
        Some((
            Wake {
                events,
                checks,
                until: None,
            },
            requests,
        ))
    }

    pub(crate) fn observe<T>(&self, tcp: ListenerId, event: &SwarmEvent<T>) {
        let Some(send) = &self.0 else { return };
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
        if matches!((parts.next(), parts.next(), parts.next()),
            (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(_)), None) if stun::wan_bind(ip))
        {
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
    async fn ready(&mut self) {
        // Ignore the startup enumeration and events from a previous wait,
        // a running connection, a dial or a different approval.
        self.events.borrow_and_update();
        let mut up = false;
        loop {
            tokio::select! {
                biased;
                result = self.events.changed() => {
                    if result.is_err() {
                        return std::future::pending().await;
                    }
                    up = *self.events.borrow_and_update();
                }
                _ = sleep(STABLE), if up => {
                    // Ask the single file watcher for a new read. Any change
                    // during that read invalidates this particular wake-up.
                    if self.checks.check().await.is_ok() && matches!(self.events.has_changed(), Ok(false)) {
                        return;
                    }
                    up = false;
                }
            }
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
    let enabled = wake.filter(|w| {
        delay >= MIN_DELAY
            && w.until.is_none_or(|t| Instant::now() >= t)
            && remote.borrow().is_some()
    });
    tokio::select! {
        biased;
        result = remote.changed() => {
            result?;
            Ok(Reason::ApprovalChanged)
        }
        _ = sleep(delay) => Ok(Reason::Timer),
        wake = async {
            let Some(wake) = enabled else { return std::future::pending().await };
            wake.ready().await;
            wake
        } => {
            wake.until = Some(Instant::now() + COOLDOWN);
            Ok(Reason::Interface)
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
