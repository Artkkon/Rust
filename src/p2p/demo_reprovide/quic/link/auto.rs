//! Direct heartbeat failover for two independently approved paths.
//! The selector never forwards data, learns endpoints or writes an approval.
use super::{
    connected, observe_checked, observe_file, retry_delay, status, wake, Approval, Candidate, End,
    Error, Mode, NodeLink, Progress, PORT_WAIT,
};
use futures::future::BoxFuture;
use libp2p::{identity::Keypair, PeerId};
use std::{
    ffi::{OsStr, OsString},
    future::pending,
    net::Ipv4Addr,
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

pub(super) struct Pair {
    lan: NodeLink,
    wan: NodeLink,
    lan_port: u16,
    wan_port: u16,
}

impl Pair {
    pub(super) fn parse(
        me: PeerId,
        wan_port: u16,
        port: &OsStr,
        wan: [Option<OsString>; 4],
        lan: [Option<OsString>; 3],
    ) -> Option<Self> {
        let lan_port: u16 = port.to_str()?.parse().ok()?;
        if !(1024..=64535).contains(&wan_port)
            || lan_port < 1024
            || lan_port == wan_port
            || port != OsStr::new(&lan_port.to_string())
        {
            return None;
        }
        let lan = NodeLink::parse(me, [None, None, None, None], lan)?;
        let wan = NodeLink::parse(me, wan, [None, None, None])?;
        if lan.scope.bind_ip().is_none()
            || wan.roaming
            || wan.backup.is_some()
            || lan.peer != wan.peer
            || lan.path == wan.path
        {
            return None;
        }
        Some(Self {
            lan,
            wan,
            lan_port,
            wan_port,
        })
    }

    pub(super) fn subscribe(
        &self,
        interfaces: &mut wake::Interfaces,
    ) -> Option<wake::Subscription> {
        self.lan
            .scope
            .bind_ip()
            .map(|ip| interfaces.subscribe_lan(ip))
    }

    pub(super) async fn run(self, key: &Keypair, network: Option<wake::Subscription>) {
        let (lt, mut lr) = watch::channel(None);
        let (wt, mut wr) = watch::channel(None);
        let (wake, checks) = network.unzip();
        let mut lan = Leg::new(self.lan_port, self.lan.scope.bind_ip());
        lan.wake = wake;
        let wan = Leg::new(self.wan_port, self.wan.scope.bind_ip());
        let supervisor = async {
            status("waiting");
            // Do not race the LAN file read against a faster WAN file read.
            if tokio::try_join!(lr.changed(), wr.changed()).is_ok() {
                select_path(key, lan, wan, lr, wr).await;
            }
        };
        tokio::select! {
            _ = observe_checked(self.lan.path, self.lan.peer, self.lan.scope, None, lt, true, checks) => {},
            _ = observe_file(self.wan.path, self.wan.peer, self.wan.scope, None, wt, true) => {},
            _ = supervisor => {},
        }
    }
}

type Permit = watch::Receiver<Option<Approval>>;

// The channel belongs to exactly one connection. Dropping the attempt
// destroys its pending replies as well as the QUIC transport.
struct Attempt<'a> {
    run: BoxFuture<'a, Result<End, Error>>,
    proofs: watch::Receiver<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    Proof,
    Lost,
    Rejected,
}

impl Attempt<'_> {
    async fn next(&mut self) -> Event {
        tokio::select! {
            biased;
            // A closed connection takes priority over a queued heartbeat.
            result = &mut self.run => match result {
                Err(_) => Event::Lost,
                Ok(_) => Event::Rejected,
            },
            result = self.proofs.changed() => {
                if result.is_ok() && self.proofs.borrow().elapsed() < super::DEADLINE {
                    Event::Proof
                } else {
                    Event::Lost
                }
            }
        }
    }
}

struct Leg<'a> {
    port: u16,
    direct: Option<Ipv4Addr>,
    attempt: Option<Attempt<'a>>,
    wake: Option<wake::Wake>,
    pause: Option<BoxFuture<'static, bool>>,
    verified: bool,
    rejected: bool,
    failures: u32,
}

impl<'a> Leg<'a> {
    fn new(port: u16, direct: Option<Ipv4Addr>) -> Self {
        Self {
            port,
            direct,
            attempt: None,
            wake: None,
            pause: None,
            verified: false,
            rejected: false,
            failures: 0,
        }
    }

    fn reset(&mut self) {
        // A new approval drops the pending check but cannot reset the
        // interface cooldown or disconnect the single file watcher.
        self.pause = None;
        self.attempt = None;
        self.verified = false;
        self.rejected = false;
        self.failures = 0;
    }

    fn start(&mut self, key: &'a Keypair, permit: &Permit) {
        if self.attempt.is_some() || permit.borrow().is_none() {
            return;
        }
        let (tx, proofs) = watch::channel(Instant::now());
        let (port, direct) = (self.port, self.direct);
        let mut approval = permit.clone();
        let pause = if self.failures == 0 {
            Duration::ZERO
        } else {
            retry_delay(self.failures - 1)
        };
        if !pause.is_zero() {
            self.pause = Some(Box::pin(wake::pause(self.wake.as_ref(), pause)));
        }
        let run = Box::pin(async move {
            let socket =
                Candidate::bind_socket(port, direct, Some(Instant::now() + PORT_WAIT)).await?;
            let candidate = Candidate::from_socket(socket, direct.is_some()).await?;
            let me = key.public().to_peer_id();
            if direct.is_none() {
                candidate.announce(me)?;
            }
            let (here, approved) = candidate.ready(&mut approval).await?;
            let pin = &approved.direct;
            if approved.conflicts(me, here, pin) || approved.helpers().iter().any(Option::is_some) {
                return Ok(End::Rejected);
            }
            let mode = Mode::Node {
                roaming: false,
                backup: None,
            };
            let mut state = Progress::new(mode);
            state.proof = Some(tx);
            connected(key, here, pin, [None, None], &mut state, mode).await
        });
        self.attempt = Some(Attempt { run, proofs });
    }

    async fn next(&mut self) -> Event {
        // Both approval receivers are polled first in select_path. Waking
        // starts only this queued attempt and never counts as a path proof.
        if let Some(pause) = &mut self.pause {
            let early = pause.await;
            self.pause = None;
            if let Some(wake) = self.wake.as_mut().filter(|_| early) {
                wake.advanced();
                println!("[LAN] RETRY AFTER LOCAL ADDRESS CHANGE");
            }
        }
        match &mut self.attempt {
            Some(attempt) => attempt.next().await,
            None => pending().await,
        }
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Proof => {
                self.verified = true;
                self.failures = 0;
            }
            Event::Lost | Event::Rejected => {
                self.attempt = None;
                self.verified = false;
                self.rejected = event == Event::Rejected;
                self.failures = self.failures.saturating_add(1);
            }
        }
    }
}

// One task owns both transports. Changes on an unused path cannot refresh
// a verified status or restart the other path. No approval means no STUN.
async fn select_path<'a>(
    key: &'a Keypair,
    mut lan: Leg<'a>,
    mut wan: Leg<'a>,
    mut lr: Permit,
    mut wr: Permit,
) {
    let mut previous = "waiting";
    let mut activated = false;
    let mut proof = false;
    loop {
        let allowed = lr.borrow().is_some() || wr.borrow().is_some();
        let name = if lan.rejected || wan.rejected {
            // Authentication failures are not evidence of network loss.
            // Only a new decision on the rejected grant can unblock this pair.
            if !lan.rejected {
                lan.reset();
            }
            if !wan.rejected {
                wan.reset();
            }
            "rejected"
        } else if !allowed {
            if activated {
                "revoked"
            } else {
                "waiting"
            }
        } else {
            activated = true;
            lan.start(key, &lr);
            if lan.verified {
                wan.reset();
                "verified_lan"
            } else {
                // Give a newly approved LAN path its first attempt. If it
                // fails, keep retrying it alongside the fallback. Preserve
                // an existing WAN session until a LAN heartbeat succeeds.
                if lr.borrow().is_none() || lan.failures > 0 {
                    wan.start(key, &wr);
                }
                if wan.verified {
                    "verified_wan"
                } else if lan.failures > 0 || wan.failures > 0 {
                    "reconnecting"
                } else {
                    "connecting"
                }
            }
        };
        if proof || previous != name {
            status(name);
            previous = name;
        }
        proof = false;
        tokio::select! {
            biased;
            result = lr.changed() => {
                if result.is_err() { return; }
                lan.reset();
            }
            result = wr.changed() => {
                if result.is_err() { return; }
                wan.reset();
            }
            event = lan.next() => {
                proof = event == Event::Proof;
                lan.apply(event);
            }
            event = wan.next() => {
                proof = event == Event::Proof;
                wan.apply(event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{path::Pin, quic_addr, Scope, TEST_STATUS};
    use super::*;
    use tokio::{sync::mpsc, time::timeout};

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    #[test]
    fn auto_requires_two_independent_direct_grants_for_one_peer() {
        let me = peer();
        let other = peer();
        let dir = tempfile::tempdir().unwrap();
        let grant = |name| Some(dir.path().join(name).into_os_string());
        let wan = [Some(other.to_string().into()), grant("public"), None, None];
        let lan = [
            Some("10.2.3.4/24".into()),
            Some(other.to_string().into()),
            grant("local"),
        ];
        let parse = |port: &str, w, l| Pair::parse(me, 4100, OsStr::new(port), w, l);
        let ok = parse("4101", wan.clone(), lan.clone()).unwrap();
        assert_eq!(ok.lan.peer, ok.wan.peer);
        assert!(ok.lan.scope.bind_ip().is_some() && ok.wan.scope.bind_ip().is_none());
        assert!(NodeLink::parse(me, wan.clone(), lan.clone()).is_none());
        for port in ["", "0", "1023", "4100", "4101 ", "04101", "+4101", "65536"] {
            assert!(parse(port, wan.clone(), lan.clone()).is_none());
        }
        for i in 0..3 {
            let mut short = lan.clone();
            short[i] = None;
            assert!(parse("4101", wan.clone(), short).is_none());
        }
        for i in 0..2 {
            let mut short = wan.clone();
            short[i] = None;
            assert!(parse("4101", short, lan.clone()).is_none());
        }
        for (i, value) in [
            (0, Some(peer().to_string().into())),
            (1, grant("local")),
            (2, Some("1".into())),
            (3, Some("meet".into())),
        ] {
            let mut bad = wan.clone();
            bad[i] = value;
            assert!(parse("4101", bad, lan.clone()).is_none());
        }
    }

    #[tokio::test]
    async fn stale_or_closed_attempt_cannot_confirm_or_replay_a_proof() {
        let (tx, proofs) = watch::channel(Instant::now());
        let mut a = Attempt {
            run: Box::pin(pending()),
            proofs,
        };
        tx.send_replace(Instant::now() - super::super::DEADLINE);
        assert!(a.next().await == Event::Lost);
        tx.send_replace(Instant::now());
        a.run = Box::pin(async { Ok(End::Rejected) });
        assert!(a.next().await == Event::Rejected);
        drop(a);
        assert!(tx.send(Instant::now()).is_err());
    }

    fn simulated(port: u16) -> Leg<'static> {
        Leg::new(port, Some(Ipv4Addr::LOCALHOST))
    }

    #[tokio::test]
    async fn suspend_neighbor_cancels_both_attempts_and_queued_proofs() {
        use crate::p2p::{neighbor::Supervisor, parse_local_control_command};
        let me = Keypair::generate_ed25519();
        let remote = peer();
        let leg = |port: u16| {
            let mut leg = simulated(port);
            let (events, proofs) = watch::channel(Instant::now());
            leg.attempt = Some(Attempt {
                run: Box::pin(pending()),
                proofs,
            });
            let pin = Pin {
                peer: remote,
                addr: quic_addr(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, port + 2)),
            };
            let (permit, receiver) = watch::channel(Some(Approval::direct(pin)));
            (leg, events, permit, receiver)
        };
        let (mut lan, lp, lt, lr) = leg(6200);
        let (mut wan, wp, wt, wr) = leg(6201);
        lan.failures = 1;
        wan.verified = true;
        let (events, mut rx) = mpsc::unbounded_channel();
        let selector = TEST_STATUS.scope(events, select_path(&me, lan, wan, lr, wr));
        let mut supervisor = Supervisor::new(Some(selector));
        assert!(futures::poll!(Box::pin(supervisor.run())).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "verified_wan");
        lp.send(Instant::now()).unwrap();
        wp.send(Instant::now()).unwrap();
        let request = parse_local_control_command(
            r#"{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"suspend_neighbor","payload":{"query":""}}"#
        ).unwrap();
        assert_eq!(supervisor.suspend(&request).status, "neighbor_suspended");
        assert!(lt.is_closed() && wt.is_closed() && lp.is_closed() && wp.is_closed());
        assert!(futures::poll!(Box::pin(supervisor.run())).is_pending());
        assert!(rx.try_recv().is_err() && rx.is_closed());
    }

    #[tokio::test]
    async fn revocation_wins_over_a_ready_proof_and_reject_blocks_public_attempts() {
        let me = Keypair::generate_ed25519();
        let pin = Pin {
            peer: peer(),
            addr: quic_addr("127.0.0.1:6100".parse().unwrap()),
        };
        let approved = Some(Approval::direct(pin));
        let (lt, lr) = watch::channel(approved.clone());
        let (wt, wr) = watch::channel(None);
        let mut lan = simulated(6200);
        let (tx, proofs) = watch::channel(Instant::now());
        lan.attempt = Some(Attempt {
            run: Box::pin(pending()),
            proofs,
        });
        let (events, mut rx) = mpsc::unbounded_channel();
        let selector = TEST_STATUS.scope(events, select_path(&me, lan, simulated(6201), lr, wr));
        tokio::pin!(selector);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "connecting");
        tx.send_replace(Instant::now());
        lt.send_replace(None);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "revoked");
        assert!(rx.try_recv().is_err() && tx.is_closed());

        let mut lan = simulated(6200);
        let (_tx, proofs) = watch::channel(Instant::now());
        lan.attempt = Some(Attempt {
            run: Box::pin(async { Ok(End::Rejected) }),
            proofs,
        });
        let (lt, lr) = watch::channel(approved.clone());
        wt.send_replace(approved.clone());
        let (events, mut rx) = mpsc::unbounded_channel();
        let selector = TEST_STATUS.scope(
            events,
            select_path(&me, lan, simulated(6201), lr, wt.subscribe()),
        );
        tokio::pin!(selector);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "connecting");
        assert_eq!(rx.try_recv().unwrap(), "rejected");
        wt.send_replace(approved);
        assert!(futures::poll!(&mut selector).is_pending());
        assert!(rx.try_recv().is_err());
        wt.send_replace(None);
        lt.send_replace(None);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "revoked");
    }

    type Events = mpsc::UnboundedReceiver<&'static str>;

    async fn expect(rx: &mut Events, wanted: &'static str) {
        loop {
            let event = rx.recv().await.expect("selector exited");
            assert!(!matches!(event, "verified" | "rejected" | "relayed"));
            if event == wanted {
                return;
            }
        }
    }

    #[tokio::test]
    async fn revoked_lan_wins_over_a_checked_wake_without_disturbing_wan() {
        use libp2p::{core::transport::ListenerId, swarm::SwarmEvent};

        let key = Keypair::generate_ed25519();
        let pin = Pin {
            peer: peer(),
            addr: quic_addr("127.0.0.1:6100".parse().unwrap()),
        };
        let (lt, lr) = watch::channel(Some(Approval::direct(pin.clone())));
        let (_wt, wr) = watch::channel(Some(Approval::direct(pin)));
        let mut iface = wake::Interfaces::default();
        let (wake, mut requests) = iface.subscribe_lan(Ipv4Addr::LOCALHOST);
        let mut lan = simulated(6200);
        lan.wake = Some(wake);
        lan.failures = 3;
        lan.start(&key, &lr);
        lan.attempt.as_mut().unwrap().run = Box::pin(async { panic!("revoked LAN started") });
        let mut wan = simulated(6201);
        let (tx, proofs) = watch::channel(Instant::now());
        wan.attempt = Some(Attempt {
            run: Box::pin(pending()),
            proofs,
        });
        wan.verified = true;
        let (events, mut rx) = mpsc::unbounded_channel();
        let selector = TEST_STATUS.scope(events, select_path(&key, lan, wan, lr, wr));
        let tcp = ListenerId::next();
        let exercise = async {
            assert_eq!(rx.recv().await, Some("verified_wan"));
            iface.observe(
                tcp,
                &SwarmEvent::<()>::NewListenAddr {
                    listener_id: tcp,
                    address: "/ip4/127.0.0.1/tcp/4100".parse().unwrap(),
                },
            );
            let ack = requests.recv().await.unwrap();
            lt.send_replace(None);
            ack.send(()).unwrap();
            tx.send(Instant::now()).unwrap();
            assert_eq!(rx.recv().await, Some("verified_wan"));
            assert!(!tx.is_closed() && !requests.is_closed());
            assert!(rx.try_recv().is_err());
        };
        tokio::select! {
            _ = selector => panic!("selector stopped"),
            result = timeout(Duration::from_secs(7), exercise) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn wan_heartbeats_do_not_restart_the_lan_pause_or_its_pending_check() {
        use libp2p::{core::transport::ListenerId, swarm::SwarmEvent};

        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let al = Candidate::reserve(0, true).await.unwrap();
        let bl = Candidate::reserve(0, true).await.unwrap();
        let aw = Candidate::reserve(0, true).await.unwrap();
        let bw = Candidate::reserve(0, true).await.unwrap();
        let permit = |key: &Keypair, socket: &Candidate| {
            watch::channel(Some(Approval::direct(Pin {
                peer: key.public().to_peer_id(),
                addr: quic_addr(socket.public),
            })))
        };
        let (_alt, alr) = permit(&b, &bl);
        let (_blt, blr) = permit(&a, &al);
        let (_awt, awr) = permit(&b, &bw);
        let (_bwt, bwr) = permit(&a, &aw);
        let waiting = |candidate: &Candidate| {
            let mut iface = wake::Interfaces::default();
            let (wake, requests) = iface.subscribe_lan(Ipv4Addr::LOCALHOST);
            let mut leg = simulated(candidate.bind.port());
            leg.wake = Some(wake);
            // Start inside a 32 s retry. Both transports use real QUIC on loopback.
            leg.failures = 5;
            (leg, iface, requests)
        };
        let (left, ai, mut ac) = waiting(&al);
        let (right, bi, mut bc) = waiting(&bl);
        let (at, mut ar) = mpsc::unbounded_channel();
        let (bt, mut br) = mpsc::unbounded_channel();
        let first = select_path(&a, left, simulated(aw.bind.port()), alr, awr);
        let second = select_path(&b, right, simulated(bw.bind.port()), blr, bwr);
        drop((al, bl, aw, bw));
        let exercise = async {
            tokio::join!(
                expect(&mut ar, "verified_wan"),
                expect(&mut br, "verified_wan")
            );
            let tcp = ListenerId::next();
            let up = SwarmEvent::<()>::NewListenAddr {
                listener_id: tcp,
                address: "/ip4/127.0.0.1/tcp/4100".parse().unwrap(),
            };
            ai.observe(tcp, &up);
            bi.observe(tcp, &up);
            let (a_check, b_check) = tokio::join!(ac.recv(), bc.recv());
            // Hold the checkpoint across two more WAN proofs. The timer
            // and the acknowledgment must survive selector cancellation.
            for _ in 0..2 {
                assert_eq!(ar.recv().await, Some("verified_wan"));
                assert_eq!(br.recv().await, Some("verified_wan"));
            }
            a_check.unwrap().send(()).unwrap();
            b_check.unwrap().send(()).unwrap();
            tokio::join!(
                expect(&mut ar, "verified_lan"),
                expect(&mut br, "verified_lan")
            );
            ai.observe(tcp, &up);
            assert_eq!(ar.recv().await, Some("verified_lan"));
            assert_eq!(br.recv().await, Some("verified_lan"));
            assert!(ac.try_recv().is_err() && bc.try_recv().is_err());
        };
        tokio::select! {
            _ = TEST_STATUS.scope(at, first) => panic!("left stopped"),
            _ = TEST_STATUS.scope(bt, second) => panic!("right stopped"),
            result = timeout(Duration::from_secs(24), exercise) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn preferred_route_never_starts_public_mapping_before_its_first_failure() {
        let me = Keypair::generate_ed25519();
        let approved = Some(Approval::direct(Pin {
            peer: peer(),
            addr: quic_addr("127.0.0.1:6100".parse().unwrap()),
        }));
        let (lt, lr) = watch::channel(approved.clone());
        let (wt, wr) = watch::channel(approved);
        // Keep the preferred attempt pending. The other socket must
        // remain available both before and after the first valid proof.
        let mut lan = simulated(6200);
        let (tx, proofs) = watch::channel(Instant::now());
        lan.attempt = Some(Attempt {
            run: Box::pin(pending()),
            proofs,
        });
        let held = Candidate::reserve(0, true).await.unwrap();
        let port = held.bind.port();
        drop(held);
        let (events, mut rx) = mpsc::unbounded_channel();
        let selector = TEST_STATUS.scope(events, select_path(&me, lan, simulated(port), lr, wr));
        tokio::pin!(selector);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "connecting");
        drop(Candidate::reserve(port, true).await.unwrap());
        tx.send_replace(Instant::now());
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "verified_lan");
        drop(Candidate::reserve(port, true).await.unwrap());
        wt.send_replace(None);
        assert!(futures::poll!(&mut selector).is_pending());
        assert!(rx.try_recv().is_err());
        assert!(!tx.is_closed());
        lt.send_replace(None);
        assert!(futures::poll!(&mut selector).is_pending());
        assert_eq!(rx.try_recv().unwrap(), "revoked");
        assert!(tx.is_closed());
    }

    // Both routes use real, independent QUIC sockets on loopback. This
    // exercises the production watcher and selector without contacting STUN.
    #[tokio::test]
    async fn auto_falls_back_on_busy_lan_returns_to_lan_and_honours_both_revocations() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        // A initiates QUIC so that the silent old port can witness its dial.
        let (a, b) = if a.public().to_peer_id() > b.public().to_peer_id() {
            (a, b)
        } else {
            (b, a)
        };
        let old = Candidate::reserve(0, true).await.unwrap();
        let al = Candidate::reserve(0, true).await.unwrap();
        let bl = Candidate::reserve(0, true).await.unwrap();
        let aw = Candidate::reserve(0, true).await.unwrap();
        let bw = Candidate::reserve(0, true).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let make = |name: &str, partner: &Keypair, socket: &Candidate| {
            let peer = partner.public().to_peer_id();
            let path = dir.path().join(name);
            let approval = Pin {
                peer,
                addr: quic_addr(socket.public),
            }
            .full()
            .to_string();
            std::fs::write(&path, &approval).unwrap();
            (
                NodeLink {
                    peer,
                    path,
                    scope: Scope::Loopback,
                    roaming: false,
                    backup: None,
                },
                approval,
            )
        };
        let (la, va) = make("lan-a", &b, &bl);
        let stale = Pin {
            peer: la.peer,
            addr: quic_addr(old.public),
        }
        .full()
        .to_string();
        std::fs::write(&la.path, &stale).unwrap();
        let replace = |name: &str, value: &str| {
            let tmp = dir.path().join("next");
            std::fs::write(&tmp, value).unwrap();
            std::fs::rename(tmp, dir.path().join(name)).unwrap();
        };
        let (lb, vb) = make("lan-b", &a, &al);
        let (wa, _) = make("wan-a", &b, &bw);
        let (wb, _) = make("wan-b", &a, &aw);
        let left = Pair {
            lan: la,
            wan: wa,
            lan_port: al.bind.port(),
            wan_port: aw.bind.port(),
        };
        let right = Pair {
            lan: lb,
            wan: wb,
            lan_port: bl.bind.port(),
            wan_port: bw.bind.port(),
        };
        drop((aw, bw));
        let mut ai = wake::Interfaces::default();
        let mut bi = wake::Interfaces::default();
        let left_network = left.subscribe(&mut ai);
        let right_network = right.subscribe(&mut bi);
        assert!(left_network.is_some() && right_network.is_some());
        let (at, mut ar) = mpsc::unbounded_channel();
        let (bt, mut br) = mpsc::unbounded_channel();
        let check = async {
            tokio::join!(
                expect(&mut ar, "verified_wan"),
                expect(&mut br, "verified_wan")
            );
            // While the local sockets remain occupied the fallback must
            // stay live, even as the preferred path retries.
            assert_eq!(ar.recv().await, Some("verified_wan"));
            assert_eq!(br.recv().await, Some("verified_wan"));
            drop(al);
            // The old LAN endpoint is silent. A new approval for the
            // same peer at a different port must leave WAN live until
            // both nodes actually exchange a heartbeat over LAN.
            let mut datagram = [0; 2048];
            old.socket.recv_from(&mut datagram).await.unwrap();
            replace("lan-a", &va);
            for _ in 0..2 {
                assert_eq!(ar.recv().await, Some("verified_wan"));
                assert_eq!(br.recv().await, Some("verified_wan"));
            }
            drop(bl);
            tokio::join!(
                expect(&mut ar, "verified_lan"),
                expect(&mut br, "verified_lan")
            );
            // Revoke only the active path on A. B still has an intact
            // LAN approval and must detect loss through QUIC itself.
            std::fs::remove_file(dir.path().join("lan-a")).unwrap();
            tokio::join!(
                expect(&mut ar, "verified_wan"),
                expect(&mut br, "verified_wan")
            );
            std::fs::write(dir.path().join("lan-a"), &va).unwrap();
            tokio::join!(
                expect(&mut ar, "verified_lan"),
                expect(&mut br, "verified_lan")
            );
            // A new WAN address must not interrupt a working LAN.
            replace("wan-a", &stale);
            for _ in 0..2 {
                assert_eq!(ar.recv().await, Some("verified_lan"));
                assert_eq!(br.recv().await, Some("verified_lan"));
            }
            // Cancelling the unused standby must not restart the LAN.
            for f in ["wan-a", "wan-b"] {
                std::fs::remove_file(dir.path().join(f)).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(ar.recv().await, Some("verified_lan"));
                assert_eq!(br.recv().await, Some("verified_lan"));
            }
            for f in ["lan-a", "lan-b"] {
                std::fs::remove_file(dir.path().join(f)).unwrap();
            }
            tokio::join!(expect(&mut ar, "revoked"), expect(&mut br, "revoked"));
            assert!(timeout(Duration::from_millis(250), async {
                tokio::select! { _ = ar.recv() => (), _ = br.recv() => () }
            })
            .await
            .is_err());
            std::fs::write(dir.path().join("lan-a"), va).unwrap();
            std::fs::write(dir.path().join("lan-b"), vb).unwrap();
            tokio::join!(
                expect(&mut ar, "verified_lan"),
                expect(&mut br, "verified_lan")
            );
        };
        tokio::select! {
            _ = TEST_STATUS.scope(at, left.run(&a, left_network)) => panic!("left stopped"),
            _ = TEST_STATUS.scope(bt, right.run(&b, right_network)) => panic!("right stopped"),
            result = timeout(Duration::from_secs(110), check) => result.expect("local selection deadline"),
        }
    }
}
