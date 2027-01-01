use super::super::super::{quic_addr, Candidate, TEST_STATUS};
use super::super::{Event, Session, Step, TEST_PORT};
use super::*;
use crate::p2p::{neighbor::Supervisor, parse_local_control_command};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

struct End {
    key: Keypair,
    pin: Pin,
    local: u16,
    path: PathBuf,
}

struct Running {
    events: mpsc::UnboundedReceiver<&'static str>,
    stages: mpsc::UnboundedReceiver<&'static str>,
    stop: oneshot::Sender<()>,
    join: JoinHandle<()>,
}

impl End {
    // Test driver for the same initial link as an ordinary mover. It may
    // decide to keep the first port, or stop at a particular checkpoint.
    async fn handshake(&self) -> (Wire, ConnectionId, Session) {
        let addr = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, self.local);
        let here = Local {
            bind: addr,
            public: addr,
        };
        let mut wire = Wire::open(&self.key, here, &self.pin, true, true)
            .await
            .unwrap();
        let dial = self.key.public().to_peer_id() > self.pin.peer;
        let first = wire.connect(&self.pin, dial).await.unwrap().unwrap();
        let mut session = Session::new();
        for step in [Step::Hello, Step::Initial] {
            assert!(wire.ask(first, &mut session, step, None).await.unwrap());
        }
        (wire, first, session)
    }

    fn start(&self, role: Option<Role>) -> Running {
        let link = NodeLink {
            peer: self.pin.peer,
            path: self.path.clone(),
            scope: Scope::Loopback,
            roaming: false,
            backup: None,
        };
        let (tx, events) = mpsc::unbounded_channel();
        let (trace, stages) = mpsc::unbounded_channel();
        let (stop, signal) = oneshot::channel();
        let key = self.key.clone();
        let port = self.local;
        let join = tokio::spawn(async move {
            let run = TEST_STATUS.scope(tx, link.run(&key, port, role, None));
            let mut supervisor = Supervisor::new(Some(TEST_PORT.scope(trace, run)));
            tokio::select! {
                _ = supervisor.run() => panic!("unexpected supervisor exit"),
                msg = signal => if msg.is_ok() {
                    let request = parse_local_control_command(
                        r#"{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"suspend_neighbor","payload":{"query":""}}"#
                    ).unwrap();
                    assert_eq!(supervisor.suspend(&request).status,"neighbor_suspended");
                },
            }
        });
        Running {
            events,
            stages,
            stop,
            join,
        }
    }

    fn original(&self) {
        assert!(fs::read_to_string(&self.path).unwrap() == self.pin.full().to_string());
    }
}

impl Running {
    fn check_stages(&mut self, rest: &[&str]) {
        let first = self.stages.try_recv().unwrap();
        assert!(matches!(
            first,
            "initial_dial" | "initial_punch" | "initial_inbound"
        ));
        for expected in rest {
            assert_eq!(self.stages.try_recv().unwrap(), *expected);
        }
        assert!(self.stages.try_recv().is_err());
    }

    async fn wait(&mut self, status: &str) {
        timeout(Duration::from_secs(22), async {
            loop {
                let event = self.events.recv().await.expect("lost supervisor");
                if event == status {
                    return;
                }
                assert!(
                    event != "rejected" && !event.starts_with("verified"),
                    "unexpected {event} waiting for {status}"
                );
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing {status}"));
    }

    async fn suspend(self) {
        self.stop.send(()).unwrap();
        self.join.await.unwrap();
        assert!(self.events.is_closed());
    }
}

async fn pair(dir: &Path) -> (End, End) {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let one = Candidate::reserve(0, true).await.unwrap();
    let two = Candidate::reserve(0, true).await.unwrap();
    let end = |key: &Keypair, peer: &Keypair, here: &Candidate, there: &Candidate, name: &str| {
        let pin = Pin {
            peer: peer.public().to_peer_id(),
            addr: quic_addr(there.public),
        };
        let path = dir.join(name);
        fs::write(&path, pin.full().to_string()).unwrap();
        End {
            key: key.clone(),
            pin,
            local: here.bind.port(),
            path,
        }
    };
    (end(&a, &b, &one, &two, "a"), end(&b, &a, &two, &one, "b"))
}

#[test]
fn role_requires_explicit_fixed_wan_only() {
    let mut link = NodeLink {
        peer: Keypair::generate_ed25519().public().to_peer_id(),
        path: PathBuf::from("unused"),
        scope: Scope::Wan,
        roaming: false,
        backup: None,
    };
    let choose = |value: &str, link: &NodeLink| Role::parse(Some(value.as_ref()), link);
    assert_eq!(Role::parse(None, &link), Some(None));
    assert_eq!(choose("move-once", &link), Some(Some(Role::Move)));
    assert_eq!(choose("follow-once", &link), Some(Some(Role::Follow)));
    for bad in ["", "1", "move", "follow-once ", "0", "MOVE-ONCE"] {
        assert_eq!(choose(bad, &link), None);
    }
    link.roaming = true;
    assert_eq!(choose("move-once", &link), None);
    link.roaming = false;
    link.backup = Some(super::super::super::Backup::Reserve);
    assert_eq!(choose("follow-once", &link), None);
    link.backup = None;
    link.scope = Scope::Loopback;
    assert_eq!(choose("move-once", &link), None);
}

#[tokio::test]
async fn normal_heartbeat_continues_on_new_port_then_reconnects_on_original_without_second_move() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path()).await;
    let mut left = a.start(Some(Role::Move));
    let mut right = b.start(Some(Role::Follow));
    for status in ["port_check", "verified_new_port", "verified_new_port"] {
        tokio::join!(left.wait(status), right.wait(status));
    }
    left.check_stages(&[
        "socket_bound",
        "listener_ready",
        "dial_queued",
        "handshake_matched",
    ]);
    right.check_stages(&["offer_checked", "punch_queued", "handshake_matched"]);
    a.original();
    b.original();
    left.suspend().await;
    right.wait("reconnecting").await;
    let mut next = a.start(Some(Role::Move));
    // The restarted mover is new. The stationary approval was already
    // used, so its original port is still valid but it cannot move again.
    tokio::join!(next.wait("verified_fixed"), right.wait("verified"));
    next.check_stages(&[]);
    assert!(right.stages.try_recv().is_err());
    tokio::join!(next.suspend(), right.suspend());
}

#[tokio::test]
async fn unavailable_spare_keeps_the_same_connection_and_needs_a_fresh_echo() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path()).await;
    let mut right = b.start(Some(Role::Follow));
    let (mut original, id, mut session) = a.handshake().await;
    right.wait("port_check").await;
    for step in [Step::Stay, Step::ConfirmOld, Step::AckOld] {
        assert!(original.ask(id, &mut session, step, None).await.unwrap());
    }
    let Event::Echo(link, nonce, channel) = timeout(Duration::from_secs(5), original.event())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("missing ordinary heartbeat")
    };
    assert_eq!(link, id);
    assert!(timeout(Duration::from_millis(200), right.events.recv())
        .await
        .is_err());
    original.echo(nonce, channel).unwrap();
    tokio::select! {
        _=right.wait("verified_original")=>{},
        _=original.event()=>panic!("original connection was not retained"),
    }
    right.suspend().await;
    b.original();
}

#[tokio::test]
async fn invalid_port_requires_renewal_instead_of_automatic_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path()).await;
    let mut right = b.start(Some(Role::Follow));
    let (mut original, id, mut session) = a.handshake().await;
    right.wait("port_check").await;
    assert!(original
        .ask(id, &mut session, Step::Offer, Some(a.local))
        .await
        .is_err());
    right.wait("rejected").await;
    right.check_stages(&[]);
    assert!(timeout(Duration::from_millis(2300), right.events.recv())
        .await
        .is_err());
    fs::remove_file(&b.path).unwrap();
    right.wait("revoked").await;
    right.suspend().await;
}

#[tokio::test]
async fn older_fixed_heartbeat_remains_usable_in_both_roles() {
    for role in [Role::Move, Role::Follow] {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = pair(dir.path()).await;
        let mut left = a.start(Some(role));
        let mut right = b.start(None);
        tokio::join!(left.wait("verified_fixed"), right.wait("verified"));
        tokio::join!(left.suspend(), right.suspend());
    }
}

#[tokio::test]
async fn removal_during_transition_revokes_before_any_new_path_is_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path()).await;
    let mut left = a.start(Some(Role::Move));
    let mut right = b.start(Some(Role::Follow));
    tokio::join!(left.wait("port_check"), right.wait("port_check"));
    fs::remove_file(&b.path).unwrap();
    right.wait("revoked").await;
    tokio::join!(left.suspend(), right.suspend());
}

#[tokio::test]
async fn suspension_during_transition_cancels_both_paths_and_preserves_approval() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = pair(dir.path()).await;
    let mut left = a.start(Some(Role::Move));
    let mut right = b.start(Some(Role::Follow));
    tokio::join!(left.wait("port_check"), right.wait("port_check"));
    left.suspend().await;
    right.wait("reconnecting").await;
    right.suspend().await;
    a.original();
    b.original();
}
