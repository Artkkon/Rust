use super::super::{connected, relay_mode, Backup, Candidate, Mode};
use super::*;
use tokio::time::{sleep, timeout};

fn peer() -> PeerId {
    Keypair::generate_ed25519().public().to_peer_id()
}
fn local(socket: SocketAddrV4) -> Local {
    Local {
        bind: socket,
        public: socket,
    }
}
fn pin(key: &Keypair, socket: SocketAddrV4) -> Pin {
    Pin {
        peer: key.public().to_peer_id(),
        addr: path::quic_addr(socket),
    }
}

#[test]
fn explicit_opt_in_and_public_candidates_only() {
    assert_eq!(relay_mode(Some("meet".as_ref()), false), None);
    assert_eq!(
        relay_mode(Some("meet".as_ref()), true),
        Some(Some(Backup::Meet))
    );
    let id = peer();
    for ip in [
        "0.0.0.0",
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "172.16.0.1",
        "192.168.9.9",
        "192.0.2.1",
        "198.18.1.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
    ] {
        assert!(checked_pin(id, SocketAddrV4::new(ip.parse().unwrap(), 3001), false).is_err());
    }
    assert!(checked_pin(id, "127.0.0.1:1024".parse().unwrap(), true).is_ok());
    assert!(checked_pin(id, "127.0.0.1:1023".parse().unwrap(), true).is_err());
}

#[test]
fn proof_binds_both_nodes_broker_challenge_epoch_and_socket() {
    let signer = Keypair::generate_ed25519();
    let socket = "127.0.0.1:32001".parse().unwrap();
    let pair = Pair {
        broker: peer(),
        signer: signer.public().to_peer_id(),
        recipient: peer(),
    };
    let now = Instant::now();
    let mut ask = Pending::new([1; 16], now);
    let answer = pair.sign(&signer, local(socket), [2; 16], ask.ask).unwrap();
    for changed in [
        Pair {
            broker: peer(),
            ..pair
        },
        Pair {
            recipient: peer(),
            ..pair
        },
        Pair {
            signer: peer(),
            ..pair
        },
    ] {
        assert!(ask.accept(&changed, &answer, true, now).is_err());
    }
    for bad in [
        Proof {
            epoch: [3; 16],
            ..answer
        },
        Proof {
            port: 32002,
            ..answer
        },
        Proof {
            ip: [127, 0, 0, 2],
            ..answer
        },
        Proof {
            challenge: Challenge {
                epoch: [5; 16],
                ..answer.challenge
            },
            ..answer
        },
        Proof {
            signature: [[0; 32]; 2],
            ..answer
        },
    ] {
        assert!(ask.accept(&pair, &bad, true, now).is_err());
    }
    assert!(ask.accept(&pair, &answer, true, now + VALID).is_err());
    let contact = ask.accept(&pair, &answer, true, now).unwrap();
    assert_eq!(contact, pin(&signer, socket));
    assert!(ask.accept(&pair, &answer, true, now).is_err());
    assert!(Hint {
        pin: contact,
        public: socket,
        until: now + VALID
    }
    .take(now + VALID, socket)
    .is_none());
}

#[test]
fn new_mapping_needs_an_earlier_approval_and_the_same_process_epoch() {
    let key = Keypair::generate_ed25519();
    let at = pin(&key, "127.0.0.1:4500".parse().unwrap());
    let moved = pin(&key, "127.0.0.1:4501".parse().unwrap());
    let mut route = super::super::Route::new(true);
    assert!(!route.confirm_meeting([1; 16], &moved, &at));
    assert!(route.confirm_meeting([1; 16], &at, &at));
    assert!(!route.confirm_meeting([3; 16], &moved, &at));
    assert!(route.confirm_meeting([1; 16], &moved, &at));
    // A validated meeting is not a direct observation.
    assert_eq!(route.target(&at), at);
    let mut fresh = super::super::Route::new(true);
    assert!(!fresh.confirm_meeting([1; 16], &moved, &at));
}

#[test]
fn a_proposal_is_discarded_on_expiry_and_does_not_spend_a_retry() {
    let signer = Keypair::generate_ed25519();
    let original = pin(&signer, "127.0.0.1:6100".parse().unwrap());
    let moved = pin(&signer, "127.0.0.1:6200".parse().unwrap());
    let here = local("127.0.0.1:5000".parse().unwrap());
    let mut progress = Progress::new(Mode::Node {
        roaming: true,
        backup: Some(Backup::Meet),
    });
    let baseline = (here.public, original.addr.clone());
    progress.history.endpoints = Some(baseline.clone());
    let start = Instant::now();
    let mut window = Window::new([1; 16], start, false);
    window.confirmed(&mut progress, here, &original, moved.clone(), start, start);
    assert!(window.offer.is_some() && window.paired);
    assert_eq!(progress.target(&original, here.public), original);
    assert!(!progress.refreshed);
    let stale = window.pending.ask;
    assert!(!window.rotate(start + VALID - Duration::from_nanos(1)));
    assert!(window.rotate(start + VALID));
    assert_ne!(window.pending.ask, stale);
    assert!(!window.paired && window.offer.is_none());
    assert!(!window.rotate(start + VALID * 2));
    assert_eq!(window.stop, start + WAIT);
    assert_eq!(progress.history.endpoints, Some(baseline.clone()));
    assert!(progress.hint.is_none());

    // A replacement session may propose the same move again. Even an
    // agreed proposal is unusable if our own mapping changes a second time.
    let later = start + Duration::from_secs(17);
    let mut again = Window::new([1; 16], later, true);
    assert_eq!(again.stop, later + PRIMARY_WAIT);
    again.confirmed(&mut progress, here, &original, moved, later, later);
    assert_eq!(again.stop, later + PRIMARY_REJOIN);
    assert_eq!(again.pending.until(), later + VALID);
    assert!(again.offer.is_some());
    progress.hint = again.offer.take();
    progress.release_until = Some(later + WAIT);
    assert_eq!(progress.bind_deadline(), Some(later + VALID));
    assert!(progress.release_until.is_none());
    assert_eq!(
        progress.target(&original, "127.0.0.1:5001".parse().unwrap()),
        original
    );
    assert!(progress.hint.is_none() && !progress.refreshed);
    progress.release_until = Some(later + POLL);
    assert_eq!(progress.bind_deadline(), Some(later + POLL));
    assert_eq!(progress.bind_deadline(), None);
    assert_eq!(progress.history.endpoints, Some(baseline));
}

// The stationary side must survive loss of proof without rebuilding its
// authenticated helper path. Only the mobile side changes UDP socket.
#[tokio::test]
async fn stationary_node_keeps_its_helper_path_across_a_long_peer_interruption() {
    interrupt_one(false).await;
}

#[tokio::test]
async fn healthy_primary_handles_a_move_without_a_single_standby_packet() {
    interrupt_one(true).await;
}

async fn interrupt_one(dual: bool) {
    use super::super::{probe::exercise, Approval};

    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let helper = Keypair::generate_ed25519();
    let center = Candidate::reserve(0, true).await.unwrap();
    let left = Candidate::reserve(0, true).await.unwrap();
    let right = Candidate::reserve(0, true).await.unwrap();
    let (a0, b0) = (local(left.bind), local(right.bind));
    let original_a = pin(&a, a0.bind);
    let original_b = pin(&b, b0.bind);
    let via = pin(&helper, center.bind);
    let service = service::serve(
        [original_a.clone(), original_b.clone()],
        helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    let silent = Candidate::reserve(0, true).await.unwrap();
    let standby = dual.then(|| pin(&Keypair::generate_ed25519(), silent.bind));
    let mut packet = [0; 1536];
    drop((left, right, center));
    let approved = |direct| Approval {
        direct,
        via: Some(via.clone()),
        standby: standby.clone(),
    };
    let clients = async {
        tokio::try_join!(
            exercise(&a, a0, approved(original_b), Mode::Follow),
            exercise(&b, b0, approved(original_a), Mode::Move)
        )
        .expect("both nodes must obtain fresh proofs and re-establish direct QUIC");
    };
    tokio::select! {
        result = service => panic!("helper ended early: {result:?}"),
        _ = clients => {},
        _ = silent.socket.recv_from(&mut packet), if dual => panic!("healthy primary abandoned"),
        _ = sleep(Duration::from_secs(if dual { 68 } else { 52 })) => panic!("missing direct confirmation"),
    }
}

// These are the old, silent ports, before any proof has been issued.
// Allow the QUIC idle timeout to elapse without spending a contact's TTL.
async fn released(port: u16) -> Candidate {
    let until = Instant::now() + Duration::from_secs(15);
    Candidate::rebind(port, true, Some(until))
        .await
        .expect("old direct socket was not released")
}

// A concurrent worker can outlive a QUIC listener. Its inherited handles
// must not keep either the listener or the hole-punch socket bound.
#[cfg(windows)]
#[tokio::test]
async fn live_child_does_not_hold_the_closed_quic_port() {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };

    const CHILD: &str = "DH_TEST_QUIC_WAIT_FOR_REBIND";
    if std::env::var_os(CHILD).is_some() {
        let mut token = [0];
        std::io::stdin().read_exact(&mut token).unwrap();
        assert_eq!(token, [1]);
        println!("child released after bind");
        return;
    }

    let mut a = Keypair::generate_ed25519();
    let mut b = Keypair::generate_ed25519();
    if a.public().to_peer_id() > b.public().to_peer_id() {
        std::mem::swap(&mut a, &mut b);
    }
    let left = Candidate::reserve(0, true).await.unwrap();
    let silent = Candidate::reserve(0, true).await.unwrap();
    let here = local(left.bind);
    let partner = pin(&b, silent.bind);
    let mut state = Progress::new(Mode::Probe);
    drop(left);
    let mut session = Box::pin(connected(
        &a,
        here,
        &partner,
        [None, None],
        &mut state,
        Mode::Probe,
    ));
    let mut packet = [0; 2048];
    tokio::select! {
        _ = &mut session => panic!("listener exited before first datagram"),
        result = timeout(super::super::PORT_WAIT, silent.socket.recv_from(&mut packet)) => {
            let (n, from) = result.unwrap().unwrap();
            assert!(n > 0 && from == here.bind.into());
        }
    }
    // CreateProcess copies handles synchronously. Keep the child blocked
    // on stdin until the parent has tried to reclaim exactly the same port.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            std::thread::current().name().unwrap(),
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(session);
    let until = Instant::now() + super::super::PORT_WAIT;
    let result = Candidate::rebind(here.bind.port(), true, Some(until)).await;
    let released = child.stdin.take().unwrap().write_all(&[1]);
    let output = child.wait_with_output().unwrap();
    released.unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("child released after bind"));
    assert!(result.expect("child retained the QUIC port").bind == here.bind);
}

#[tokio::test]
async fn same_socket_rebind_is_bounded_and_never_chooses_a_different_port() {
    let held = Candidate::reserve(0, true).await.unwrap();
    let port = held.bind.port();
    let expired = Some(Instant::now());
    assert!(Candidate::rebind(port, true, expired).await.is_err());
    let release = async {
        sleep(Duration::from_millis(150)).await;
        drop(held);
    };
    let until = Instant::now() + Duration::from_secs(3);
    let (fresh, ()) = tokio::join!(Candidate::rebind(port, true, Some(until)), release);
    assert_eq!(fresh.unwrap().bind.port(), port);
}

#[tokio::test]
async fn late_port_release_discards_the_hint_and_never_promotes_a_changed_contact() {
    use super::super::Pong;
    let held = Candidate::reserve(0, true).await.unwrap();
    let here = local(held.bind);
    let port = held.bind.port();
    let peer = Keypair::generate_ed25519();
    let approved = pin(&peer, "127.0.0.1:6100".parse().unwrap());
    let other = pin(&peer, "127.0.0.1:6200".parse().unwrap());
    let initial = || {
        let mut state = Progress::new(Mode::Probe);
        let echo = [1; 16];
        assert!(state
            .route
            .confirm(
                &mut Some((1, echo)),
                1,
                Pong::Roaming([echo, [2; 16]]),
                Instant::now() + VALID,
                here,
                &approved
            )
            .is_some());
        state
    };
    let direct = Some(Ipv4Addr::LOCALHOST);
    let different_peer = pin(
        &Keypair::generate_ed25519(),
        "127.0.0.1:6100".parse().unwrap(),
    );
    for (candidate, public, approval) in [
        (other.clone(), here.public, Some(&approved)),
        (different_peer, here.public, Some(&approved)),
        (
            approved.clone(),
            "127.0.0.1:6400".parse().unwrap(),
            Some(&approved),
        ),
        (approved.clone(), here.public, Some(&other)),
        (approved.clone(), here.public, None),
    ] {
        let mut state = initial();
        state.hint = Some(Hint {
            pin: candidate,
            public,
            until: Instant::now(),
        });
        let result = timeout(
            Duration::from_secs(1),
            state.bind_next(port, direct, approval),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(state.target(&approved, here.public) == approved);
        assert!(!state.refreshed && state.history.endpoints.is_none());
    }
    // A long scheduler delay cannot open a new five-second window.
    let mut late = initial();
    late.refreshed = true;
    late.hint = Some(Hint {
        pin: approved.clone(),
        public: here.public,
        until: Instant::now() - super::super::PORT_WAIT,
    });
    let expired = timeout(
        Duration::from_secs(1),
        late.bind_next(port, direct, Some(&approved)),
    )
    .await
    .unwrap();
    assert!(expired.is_err() && late.hint.is_none() && !late.refreshed);
    assert!(late.bind_deadline().is_none() && late.history.endpoints.is_none());

    let mut state = initial();
    let expires = Instant::now() + Duration::from_millis(250);
    state.hint = Some(Hint {
        pin: approved.clone(),
        public: here.public,
        until: expires,
    });
    let release = async {
        tokio::time::sleep_until(expires + Duration::from_millis(150)).await;
        drop(held);
    };
    let (result, ()) = tokio::join!(state.bind_next(port, direct, Some(&approved)), release);
    let fresh = result.expect("release within the separate port wait");
    assert!(fresh.bind == here.bind && Instant::now() >= expires);
    assert!(state.hint.is_none());
    assert!(state.target(&approved, fresh.public) == approved);
    assert!(!state.refreshed && state.history.endpoints.is_none());
}

#[tokio::test]
async fn wrong_helper_identity_never_contacts_the_standby() {
    use super::super::{probe::meet_only, Approval};
    let client = Keypair::generate_ed25519();
    let partner = Keypair::generate_ed25519();
    let real_helper = Keypair::generate_ed25519();
    let wrong = Keypair::generate_ed25519();
    let left = Candidate::reserve(0, true).await.unwrap();
    let right = Candidate::reserve(0, true).await.unwrap();
    let primary = Candidate::reserve(0, true).await.unwrap();
    let standby = Candidate::reserve(0, true).await.unwrap();
    let here = local(left.bind);
    let remote = pin(&partner, right.bind);
    let via = pin(&wrong, primary.bind);
    let approval = Approval {
        direct: remote.clone(),
        via: Some(via.clone()),
        standby: Some(pin(&Keypair::generate_ed25519(), standby.bind)),
    };
    let service = service::serve(
        [pin(&client, here.public), remote],
        real_helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    drop((left, primary));
    let mut progress = Progress::new(Mode::Probe);
    let mut packet = [0; 1536];
    tokio::select! {
        result = service => panic!("unexpected server exit: {result:?}"),
        result = meet_only(&client, here, &approval, &mut progress) => {
            assert!(matches!(result, Ok(End::Rejected)), "a different identity must stop this approval");
        }
        _ = standby.socket.recv_from(&mut packet) => panic!("unexpected standby dial"),
        _ = sleep(Duration::from_secs(12)) => panic!("no identity decision"),
    }
    assert!(progress.hint.is_none() && progress.history.endpoints.is_none());
}

// Run the actual node supervisor with one immutable approval. Only the
// returning partner uses a bounded probe so the test can finish on success.
#[tokio::test]
async fn node_retries_direct_after_both_helpers_time_out_without_reapproval() {
    use super::super::{supervise, Approval};
    use tokio::sync::watch;

    let mut a = Keypair::generate_ed25519();
    let mut b = Keypair::generate_ed25519();
    // A initiates an ordinary QUIC dial, B opens the complementary path.
    if a.public().to_peer_id() < b.public().to_peer_id() {
        std::mem::swap(&mut a, &mut b);
    }
    let left = Candidate::reserve(0, true).await.unwrap();
    let right = Candidate::reserve(0, true).await.unwrap();
    let primary = Candidate::reserve(0, true).await.unwrap();
    let standby = Candidate::reserve(0, true).await.unwrap();
    let (here, there) = (local(left.bind), local(right.bind));
    let approval = Approval {
        direct: pin(&b, there.public),
        via: Some(pin(&Keypair::generate_ed25519(), primary.bind)),
        standby: Some(pin(&Keypair::generate_ed25519(), standby.bind)),
    };
    let (_keep, rx) = watch::channel(Some(approval));
    let mode = Mode::Node {
        roaming: true,
        backup: Some(Backup::MeetDual),
    };
    drop(left);
    let node = supervise(&a, here.bind.port(), Some(Ipv4Addr::LOCALHOST), rx, mode);
    let partner = async {
        let mut buf = [0; 2048];
        let mut main_buf = [0; 2048];
        let mut other_buf = [0; 2048];
        // Consume initial retransmissions as they arrive. Later destinations
        // cannot be used early, even if the earlier sockets are also ready.
        let mut previous = None;
        for expected in [there.bind, primary.bind, standby.bind, there.bind] {
            loop {
                let (destination, packet) = tokio::select! {
                    biased;
                    result = standby.socket.recv_from(&mut other_buf) => (standby.bind, result),
                    result = primary.socket.recv_from(&mut main_buf) => (primary.bind, result),
                    result = right.socket.recv_from(&mut buf) => (there.bind, result),
                };
                let (_, from) = packet.unwrap();
                assert_eq!(from, std::net::SocketAddr::V4(here.public));
                if Some(destination) != previous {
                    assert_eq!(destination, expected);
                    previous = Some(destination);
                    break;
                }
            }
        }
        drop(right);
        let mut observed = Progress::new(Mode::Probe);
        let result = connected(
            &b,
            there,
            &pin(&a, here.public),
            [None, None],
            &mut observed,
            Mode::Probe,
        )
        .await;
        assert!(
            matches!(result, Ok(End::Complete)),
            "B needs two fresh direct responses"
        );
        // A only issues its next request after validating the first reply.
        assert!(observed.direct_requests >= 2);
    };
    tokio::select! {
        result = node => panic!("node stopped before recovery: {result:?}"),
        _ = partner => {},
        _ = sleep(Duration::from_secs(52)) => panic!("no direct recovery after both helpers timed out"),
    }
}

#[test]
fn unchanged_pair_needs_a_prior_direct_reply_and_respects_the_delay() {
    use super::super::Pong;
    let here = local("127.0.0.1:5100".parse().unwrap());
    let key = Keypair::generate_ed25519();
    let partner = pin(&key, "127.0.0.1:6200".parse().unwrap());
    let next = pin(&key, "127.0.0.1:6201".parse().unwrap());
    let mode = Mode::Node {
        roaming: true,
        backup: Some(Backup::MeetDual),
    };
    let now = Instant::now();
    let epoch = [2; 16];
    let echo = [3; 16];
    let proof = |state: &mut Progress, at: Instant, candidate: &Pin, primary| {
        assert!(state.route.confirm_meeting(epoch, candidate, &partner));
        let mut window = Window::new(state.route.local_epoch().unwrap(), at, primary);
        window.confirmed(state, here, &partner, candidate.clone(), at, at);
        window.offer
    };

    // A cold approval, a helper proof or a late direct echo cannot prime a retry.
    let mut cold = Progress::new(mode);
    assert!(cold
        .route
        .confirm(
            &mut Some((1, echo)),
            1,
            Pong::Roaming([echo, epoch]),
            now,
            here,
            &partner
        )
        .is_none());
    assert!(proof(&mut cold, now, &partner, true).is_none());
    assert!(proof(&mut cold, now + POLL, &partner, false).is_none());

    let mut live = Progress::new(mode);
    assert!(live
        .route
        .confirm(
            &mut Some((2, echo)),
            2,
            Pong::Roaming([echo, epoch]),
            now + VALID,
            here,
            &partner
        )
        .is_some());
    // An abandoned proposal never reaches the dialer. A new helper must
    // obtain a new proof and can propose the same pair again.
    assert!(proof(&mut live, now, &partner, true).is_some());
    assert!(live.hint.is_none() && live.history.endpoints.is_none());
    live.hint = proof(&mut live, now, &partner, false);
    assert_eq!(live.target(&partner, here.public), partner);
    assert!(live.refreshed && live.hint.is_none());

    // Changing helpers does not bypass the delay. A changed endpoint
    // remains eligible immediately.
    assert!(proof(&mut live, now + POLL, &partner, true).is_none());
    assert!(proof(&mut live, now + POLL * 2, &partner, false).is_none());
    assert!(proof(&mut live, now + WAIT, &partner, false).is_some());
    assert!(proof(&mut live, now + WAIT, &next, false).is_some());
    assert_eq!(live.route.target(&partner), partner);
    let mut reapproved = Progress::new(mode);
    assert!(proof(&mut reapproved, now, &partner, true).is_none());
}

#[test]
fn retry_schedule_uses_new_challenges_and_survives_helper_switches() {
    use super::super::Pong;
    let key = Keypair::generate_ed25519();
    let here = local("127.0.0.1:5200".parse().unwrap());
    let there = local("127.0.0.1:6300".parse().unwrap());
    let partner = pin(&key, there.public);
    let brokers = [peer(), peer()];
    let recipient = peer();
    let mut state = Progress::new(Mode::Node {
        roaming: true,
        backup: Some(Backup::MeetDual),
    });
    let t = Instant::now();
    let epoch = [4; 16];
    let echo = [5; 16];
    state
        .route
        .confirm(
            &mut Some((1, echo)),
            1,
            Pong::Roaming([echo, epoch]),
            t + VALID,
            here,
            &partner,
        )
        .unwrap();
    state.history.selected(here.public, &partner, t);

    // Every row is a new signed exchange. The second offer is received
    // at 22s but selected at 26s, so the third challenge must wait until 66s.
    let check = |state: &mut Progress, broker: usize, sent: Duration, arrived: u64, expected| {
        let issued = t + sent;
        let now = t + Duration::from_secs(arrived);
        let mut window = Window::new(state.route.local_epoch().unwrap(), issued, broker == 0);
        let pair = Pair {
            broker: brokers[broker],
            signer: partner.peer,
            recipient,
        };
        let signed = pair.sign(&key, there, epoch, window.pending.ask).unwrap();
        let candidate = window.pending.accept(&pair, &signed, true, now).unwrap();
        assert!(state
            .route
            .confirm_meeting(signed.epoch, &candidate, &partner));
        let result = window.confirmed(state, here, &partner, candidate, issued, now);
        assert_eq!(result, expected);
        assert_eq!(window.offer.is_some(), expected == Decision::Propose);
        window.offer
    };
    let sec = Duration::from_secs;
    let tick = Duration::from_nanos(1);
    check(&mut state, 0, sec(20) - tick, 21, Decision::Wait);
    let second = check(&mut state, 1, sec(20), 22, Decision::Propose).unwrap();
    let selected = t + sec(26);
    let pin = second.take(selected, here.public).unwrap();
    state.history.selected(here.public, &pin, selected);
    check(&mut state, 1, sec(66) - tick, 67, Decision::Wait);
    let third = check(&mut state, 0, sec(66), 68, Decision::Propose).unwrap();
    let selected = t + sec(72);
    let pin = third.take(selected, here.public).unwrap();
    state.history.selected(here.public, &pin, selected);
    check(&mut state, 0, sec(120), 121, Decision::Exhausted);
    check(&mut state, 1, sec(300), 301, Decision::Exhausted);

    // A selected new mapping gets its own schedule.
    let changed = "127.0.0.1:5201".parse().unwrap();
    state.history.selected(changed, &partner, t + sec(302));
    assert_eq!(state.history.repeat(t + sec(322)), Decision::Propose);
}

// The direct dialer returns first while the other socket is silent. When
// the second participant returns the dialer is already at the helper. Both
// handshakes must time out on the original ports before the rendezvous.
#[tokio::test]
async fn reissue_while_rebinding_discards_unspent_hint_route_and_delay() {
    reissue_on_busy_port(false).await;
}

#[tokio::test]
async fn reissue_during_late_port_release_cancels_the_extra_wait() {
    reissue_on_busy_port(true).await;
}

async fn reissue_on_busy_port(after_expiry: bool) {
    use super::super::{Approval, Pong, SocketPlan};
    let me = peer();
    let partner = Keypair::generate_ed25519();
    let right = Candidate::reserve(0, true).await.unwrap();
    let moved = Candidate::reserve(0, true).await.unwrap();
    let original = pin(&partner, right.bind);
    let learned = if after_expiry {
        original.clone()
    } else {
        pin(&partner, moved.bind)
    };
    let approved = Approval::direct(original.clone());
    let (tx, mut rx) = tokio::sync::watch::channel(Some(approved.clone()));
    let mode = Mode::Node {
        roaming: true,
        backup: None,
    };
    let mut progress = Progress::new(mode);
    let mut socket = SocketPlan {
        port: 0,
        direct: Some(Ipv4Addr::LOCALHOST),
        last_public: None,
        activated: false,
    };
    let (here, _) = socket
        .prepare(me, &mut rx, &mut progress, mode)
        .await
        .unwrap()
        .unwrap();
    let held = Candidate::reserve(socket.port, true).await.unwrap();
    let previous = progress.route.local_epoch();
    let until = Instant::now() + VALID;
    let echo = [3; 16];
    for remote in [&original, &learned] {
        assert!(progress
            .route
            .confirm(
                &mut Some((1, echo)),
                1,
                Pong::Roaming([echo, [2; 16]]),
                until,
                here,
                remote
            )
            .is_some());
    }
    assert!(progress.route.target(&original) == learned);
    progress
        .history
        .selected(here.public, &learned, Instant::now());
    progress.hint = Some(Hint {
        pin: learned,
        public: here.public,
        until: if after_expiry { Instant::now() } else { until },
    });
    progress.release_until = Some(until);
    progress.retry();

    // Poll once while another owner holds the port. No sleep or ordering
    // assumption: both updates land before the next poll sees the same pins.
    {
        let next = socket.prepare(me, &mut rx, &mut progress, mode);
        tokio::pin!(next);
        assert!(futures::poll!(&mut next).is_pending());
        tx.send_replace(None);
        tx.send_replace(Some(approved));
        // A new grant has no old port-release deadline. It must see the
        // occupied socket immediately instead of waiting out the old hint.
        assert!(timeout(Duration::from_secs(2), next)
            .await
            .unwrap()
            .unwrap()
            .is_none());
    }
    assert!(progress.route.local_epoch() != previous);
    assert!(!progress.route.has_confirmed_direct() && progress.route.peer_epoch().is_none());
    assert!(progress.history.endpoints.is_none() && progress.history.next.is_none());
    assert!(progress.hint.is_none() && progress.bind_deadline().is_none());
    assert_eq!(progress.failures, 0);
    drop(held);
    let (fresh, approval) = socket
        .prepare(me, &mut rx, &mut progress, mode)
        .await
        .unwrap()
        .unwrap();
    assert!(fresh == here);
    assert!(progress.target(&approval.direct, fresh.public) == original);
    assert!(!progress.refreshed);
}

#[tokio::test]
async fn revoking_during_retry_wait_requires_new_approval_and_fresh_direct_replies() {
    use super::super::{observe, probe::meet_only, supervise, Approval, TEST_STATUS};
    use tokio::sync::{mpsc, watch};

    async fn wait_for(events: &mut mpsc::UnboundedReceiver<&'static str>, expected: &str) {
        loop {
            let name = events.recv().await.unwrap();
            if name == expected {
                return;
            }
            assert_ne!(
                name, "rejected",
                "unexpected rejection while waiting for {expected}"
            );
        }
    }

    let mut a = Keypair::generate_ed25519();
    let mut b = Keypair::generate_ed25519();
    if a.public().to_peer_id() < b.public().to_peer_id() {
        std::mem::swap(&mut a, &mut b);
    }
    let helper = Keypair::generate_ed25519();
    let center = Candidate::reserve(0, true).await.unwrap();
    let left = Candidate::reserve(0, true).await.unwrap();
    let right = Candidate::reserve(0, true).await.unwrap();
    let (here, there) = (local(left.bind), local(right.bind));
    let (pa, pb) = (pin(&a, here.bind), pin(&b, there.bind));
    let via = pin(&helper, center.bind);
    let mode = Mode::Node {
        roaming: true,
        backup: Some(Backup::Meet),
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("approval");
    let pins = format!("{}\n{}\n", pb.full(), via.full());
    std::fs::write(&path, &pins).unwrap();
    let (tx, rx) = watch::channel(None);
    let watcher = observe(
        path.clone(),
        pb.peer,
        super::super::Scope::Loopback,
        Some(Backup::Meet),
        tx,
    );
    let (signal, mut events) = mpsc::unbounded_channel();
    let node = TEST_STATUS.scope(
        signal,
        supervise(&a, here.bind.port(), Some(Ipv4Addr::LOCALHOST), rx, mode),
    );
    let broker = service::serve(
        [pa.clone(), pb.clone()],
        helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    let approval = Approval {
        direct: pa.clone(),
        via: Some(via),
        standby: None,
    };
    drop((left, right, center));
    let partner = async {
        let mut old = Progress::new(mode);
        let direct = connected(&b, there, &pa, [None, None], &mut old, Mode::Probe).await;
        assert!(matches!(direct, Ok(End::Complete)));
        wait_for(&mut events, "verified").await;

        // B leaves the direct port silent but remains available at the helper.
        let silent = released(there.bind.port()).await;
        wait_for(&mut events, "awaiting").await;
        drop(silent);
        let result = meet_only(&b, there, &approval, &mut old).await;
        assert!(matches!(result, Ok(End::Reprobe)));
        let silent = released(there.bind.port()).await;
        wait_for(&mut events, "direct_retry").await;
        wait_for(&mut events, "awaiting").await;
        drop(silent);
        // Keep the second meeting alive until A has a real cooldown.
        tokio::select! {
            _ = wait_for(&mut events, "paired_wait") => {}
            _ = meet_only(&b, there, &approval, &mut old) => panic!("second meeting ended early"),
        }
        std::fs::remove_file(&path).unwrap();
        wait_for(&mut events, "revoked").await;
        let silent = released(there.bind.port()).await;
        let mut buf = [0; 2048];
        assert!(
            timeout(Duration::from_secs(3), silent.socket.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert!(events.try_recv().is_err());

        // Reissue exactly the same pins. No old hint or helper timer is
        // allowed to delay the direct attempt or certify it without replies.
        std::fs::write(&path, &pins).unwrap();
        assert_eq!(events.recv().await, Some("connecting"));
        silent.socket.recv_from(&mut buf).await.unwrap();
        assert!(events.try_recv().is_err());
        drop(silent);
        let mut fresh = Progress::new(mode);
        let direct = connected(&b, there, &pa, [None, None], &mut fresh, Mode::Probe).await;
        assert!(matches!(direct, Ok(End::Complete)));
        assert!(fresh.direct_requests >= 2);
        assert!(old.route.peer_epoch().is_some() && fresh.route.peer_epoch().is_some());
        assert!(old.route.peer_epoch() != fresh.route.peer_epoch());
        assert_eq!(events.recv().await, Some("verified"));
    };
    tokio::select! {
        _ = watcher => panic!("watcher stopped"),
        _ = node => panic!("node stopped"),
        _ = broker => panic!("helper stopped"),
        _ = partner => {}
        _ = sleep(Duration::from_secs(85)) => panic!("approval cycle did not complete"),
    }
}

#[tokio::test]
async fn unchanged_pair_reconnects_before_a_healthy_helper_expires() {
    resume_pair(false).await;
}

#[tokio::test]
async fn unchanged_pair_recovers_after_only_one_peer_spends_the_first_hint() {
    resume_pair(true).await;
}

async fn resume_pair(miss_first: bool) {
    let mut a = Keypair::generate_ed25519();
    let mut b = Keypair::generate_ed25519();
    if a.public().to_peer_id() < b.public().to_peer_id() {
        std::mem::swap(&mut a, &mut b);
    }
    let helper = Keypair::generate_ed25519();
    let center = Candidate::reserve(0, true).await.unwrap();
    let left = Candidate::reserve(0, true).await.unwrap();
    let right = Candidate::reserve(0, true).await.unwrap();
    let (here, there) = (local(left.bind), local(right.bind));
    let (pa, pb) = (pin(&a, here.bind), pin(&b, there.bind));
    let via = pin(&helper, center.bind);
    let mode = Mode::Node {
        roaming: true,
        backup: Some(Backup::Meet),
    };
    let (mut sa, mut sb) = (Progress::new(mode), Progress::new(mode));
    drop((left, right));

    // Each bounded direct session requires two fresh heartbeats in each
    // direction. The control keys, epochs and endpoints stay unchanged.
    let direct = async |sa: &mut Progress, sb: &mut Progress| {
        let pair = async {
            tokio::try_join!(
                connected(&a, here, &pb, [None, None], sa, Mode::Probe),
                connected(&b, there, &pa, [None, None], sb, Mode::Probe),
            )
        };
        let result = timeout(Duration::from_secs(14), pair).await;
        assert!(
            matches!(result, Ok(Ok((End::Complete, End::Complete)))),
            "both direct heartbeats must complete"
        );
    };
    direct(&mut sa, &mut sb).await;
    let (left, right) = tokio::join!(released(here.bind.port()), released(there.bind.port()));
    drop(center);
    let broker = service::serve(
        [pa.clone(), pb.clone()],
        helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    // Each supervisor starts its own backoff as soon as its agreement
    // arrives. Waiting for the slower peer first spends the faster peer's
    // signed lifetime, especially while Windows still owns a closing socket.
    let recover = async |key: &Keypair,
                         socket: Candidate,
                         here: Local,
                         pin: &Pin,
                         state: &mut Progress,
                         retry: bool| {
        drop(socket);
        assert!(state.target(pin, here.public) == *pin);
        assert_eq!(state.refreshed, retry);
        assert!(state.hint.is_none());
        let result = connected(key, here, pin, [Some(&via), None], state, mode).await;
        assert!(
            matches!(result, Ok(End::Reprobe)),
            "both participants must agree on a retry"
        );
        let until = state.hint.as_ref().expect("signed contact required").until;
        let delay = state.retry();
        assert_eq!(delay, Duration::from_secs(2));
        sleep(delay).await;
        let bound = state
            .bind_next(here.bind.port(), Some(Ipv4Addr::LOCALHOST), Some(pin))
            .await
            .expect("original UDP port must be released");
        assert!(bound.bind == here.bind);
        if state.hint.is_none() {
            assert!(Instant::now() >= until && !state.refreshed);
        }
        (bound, until)
    };
    let clients = async {
        let mut sockets = (left, right);
        let mut second = false;
        loop {
            let (left, right) = sockets;
            // On the second outage A uses the first agreement. B stays
            // offline past its deadline and must discard its copy.
            let (a_result, b_result) =
                tokio::join!(recover(&a, left, here, &pb, &mut sa, second), async {
                    sleep(Duration::from_secs(10)).await;
                    recover(&b, right, there, &pa, &mut sb, false).await
                });
            if !miss_first || second {
                break (a_result, b_result);
            }
            sockets = (a_result.0, b_result.0);
            second = true;
        }
    };
    // Keep polling the helper while the old connections drain. It is
    // dropped before either endpoint is allowed to make a direct attempt.
    let sockets = tokio::select! {
        result = broker => panic!("helper ended early: {result:?}"),
        result = clients => result,
        _ = sleep(Duration::from_secs(if miss_first { 67 } else { 32 }) + VALID) => panic!("meeting and port release did not complete"),
    };
    let ((left, a_until), (right, b_until)) = sockets;
    drop((left, right));
    for (state, pin, public, until) in [
        (&mut sa, &pb, here.public, a_until),
        (&mut sb, &pa, there.public, b_until),
    ] {
        let before = Instant::now();
        assert!(state.target(pin, public) == *pin);
        if state.refreshed {
            assert!(before < until);
        } else {
            // The late path cannot spend a stale proposal, even if it
            // points at the exact same endpoint as the original pin.
            assert!(Instant::now() >= until && state.route.has_confirmed_direct());
        }
    }
    direct(&mut sa, &mut sb).await;
    assert!(sa.history.endpoints.is_none() && sb.history.endpoints.is_none());
}

#[tokio::test]
async fn one_sided_primary_loss_converges_on_the_standby_after_two_moves() {
    move_both(true).await;
}

#[tokio::test]
async fn two_moving_nodes_exchange_contacts_and_reconnect_without_new_approval() {
    move_both(false).await;
}

async fn rebind_moved(label: &str, state: &mut Progress, here: Local, approved: &Pin) -> Candidate {
    let until = state.hint.as_ref().expect("signed contact required").until;
    let delay = state.retry();
    assert_eq!(delay, Duration::from_secs(2));
    sleep(delay).await;
    let started = Instant::now();
    let result = state
        .bind_next(here.bind.port(), Some(Ipv4Addr::LOCALHOST), Some(approved))
        .await;
    let finished = Instant::now();
    eprintln!(
        "fresh socket {label} budget_ms={} bind_ms={} remaining_ms={}",
        until.saturating_duration_since(started).as_millis(),
        finished.duration_since(started).as_millis(),
        until.saturating_duration_since(finished).as_millis()
    );
    let bound = result.unwrap_or_else(|err| {
        let kind = err.downcast_ref::<std::io::Error>().map(|e| e.kind());
        panic!("fresh socket {label} bind failed {kind:?}")
    });
    assert!(bound.bind == here.bind, "fresh socket {label} changed port");
    assert!(finished < until, "fresh socket {label} expired during bind");
    bound
}

async fn move_both(dual: bool) {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let helper = Keypair::generate_ed25519();
    let center = Candidate::reserve(0, true).await.unwrap();
    let old_a = Candidate::reserve(0, true).await.unwrap();
    let old_b = Candidate::reserve(0, true).await.unwrap();
    let new_a = Candidate::reserve(0, true).await.unwrap();
    let new_b = Candidate::reserve(0, true).await.unwrap();
    let (a0, b0) = (local(old_a.bind), local(old_b.bind));
    let (a1, b1) = (local(new_a.bind), local(new_b.bind));
    let original_a = pin(&a, a0.bind);
    let original_b = pin(&b, b0.bind);
    let via = pin(&helper, center.bind);
    // Both clients pin the same primary identity. For B its local view
    // of that endpoint is a silent socket. A gets valid but empty reports.
    let first = Keypair::generate_ed25519();
    let reachable = Candidate::reserve(0, true).await.unwrap();
    let silent = Candidate::reserve(0, true).await.unwrap();
    let from_a = pin(&first, reachable.bind);
    let from_b = pin(&first, silent.bind);
    let helpers_a = if dual {
        [Some(&from_a), Some(&via)]
    } else {
        [Some(&via), None]
    };
    let helpers_b = if dual {
        [Some(&from_b), Some(&via)]
    } else {
        [Some(&via), None]
    };
    let mode = Mode::Node {
        roaming: true,
        backup: Some(if dual { Backup::MeetDual } else { Backup::Meet }),
    };
    let (mut sa, mut sb) = (Progress::new(mode), Progress::new(mode));

    // Start with an actual pinned direct session. Move both sockets so
    // neither participant can recover just by initiating to the old one.
    drop((old_a, old_b));
    let direct = async {
        tokio::try_join!(
            connected(&a, a0, &original_b, helpers_a, &mut sa, mode),
            connected(&b, b0, &original_a, helpers_b, &mut sb, mode)
        )
    };
    assert!(timeout(Duration::from_secs(3), direct).await.is_err());
    assert!(sa.route.local_changed(a1) && sb.route.local_changed(b1));
    let _hold = tokio::join!(released(a0.bind.port()), released(b0.bind.port()));
    drop((new_a, new_b, center, reachable));
    let primary = service::serve(
        [original_a.clone(), original_b.clone()],
        first,
        service::Binding::Loopback,
        from_a.addr.clone(),
        from_a.addr.clone(),
    );
    let service = service::serve(
        [original_a.clone(), original_b.clone()],
        helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    // Each signed deadline is already running. As in the node, start
    // backoff and reclaim the port as soon as this peer agrees to retry.
    let recover = async |label: &str,
                         key: &Keypair,
                         here: Local,
                         approved: &Pin,
                         helpers: [Option<&Pin>; 2],
                         state: &mut Progress| {
        let result = connected(key, here, approved, helpers, state, mode).await;
        assert!(
            matches!(result, Ok(End::Reprobe)),
            "missing retry for {label}"
        );
        rebind_moved(label, state, here, approved).await
    };
    let clients = async {
        tokio::join!(
            recover("A", &a, a1, &original_b, helpers_a, &mut sa),
            recover("B", &b, b1, &original_a, helpers_b, &mut sb)
        )
    };
    // Poll the helpers while the old connections drain. Drop both
    // helpers before selecting either target for the direct attempt.
    let sockets = tokio::select! {
        result=service=>panic!("broker ended early: {result:?}"),
        result=primary, if dual => panic!("primary ended early: {result:?}"),
        result=clients=>result,
        _=sleep(Duration::from_secs(if dual { 46 } else { 25 }))=>panic!("meeting and port release did not complete"),
    };
    drop(sockets);
    // With the broker gone the normal supervisor's next attempt can use
    // a signed hint once, before its deadline, with the original identity.
    let target_b = sa.target(&original_b, a1.public);
    let target_a = sb.target(&original_a, b1.public);
    assert!(
        sa.refreshed && sb.refreshed,
        "contact expired before selection"
    );
    assert_eq!(target_a, pin(&a, a1.bind));
    assert_eq!(target_b, pin(&b, b1.bind));
    assert!(sa.hint.is_none() && sb.hint.is_none());
    assert_eq!(sa.route.target(&original_b), original_b);
    assert_eq!(sb.route.target(&original_a), original_a);
    let direct = async {
        tokio::try_join!(
            connected(&a, a1, &target_b, helpers_a, &mut sa, mode),
            connected(&b, b1, &target_a, helpers_b, &mut sb, mode)
        )
    };
    assert!(timeout(Duration::from_secs(3), direct).await.is_err());
    assert_eq!(sa.route.target(&original_b), target_b);
    assert_eq!(sb.route.target(&original_a), target_a);
}
