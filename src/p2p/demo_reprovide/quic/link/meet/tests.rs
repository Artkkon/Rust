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
    progress.last_pair = Some(baseline.clone());
    let start = Instant::now();
    let mut window = Window::new([1; 16], start, false);
    window.confirmed(&mut progress, here, &original, moved.clone(), start);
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
    assert_eq!(progress.last_pair, Some(baseline.clone()));
    assert!(progress.hint.is_none());

    // A replacement session may propose the same move again. Even an
    // agreed proposal is unusable if our own mapping changes a second time.
    let later = start + Duration::from_secs(17);
    let mut again = Window::new([1; 16], later, true);
    assert_eq!(again.stop, later + PRIMARY_WAIT);
    again.confirmed(&mut progress, here, &original, moved, later);
    assert_eq!(again.stop, later + PRIMARY_REJOIN);
    assert_eq!(again.pending.until, later + VALID);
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
    assert_eq!(progress.last_pair, Some(baseline));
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
            exercise(&a, a0, approved(original_b), false),
            exercise(&b, b0, approved(original_a), true)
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
    assert!(progress.hint.is_none() && progress.last_pair.is_none());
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
    let node = supervise(&a, here.bind.port(), true, rx, mode);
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
fn unchanged_pair_needs_a_prior_direct_reply_and_can_only_retry_once() {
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
        window.confirmed(state, here, &partner, candidate.clone(), at);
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
    assert!(live.hint.is_none() && live.last_pair.is_none());
    live.hint = proof(&mut live, now, &partner, false);
    assert_eq!(live.target(&partner, here.public), partner);
    assert!(live.refreshed && live.hint.is_none());

    // A failed dial cannot be rearmed by another fresh response, even on
    // the other helper. An actual address change is still eligible.
    assert!(proof(&mut live, now + POLL, &partner, true).is_none());
    assert!(proof(&mut live, now + WAIT, &partner, false).is_none());
    assert!(proof(&mut live, now + WAIT, &next, false).is_some());
    assert_eq!(live.route.target(&partner), partner);
    let mut reapproved = Progress::new(mode);
    assert!(proof(&mut reapproved, now, &partner, true).is_none());
}

// The direct dialer returns first while the other socket is silent. When
// the second participant returns the dialer is already at the helper. Both
// handshakes must time out on the original ports before the rendezvous.
#[tokio::test]
async fn unchanged_pair_reconnects_before_a_healthy_helper_expires() {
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
    drop((left, center));
    let broker = service::serve(
        [pa.clone(), pb.clone()],
        helper,
        service::Binding::Loopback,
        via.addr.clone(),
        via.addr.clone(),
    );
    let clients = async {
        let delayed = async {
            sleep(Duration::from_secs(10)).await;
            drop(right);
            connected(&b, there, &pa, [Some(&via), None], &mut sb, mode).await
        };
        let result = tokio::try_join!(
            connected(&a, here, &pb, [Some(&via), None], &mut sa, mode),
            delayed
        );
        assert!(
            matches!(result, Ok((End::Reprobe, End::Reprobe))),
            "both participants must agree on a retry"
        );
    };
    tokio::select! {
        result = broker => panic!("helper ended early: {result:?}"),
        _ = clients => {},
        _ = sleep(Duration::from_secs(32)) => panic!("unchanged contacts must not keep both participants at the helper"),
    }
    // No helper from this point on. Both agreed hints must still be fresh
    // when the original sockets are reclaimed, even though the pins match.
    sleep(Duration::from_secs(2)).await;
    let (left, right) = tokio::join!(
        Candidate::rebind(here.bind.port(), true, sa.bind_deadline()),
        Candidate::rebind(there.bind.port(), true, sb.bind_deadline())
    );
    drop((left.unwrap(), right.unwrap()));
    assert_eq!(sa.target(&pb, here.public), pb);
    assert_eq!(sb.target(&pa, there.public), pa);
    assert!(sa.refreshed && sb.refreshed);
    direct(&mut sa, &mut sb).await;
    assert!(sa.last_pair.is_none() && sb.last_pair.is_none());
}

#[tokio::test]
async fn one_sided_primary_loss_converges_on_the_standby_after_two_moves() {
    move_both(true).await;
}

#[tokio::test]
async fn two_moving_nodes_exchange_contacts_and_reconnect_without_new_approval() {
    move_both(false).await;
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
    let clients = async {
        let result = tokio::try_join!(
            connected(&a, a1, &original_b, helpers_a, &mut sa, mode),
            connected(&b, b1, &original_a, helpers_b, &mut sb, mode)
        );
        assert!(
            matches!(result, Ok((End::Reprobe, End::Reprobe))),
            "both participants must initiate a retry"
        );
    };
    tokio::select! {
        result=service=>panic!("broker ended early: {result:?}"),
        result=primary, if dual => panic!("primary ended early: {result:?}"),
        _=clients=>{},
        _=sleep(Duration::from_secs(if dual { 46 } else { 25 }))=>panic!("both contact updates must complete"),
    }
    // The supervisor retries after a two-second backoff.
    sleep(Duration::from_secs(2)).await;
    let (left, right) = tokio::join!(
        Candidate::rebind(a1.bind.port(), true, sa.hint.as_ref().map(|h| h.until)),
        Candidate::rebind(b1.bind.port(), true, sb.hint.as_ref().map(|h| h.until))
    );
    drop((
        left.expect("fresh socket A"),
        right.expect("fresh socket B"),
    ));
    // With the broker gone the normal supervisor's next attempt can use
    // a signed hint once, before its deadline, with the original identity.
    let target_b = sa.target(&original_b, a1.public);
    let target_a = sb.target(&original_a, b1.public);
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
