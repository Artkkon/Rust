//! Exercise the node's relay pool with controlled retry time.
use super::{
    tests::{make_relay, route},
    RelayPool,
};
use crate::p2p::{build_hosting_swarm, HostingBehaviour, HostingBehaviourEvent};
use futures::StreamExt;
use libp2p::{
    core::transport::dummy::DummyTransport,
    identity::Keypair,
    multiaddr::Protocol,
    swarm::{dummy, Config, ConnectionId, DialError, SwarmEvent},
    Multiaddr, PeerId, Swarm, Transport,
};
use std::time::{Duration, Instant};
use tokio::time::timeout;

fn offline() -> Swarm<dummy::Behaviour> {
    Swarm::new(
        DummyTransport::new().boxed(),
        dummy::Behaviour,
        PeerId::random(),
        Config::with_tokio_executor(),
    )
}

#[tokio::test]
async fn pending_dial_is_not_charged_for_extra_ticks() {
    let mut swarm = offline();
    let peer = PeerId::random();
    let start = Instant::now();
    let mut pool = RelayPool::new(&route(peer), *swarm.local_peer_id(), start).unwrap();
    pool.tick(&mut swarm, start);
    // Keep the accepted dial pending by withholding the terminal event.
    let before = &pool.candidates[0].bootstrap;
    let schedule = (before.due, before.delay);
    let unrelated = SwarmEvent::OutgoingConnectionError {
        connection_id: ConnectionId::new_unchecked(usize::MAX),
        peer_id: Some(peer),
        error: DialError::Aborted,
    };
    pool.observe(&mut swarm, &unrelated, start);
    let end = start + Duration::from_secs(120);
    pool.tick(&mut swarm, end);
    let after = &pool.candidates[0].bootstrap;
    assert_eq!((after.due, after.delay), schedule);
    let failure = timeout(Duration::from_secs(3), swarm.select_next_some())
        .await
        .unwrap();
    assert!(
        matches!(failure, SwarmEvent::OutgoingConnectionError { peer_id: Some(p), .. } if p == peer)
    );
    pool.observe(&mut swarm, &failure, end);
    assert_eq!(
        pool.candidates[0].bootstrap.due,
        end + Duration::from_secs(2)
    );
    pool.observe(&mut swarm, &failure, end + Duration::from_secs(1));
    assert_eq!(
        pool.candidates[0].bootstrap.due,
        end + Duration::from_secs(2)
    );
}

#[tokio::test]
async fn busy_peer_does_not_consume_a_pool_retry() {
    let mut swarm = offline();
    let peer = PeerId::random();
    let start = Instant::now();
    let mut pool = RelayPool::new(&route(peer), *swarm.local_peer_id(), start).unwrap();
    // Simulate an existing outbound attempt from another swarm behaviour.
    let opts = pool.candidates[0]
        .bootstrap
        .ready_dial(start, false)
        .unwrap();
    let external = opts.connection_id();
    swarm.dial(opts).unwrap();
    pool.tick(&mut swarm, start);
    let c = &pool.candidates[0];
    assert!(c.in_flight.is_none());
    assert_eq!(c.bootstrap.delay, Duration::from_secs(2));
    let event = timeout(Duration::from_secs(3), swarm.select_next_some())
        .await
        .unwrap();
    assert!(
        matches!(event, SwarmEvent::OutgoingConnectionError { connection_id, .. } if connection_id == external)
    );
    pool.observe(&mut swarm, &event, start);
    pool.tick(&mut swarm, start + Duration::from_secs(1));
    assert!(pool.candidates[0].in_flight.is_none());
    pool.tick(&mut swarm, start + Duration::from_secs(2));
    assert_ne!(pool.candidates[0].in_flight.unwrap(), external);
}

#[tokio::test]
async fn eight_offline_candidates_keep_retrying_for_a_simulated_hour() {
    const N: usize = 8;
    const WINDOWS: [(u64, u64); 6] = [(2, 2), (4, 5), (8, 10), (16, 20), (32, 40), (54, 60)];
    let config = (0..N)
        .map(|_| route(PeerId::random()))
        .collect::<Vec<_>>()
        .join(";");
    let mut swarm = offline();
    let start = Instant::now();
    let mut pool = RelayPool::new(&config, *swarm.local_peer_id(), start).unwrap();
    let mut next = [start; N];
    let mut attempts = [0usize; N];
    let mut cursor = 0;
    timeout(Duration::from_secs(15), async {
        for tick in 0..7200 {
            let now = start + Duration::from_millis(tick * 500);
            let expected = (0..N).map(|n| (cursor + n) % N).find(|&i| next[i] <= now);
            pool.tick(&mut swarm, now);
            assert!(pool.active.is_none());
            assert!(pool
                .candidates
                .iter()
                .all(|c| c.reservation.listener_id().is_none()));
            let mut pending = pool
                .candidates
                .iter()
                .enumerate()
                .filter_map(|(i, c)| c.in_flight.map(|id| (i, id)));
            let dial = pending.next();
            assert!(pending.next().is_none());
            assert_eq!(dial.map(|(i, _)| i), expected);
            let Some((i, id)) = dial else { continue };
            // Up to seven other ready candidates can get a turn first.
            assert!(now - next[i] <= Duration::from_millis(3500));
            let event = swarm.select_next_some().await;
            assert!(matches!(&event, SwarmEvent::OutgoingConnectionError {
                connection_id, peer_id: Some(peer), ..
            } if *connection_id == id && *peer == pool.candidates[i].bootstrap.peer));
            pool.observe(&mut swarm, &event, now);
            let c = &pool.candidates[i];
            assert!(c.in_flight.is_none());
            let (lo, hi) = WINDOWS[attempts[i].min(WINDOWS.len() - 1)];
            let window = Duration::from_secs(lo)..=Duration::from_secs(hi);
            assert!(window.contains(&(c.bootstrap.due - now)));
            attempts[i] += 1;
            next[i] = c.bootstrap.due;
            cursor = (i + 1) % N;
        }
    })
    .await
    .expect("offline retry simulation stalled");
    // Even at the 60 s cap, allowing seven extra ticks per turn, every
    // candidate gets more than 57 turns. The 54 s minimum bounds the other end.
    assert!(attempts.iter().all(|n| (58..=72).contains(n)));
    println!("one simulated hour, completed attempts per candidate {attempts:?}");
}

async fn next_event(
    pool: &mut RelayPool,
    client: &mut Swarm<HostingBehaviour>,
    relay: &mut Swarm<HostingBehaviour>,
    now: Instant,
) -> SwarmEvent<HostingBehaviourEvent> {
    loop {
        tokio::select! {
            _ = relay.select_next_some() => {}
            event = client.select_next_some() => {
                pool.observe(client, &event, now);
                return event;
            }
        }
    }
}

#[tokio::test]
async fn unconfirmed_transport_losses_do_not_reset_backoff() {
    let (mut relay, address) = make_relay(false).await;
    let peer = *relay.local_peer_id();
    let mut client = build_hosting_swarm(Keypair::generate_ed25519())
        .await
        .unwrap();
    let mut now = Instant::now();
    let mut pool = RelayPool::new(&address.to_string(), *client.local_peer_id(), now).unwrap();
    timeout(Duration::from_secs(15), async {
        for minimum in [2, 4, 8, 16] {
            pool.tick(&mut client, now);
            let dial = pool.candidates[0].in_flight.unwrap();
            let mut authenticated = false;
            loop {
                let event = next_event(&mut pool, &mut client, &mut relay, now).await;
                match event {
                    SwarmEvent::ConnectionEstablished {
                        peer_id,
                        connection_id,
                        ..
                    } if peer_id == peer => {
                        assert_eq!(connection_id, dial);
                        authenticated = true;
                        client.disconnect_peer_id(peer).unwrap();
                    }
                    SwarmEvent::ConnectionClosed {
                        peer_id,
                        connection_id,
                        num_established: 0,
                        ..
                    } if peer_id == peer && connection_id == dial => break,
                    _ => {}
                }
            }
            assert!(authenticated && pool.active.is_none());
            let due = pool.candidates[0].bootstrap.due;
            assert!(due >= now + Duration::from_secs(minimum));
            assert!(due <= now + Duration::from_secs(minimum + minimum / 4));
            now = due;
        }
        // The same server now stays connected long enough to reserve.
        assert_eq!(pool.candidates[0].bootstrap.delay, Duration::from_secs(32));
        let id = confirm_route(&mut pool, 0, &mut client, &mut relay, now).await;
        assert_eq!(pool.candidates[0].bootstrap.delay, Duration::from_secs(2));
        client.disconnect_peer_id(peer).unwrap();
        loop {
            let event = next_event(&mut pool, &mut client, &mut relay, now).await;
            if matches!(event, SwarmEvent::ConnectionClosed {
                peer_id, connection_id, num_established: 0, ..
            } if peer_id == peer && connection_id == id)
            {
                break;
            }
        }
        assert!(pool.active.is_none());
        assert_eq!(
            pool.candidates[0].bootstrap.due,
            now + Duration::from_secs(2)
        );
    })
    .await
    .expect("unconfirmed connections must retry");
}

// Drive a fresh dial through a real Noise connection and a real circuit address.
// A connected socket and a listener allocated by listen_on are both insufficient.
async fn confirm_route(
    pool: &mut RelayPool,
    index: usize,
    client: &mut Swarm<HostingBehaviour>,
    relay: &mut Swarm<HostingBehaviour>,
    now: Instant,
) -> ConnectionId {
    let peer = *relay.local_peer_id();
    let local = *client.local_peer_id();
    let delay = pool.candidates[index].bootstrap.delay;
    pool.tick(client, now);
    let id = pool.candidates[index].in_flight.unwrap();
    let mut started = None;
    loop {
        let event = next_event(pool, client, relay, now).await;
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                ..
            } if connection_id == id => {
                assert_eq!(peer_id, peer);
                assert_eq!(pool.candidates[index].bootstrap.delay, delay);
                pool.tick(client, now);
                assert_eq!(pool.active, Some(index));
                let listener_id = pool.candidates[index].reservation.listener_id().unwrap();
                started = Some(listener_id);
                let wrong = route(PeerId::random())
                    .parse::<Multiaddr>()
                    .unwrap()
                    .with(Protocol::P2pCircuit)
                    .with(Protocol::P2p(local));
                pool.observe(
                    client,
                    &SwarmEvent::NewListenAddr {
                        listener_id,
                        address: wrong,
                    },
                    now,
                );
                let c = &pool.candidates[index];
                assert_eq!(c.bootstrap.delay, delay);
                assert!(c
                    .reservation
                    .listener
                    .as_ref()
                    .unwrap()
                    .addresses
                    .is_empty());
            }
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if Some(listener_id) == started => {
                let c = &pool.candidates[index];
                let expected = c
                    .bootstrap
                    .address
                    .clone()
                    .with(Protocol::P2pCircuit)
                    .with(Protocol::P2p(local));
                assert_eq!(address, expected);
                assert!(c
                    .reservation
                    .listener
                    .as_ref()
                    .unwrap()
                    .addresses
                    .contains(&expected));
                assert!(c.in_flight.is_none());
                return id;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn wrong_peer_id_never_replaces_pin_or_preempts_healthy_backup() {
    let (mut wrong, mut first) = make_relay(false).await;
    let actual = *wrong.local_peer_id();
    let expected = PeerId::random();
    assert_eq!(first.pop(), Some(Protocol::P2p(actual)));
    first.push(Protocol::P2p(expected));
    let (mut backup, second) = make_relay(false).await;
    let mut client = build_hosting_swarm(Keypair::generate_ed25519())
        .await
        .unwrap();
    let start = Instant::now();
    let mut pool =
        RelayPool::new(&format!("{first};{second}"), *client.local_peer_id(), start).unwrap();
    timeout(Duration::from_secs(12), async {
        pool.tick(&mut client, start);
        let id = pool.candidates[0].in_flight.unwrap();
        loop {
            let event = next_event(&mut pool, &mut client, &mut wrong, start).await;
            assert!(pool.active.is_none());
            assert!(!client.is_connected(&actual) && !client.is_connected(&expected));
            if let SwarmEvent::OutgoingConnectionError {
                connection_id,
                error,
                ..
            } = event
            {
                assert_eq!(connection_id, id);
                assert!(
                    matches!(error, DialError::WrongPeerId { obtained, .. } if obtained == actual)
                );
                break;
            }
        }
        let a = &pool.candidates[0];
        assert_eq!(a.bootstrap.address, first);
        assert_eq!(a.reservation.peer(), expected);
        assert!(a.in_flight.is_none());
        assert_eq!(a.bootstrap.due, start + Duration::from_secs(2));
        confirm_route(
            &mut pool,
            1,
            &mut client,
            &mut backup,
            start + Duration::from_millis(500),
        )
        .await;
        let listener = pool.candidates[1].reservation.listener_id().unwrap();
        for secs in [2, 60, 120] {
            pool.tick(&mut client, start + Duration::from_secs(secs));
            assert_eq!(pool.active, Some(1));
            assert_eq!(pool.candidates[1].reservation.listener_id(), Some(listener));
            assert!(pool.candidates[0].in_flight.is_none());
            assert!(pool.candidates[0].reservation.listener_id().is_none());
        }
    })
    .await
    .expect("pin mismatch must allow a healthy backup");
}
