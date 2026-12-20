//! Manual physical dual-relay failover exercise, using the production pool.
use super::super::super::HostingBehaviourEvent;
use super::{
    super::physical_lab::{lab_swarm, private_tcp},
    RelayPool,
};
use futures::StreamExt;
use libp2p::{identity::Keypair, multiaddr::Protocol, relay, swarm::SwarmEvent, Multiaddr, PeerId};
use std::{
    collections::HashSet,
    env,
    path::PathBuf,
    time::{Duration, Instant},
};

fn marker(name: &str) -> PathBuf {
    let p = PathBuf::from(env::var(name).expect(name));
    assert!(!p.exists(), "stale marker {name}");
    p
}

async fn relay_role(role: &str, key: Keypair, listen: Multiaddr, stop: PathBuf) {
    let down = marker("DH_POOL_DOWN");
    let up = marker("DH_POOL_UP");
    let peer = key.public().to_peer_id();
    let mut swarm = Some(lab_swarm(key.clone(), &listen, true).await);
    println!("POOL_READY role={role} peer={peer} listen={listen}");
    let mut epoch = 0;
    let mut reservations = HashSet::new();
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    let mut went_down = false;
    loop {
        if stop.exists() {
            break;
        }
        if !went_down && down.exists() {
            drop(swarm.take());
            went_down = true;
            println!("POOL_RELAY_DOWN role={role} peer={peer}");
        }
        if role == "relay-a" && went_down && epoch == 0 && up.exists() {
            swarm = Some(lab_swarm(key.clone(), &listen, true).await);
            epoch = 1;
            println!("POOL_RELAY_UP role={role} peer={peer} epoch={epoch}");
        }
        if let Some(s) = swarm.as_mut() {
            tokio::select! {
                _ = interval.tick() => {},
                e = s.select_next_some() => {
                    if let SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(relay::Event::ReservationReqAccepted {src_peer_id,renewed:false})) = e {
                        reservations.insert((epoch,src_peer_id));
                        println!("POOL_SERVER_CONFIRMED role={role} epoch={epoch} client={src_peer_id}");
                    }
                }
            }
        } else {
            interval.tick().await;
        }
    }
    assert!(went_down);
    assert!(!reservations.is_empty());
    if role == "relay-a" {
        assert_eq!(epoch, 1);
        assert!(reservations
            .iter()
            .any(|(e, p)| *e == 0 && reservations.contains(&(1, *p))));
    }
}

async fn client_role(key: Keypair, listen: Multiaddr, stop: PathBuf) {
    let a: Multiaddr = env::var("DH_POOL_RELAY_A").unwrap().parse().unwrap();
    let b: Multiaddr = env::var("DH_POOL_RELAY_B").unwrap().parse().unwrap();
    private_tcp(&a, true);
    private_tcp(&b, true);
    let Some(Protocol::P2p(a_id)) = a.iter().last() else {
        unreachable!()
    };
    let Some(Protocol::P2p(b_id)) = b.iter().last() else {
        unreachable!()
    };
    let mut swarm = lab_swarm(key, &listen, false).await;
    let id = *swarm.local_peer_id();
    let mut pool = RelayPool::new(&format!("{a};{b}"), id, Instant::now()).unwrap();
    println!("POOL_READY role=client peer={id} listen={listen}");
    let mut phase = 0;
    let mut listener_ids = HashSet::new();
    let mut outage_errors = HashSet::<PeerId>::new();
    let mut outage_dials = 0;
    let mut outage_start = None;
    let mut outage_logged = false;
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if stop.exists() { break; }
                let now = Instant::now();
                let previous: Vec<_> = pool.candidates.iter().map(|c| c.in_flight).collect();
                pool.tick(&mut swarm,now);
                let attempts = pool.candidates.iter().zip(previous)
                    .filter(|(c, old)| old.is_none() && c.in_flight.is_some()).count();
                assert!(attempts <= 1,"more than one dial per tick");
                if phase==3 { outage_dials += attempts; }
            }
            e = swarm.select_next_some() => {
                if let SwarmEvent::OutgoingConnectionError{peer_id:Some(p),error,..} = &e {
                    if *p == a_id || *p == b_id {
                        println!("POOL_DIAL_ERROR peer={p} {error:?}");
                        if phase==3 {outage_errors.insert(*p);}
                    }
                }
                if let SwarmEvent::ConnectionClosed{peer_id,num_established:0,..} = &e {
                    println!("POOL_PEER_LOST peer={peer_id}");
                }
                pool.observe(&mut swarm,&e,Instant::now());
            }
        }
        assert!(
            pool.candidates
                .iter()
                .filter(|c| c.reservation.listener_id().is_some())
                .count()
                <= 1
        );
        let confirmed = pool.active.and_then(|i| {
            let r = &pool.candidates[i].reservation;
            r.listener
                .as_ref()
                .filter(|l| !l.addresses.is_empty())
                .map(|l| (r.peer(), l.id))
        });
        if let Some((peer, listener)) = confirmed {
            if listener_ids.insert(listener) {
                match phase {
                    0 => {
                        assert_eq!(peer, a_id);
                        phase = 1;
                    }
                    1 => {
                        assert_eq!(peer, b_id);
                        phase = 2;
                    }
                    3 => {
                        assert_eq!(peer, a_id);
                        assert!(outage_logged);
                        phase = 4;
                    }
                    _ => panic!("unexpected new reservation in phase {phase}"),
                }
                println!("POOL_CLIENT_CONFIRMED phase={phase} peer={peer} listener={listener:?}");
            }
        } else if phase == 2 && !swarm.is_connected(&a_id) && !swarm.is_connected(&b_id) {
            phase = 3;
            outage_start = Some(Instant::now());
            println!("POOL_ALL_DOWN no confirmed reservation");
        }
        if phase == 3
            && !outage_logged
            && outage_errors.contains(&a_id)
            && outage_errors.contains(&b_id)
        {
            // Both independently failed; retries remain active. The counter
            // is measured, not an assertion that retries stop permanently.
            assert!(confirmed.is_none());
            assert!(outage_dials >= 2);
            outage_logged = true;
            println!(
                "POOL_ALL_DOWN_RETRY attempts={outage_dials} elapsed_ms={}",
                outage_start.unwrap().elapsed().as_millis()
            );
        }
    }
    assert_eq!(phase, 4);
    assert_eq!(listener_ids.len(), 3);
}

#[tokio::test]
#[ignore = "requires three authorized physical machines and explicit private addresses"]
async fn physical_pool_failover() {
    let role = env::var("DH_POOL_ROLE").unwrap();
    assert!(["relay-a", "relay-b", "client"].contains(&role.as_str()));
    let listen: Multiaddr = env::var("DH_POOL_LISTEN").unwrap().parse().unwrap();
    private_tcp(&listen, false);
    let stop = marker("DH_POOL_STOP");
    let key = Keypair::generate_ed25519();
    tokio::time::timeout(Duration::from_secs(300), async {
        if role == "client" {
            client_role(key, listen, stop).await;
        } else {
            relay_role(&role, key, listen, stop).await;
        }
    })
    .await
    .expect("physical pool lab deadline");
    println!("POOL_PASS role={role}");
}
