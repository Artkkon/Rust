//! Opt-in, isolated three-machine transport exercise. No production state.
use super::super::{HostingBehaviour, HostingBehaviourEvent};
use super::{super::build_hosting_swarm, super::BootstrapRetry, RelayReservation};
use futures::StreamExt;
use libp2p::{
    identity::Keypair,
    multiaddr::Protocol,
    ping, relay,
    swarm::{ConnectionId, SwarmEvent},
    Multiaddr, PeerId, Swarm,
};
use std::{
    collections::{HashMap, HashSet},
    env,
    path::PathBuf,
    time::{Duration, Instant},
};

pub(super) fn private_tcp(addr: &Multiaddr, pinned: bool) {
    let parts: Vec<_> = addr.iter().collect();
    match parts.as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if !pinned && ip.is_private() && *port >= 1024 => {
        }
        [Protocol::Ip4(ip), Protocol::Tcp(port), Protocol::P2p(_)]
            if pinned && ip.is_private() && *port >= 1024 => {}
        _ => panic!("lab requires explicit RFC1918 IPv4/TCP address and, for Relay, a PeerId"),
    }
}

pub(super) async fn lab_swarm(
    key: Keypair,
    listen: &Multiaddr,
    server: bool,
) -> Swarm<HostingBehaviour> {
    let mut s = build_hosting_swarm(key).await.unwrap();
    if !server {
        s.behaviour_mut().relay_server = relay::Behaviour::new(
            *s.local_peer_id(),
            relay::Config {
                max_reservations: 0,
                ..Default::default()
            },
        );
    }
    s.behaviour_mut().ping =
        ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(2)));
    s.listen_on(listen.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = s.select_next_some().await {
                assert_eq!(&address, listen);
                if server {
                    s.add_external_address(address);
                }
                break;
            }
        }
    })
    .await
    .expect("lab listener timeout");
    s
}

#[tokio::test]
#[ignore = "requires three authorized private-LAN machines; see handoff"]
async fn physical_relay_recovery() {
    let role = env::var("DH_NET_ROLE").expect("role");
    assert!(["relay", "reserve", "dial"].contains(&role.as_str()));
    let listen: Multiaddr = env::var("DH_NET_LISTEN").unwrap().parse().unwrap();
    private_tcp(&listen, false);
    let stop = PathBuf::from(env::var("DH_NET_STOP").unwrap());
    assert!(!stop.exists(), "stale stop marker");
    let restart = (role == "relay").then(|| PathBuf::from(env::var("DH_NET_RESTART").unwrap()));
    assert!(
        restart.as_ref().is_none_or(|p| !p.exists()),
        "stale restart marker"
    );
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let mut swarm = lab_swarm(key.clone(), &listen, role == "relay").await;
    println!("LAB_READY role={role} peer={id} listen={listen}");
    let mut relay_peer = None;
    let mut reservation = None;
    let mut bootstrap = None;
    let mut dial_peer = None;
    if role != "relay" {
        let pinned: Multiaddr = env::var("DH_NET_RELAY").unwrap().parse().unwrap();
        private_tcp(&pinned, true);
        let Some(Protocol::P2p(peer)) = pinned.iter().last() else {
            unreachable!()
        };
        relay_peer = Some(peer);
        bootstrap = BootstrapRetry::new(&pinned, id, Instant::now()).unwrap();
        if role == "reserve" {
            reservation = Some(RelayReservation::new(&pinned, id, Instant::now()).unwrap());
        } else {
            let dest: PeerId = env::var("DH_NET_DEST").unwrap().parse().unwrap();
            assert_ne!(dest, peer);
            dial_peer = Some(dest);
            swarm
                .dial(pinned.with(Protocol::P2pCircuit).with(Protocol::P2p(dest)))
                .unwrap();
        }
    }
    let mut conns = HashMap::<ConnectionId, (PeerId, bool)>::new();
    let mut reservations = HashSet::new();
    let mut relayed_ping = HashSet::new();
    let mut direct_ping = HashSet::new();
    let mut dcutr_success = HashSet::new();
    let mut direct_after_loss = HashSet::new();
    let mut relay_lost = false;
    let mut epoch = 0;
    let mut server_reservations = HashSet::new();
    let mut server_circuit = false;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tokio::time::timeout(Duration::from_secs(240), async {
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if stop.exists() { break; }
                    if epoch == 0 && restart.as_ref().is_some_and(|p| p.exists()) {
                        drop(swarm);
                        println!("LAB_RELAY_DOWN peer={id}");
                        tokio::time::sleep(Duration::from_secs(12)).await;
                        swarm = lab_swarm(key.clone(), &listen, true).await;
                        epoch = 1;
                        println!("LAB_RELAY_RESTARTED peer={id} listen={listen}");
                    }
                    let now = Instant::now();
                    if let Some(b) = bootstrap.as_mut() {
                        if let Some(opts) = b.take_attempt(now, swarm.is_connected(&b.peer)) {
                            let _ = swarm.dial(opts);
                        }
                    }
                    if let Some(r) = reservation.as_mut() { r.tick(&mut swarm, now); }
                }
                event = swarm.select_next_some() => {
                    let now = Instant::now();
                    if let Some(r) = reservation.as_mut() {
                        r.observe(&mut swarm, &event, now);
                        if let Some(l) = r.listener.as_ref().filter(|l| !l.addresses.is_empty()) {
                            if reservations.insert(l.id) {
                                println!("LAB_RESERVATION_CONFIRMED listener={:?} count={}", l.id, reservations.len());
                            }
                        }
                    }
                    match event {
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                            conns.insert(connection_id, (peer_id, endpoint.is_relayed()));
                            println!("LAB_CONNECTED peer={peer_id} conn={connection_id:?} relay={} addr={}", endpoint.is_relayed(), endpoint.get_remote_address());
                        }
                        SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, .. } => {
                            conns.remove(&connection_id);
                            println!("LAB_CLOSED peer={peer_id} conn={connection_id:?} remaining={num_established}");
                            if num_established == 0 && Some(peer_id) == relay_peer {
                                relay_lost = true;
                                if let Some(b) = bootstrap.as_mut() { b.connection_lost(now); }
                                println!("LAB_RELAY_LOST peer={peer_id}");
                            }
                        }
                        SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(relay::Event::ReservationReqAccepted { src_peer_id, renewed: false })) => {
                            server_reservations.insert((epoch, src_peer_id));
                            println!("LAB_SERVER_RESERVATION epoch={epoch} peer={src_peer_id}");
                        }
                        SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id })) => {
                            server_circuit = true;
                            println!("LAB_SERVER_CIRCUIT src={src_peer_id} dst={dst_peer_id}");
                        }
                        SwarmEvent::Behaviour(HostingBehaviourEvent::Dcutr(e)) => {
                            println!("LAB_DCUTR {e:?}");
                            if let Ok(conn) = e.result {
                                if conns.get(&conn) == Some(&(e.remote_peer_id, false)) {
                                    dcutr_success.insert(e.remote_peer_id);
                                }
                            }
                        }
                        SwarmEvent::Behaviour(HostingBehaviourEvent::Ping(e)) => {
                            if let (Ok(rtt), Some(&(peer, relayed))) = (e.result, conns.get(&e.connection)) {
                                assert_eq!(peer, e.peer);
                                println!("LAB_PING peer={peer} conn={:?} relay={relayed} ms={}", e.connection, rtt.as_millis());
                                if Some(peer) != relay_peer {
                                    if relayed { relayed_ping.insert(peer); }
                                    else { direct_ping.insert(peer); if relay_lost { direct_after_loss.insert(peer); } }
                                }
                            }
                        }
                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => println!("LAB_DIAL_ERROR {peer_id:?} {error:?}"),
                        _ => {}
                    }
                }
            }
        }
    }).await.expect("physical lab deadline; use stop marker after observations");
    if role == "relay" {
        assert!(server_circuit && epoch == 1);
        assert!(server_reservations
            .iter()
            .any(|(e, p)| *e == 0 && server_reservations.contains(&(1, *p))));
    } else {
        let expected =
            dial_peer.unwrap_or_else(|| *dcutr_success.iter().next().expect("DCUtR peer"));
        assert!(relayed_ping.contains(&expected), "relayed ping missing");
        assert!(dcutr_success.contains(&expected), "DCUtR missing");
        assert!(direct_ping.contains(&expected), "direct ping missing");
        assert!(
            direct_after_loss.contains(&expected),
            "direct ping after Relay loss missing"
        );
        if role == "reserve" {
            assert!(reservations.len() >= 2, "fresh reservation missing");
        }
    }
    println!("LAB_PASS role={role}");
}
