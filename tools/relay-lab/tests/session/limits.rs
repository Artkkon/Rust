//! Test-only peers for exercising the real worker's fixed circuit limits.
//! They can reach only the local ephemeral port created by this test.
use super::{Proc, BIND, RELAY};
use futures::StreamExt;
use libp2p::{
    multiaddr::Protocol,
    noise, relay,
    request_response::{self as rr, ProtocolSupport},
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use std::time::Duration;
use tokio::time::{timeout, Instant};

#[derive(NetworkBehaviour)]
struct TestPeer {
    relay: relay::client::Behaviour,
    data: rr::cbor::Behaviour<Vec<u8>, u32>,
}

fn peer() -> Swarm<TestPeer> {
    SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, relay| TestPeer {
            relay,
            data: rr::cbor::Behaviour::new(
                [(
                    StreamProtocol::new("/dh/test/relay-budget/1"),
                    ProtocolSupport::Full,
                )],
                rr::Config::default(),
            ),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

struct Active {
    relay: Proc,
    tx: Swarm<TestPeer>,
    rx: Swarm<TestPeer>,
    connection: ConnectionId,
    via: Multiaddr,
    started: Instant,
}

async fn reserve(a: PeerId, rx: &mut Swarm<TestPeer>) -> (Proc, Multiaddr) {
    let b = *rx.local_peer_id();
    let mut relay = Proc::new(RELAY, &["--serve-once"]);
    relay.input(&format!("{BIND}\n{a}\n{b}\nSERVE")).await;
    let line = relay.until("LOCAL_RELAY ").await;
    let direct: Multiaddr = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(matches!(direct.iter().collect::<Vec<_>>().as_slice(),
            [Protocol::Ip4(ip), Protocol::Tcp(1..), Protocol::P2p(_)] if ip.is_loopback()));
    let via = direct.with(Protocol::P2pCircuit);
    let route = via.clone().with(Protocol::P2p(b));
    let listener = rx.listen_on(via.clone()).unwrap();
    loop {
        if let SwarmEvent::NewListenAddr {
            listener_id,
            address,
        } = rx.select_next_some().await
        {
            assert!(listener_id == listener && address == route);
            break;
        }
    }
    (relay, via)
}

// This receiver speaks only the test budget protocol. The sender must verify
// the pinned circuit, then fail the actual echo exchange without claiming delivery.
#[tokio::test]
async fn verified_circuit_without_echo_protocol() {
    timeout(Duration::from_secs(12), async {
        let (mut tx, a) = Proc::client("send").await;
        let mut rx = peer();
        let (relay, mut direct) = reserve(a.parse().unwrap(), &mut rx).await;
        assert_eq!(direct.pop(), Some(Protocol::P2pCircuit));
        tx.input(&format!("{direct}\n{}", rx.local_peer_id())).await;
        let finish = tx.failed_at("send", "connected", "circuit_verified");
        tokio::pin!(finish);
        loop {
            tokio::select! {
                _ = &mut finish => break,
                _ = rx.select_next_some() => {}
            }
        }
        relay.finish(true, "RELAY_ENDED").await;
    })
    .await
    .unwrap();
}

impl Active {
    async fn start() -> Self {
        let (mut tx, mut rx) = (peer(), peer());
        let b = *rx.local_peer_id();
        let (relay, via) = reserve(*tx.local_peer_id(), &mut rx).await;
        let route = via.clone().with(Protocol::P2p(b));
        let started = Instant::now();
        tx.dial(route).unwrap();
        let connection = loop {
            tokio::select! {
                event = tx.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } = event {
                        if peer_id == b {
                            assert!(endpoint.is_relayed());
                            break connection_id;
                        }
                    }
                }
                _ = rx.select_next_some() => {}
            }
        };
        let mut active = Self {
            relay,
            tx,
            rx,
            connection,
            via,
            started,
        };
        active.ack().await;
        active
    }

    async fn ack(&mut self) {
        let (a, b) = (*self.tx.local_peer_id(), *self.rx.local_peer_id());
        let id = self.tx.behaviour_mut().data.send_request(&b, vec![1; 32]);
        let mut answered = false;
        loop {
            tokio::select! {
                event = self.tx.select_next_some() => match event {
                    SwarmEvent::Behaviour(TestPeerEvent::Data(rr::Event::Message {
                        peer, connection_id, message: rr::Message::Response { request_id, response }
                    })) => {
                        assert!(answered && peer == b && id == request_id && self.connection == connection_id);
                        assert_eq!(response, 32);
                        return;
                    }
                    SwarmEvent::ConnectionClosed { .. } => panic!("lost admitted connection"),
                    _ => {}
                },
                event = self.rx.select_next_some() => {
                    if let SwarmEvent::Behaviour(TestPeerEvent::Data(rr::Event::Message {
                        peer, message: rr::Message::Request { request, channel, .. }, ..
                    })) = event {
                        assert!(peer == a && !answered && request == [1; 32]);
                        self.rx.behaviour_mut().data.send_response(channel, 32).unwrap();
                        answered = true;
                    }
                }
            }
        }
    }

    async fn expect_cutoff(mut self, reason: &str) -> Duration {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut errors = BufReader::new(self.relay.child.stderr.take().unwrap()).lines();
        loop {
            tokio::select! {
                result = errors.next_line() => {
                    assert_eq!(result.unwrap().as_deref(), Some(reason));
                    break;
                }
                _ = self.tx.select_next_some() => {}
                event = self.rx.select_next_some() => {
                    assert!(!matches!(event, SwarmEvent::Behaviour(TestPeerEvent::Data(
                        rr::Event::Message { .. }))), "oversized message was delivered");
                }
            }
        }
        assert_eq!(self.relay.child.wait().await.unwrap().code(), Some(1));
        self.started.elapsed()
    }

    async fn expect_refusal(&mut self, reason: &str) {
        let refused = self.relay.until(reason);
        tokio::pin!(refused);
        loop {
            tokio::select! {
                _ = &mut refused => return,
                _ = self.tx.select_next_some() => {}
                _ = self.rx.select_next_some() => {}
            }
        }
    }
}

#[tokio::test]
async fn circuit_byte_limit_after_ack() {
    timeout(Duration::from_secs(15), async {
        let mut active = Active::start().await;
        let dst = *active.rx.local_peer_id();
        active
            .tx
            .behaviour_mut()
            .data
            .send_request(&dst, vec![1; 96 * 1024]);
        let elapsed = active
            .expect_cutoff("FAILED relay circuit byte limit")
            .await;
        assert!(elapsed < Duration::from_secs(10));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn circuit_time_limit_after_ack() {
    timeout(Duration::from_secs(18), async {
        let elapsed = Active::start()
            .await
            .expect_cutoff("FAILED relay circuit duration limit")
            .await;
        assert!(elapsed >= Duration::from_secs(10));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn second_reservation_does_not_evict_the_first() {
    timeout(Duration::from_secs(12), async {
        let mut active = Active::start().await;
        active.tx.listen_on(active.via.clone()).unwrap();
        active
            .expect_refusal("RELAY_REFUSED reservation_limit")
            .await;
        active.ack().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn second_circuit_does_not_evict_the_first() {
    timeout(Duration::from_secs(12), async {
        let mut active = Active::start().await;
        let dst = *active.rx.local_peer_id();
        active
            .tx
            .dial(active.via.clone().with(Protocol::P2p(dst)))
            .unwrap();
        active.expect_refusal("RELAY_REFUSED circuit_limit").await;
        active.ack().await;
    })
    .await
    .unwrap();
}
