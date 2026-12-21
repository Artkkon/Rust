//! One direct, opt-in measurement between two pinned existing instances.
//! No other transports, DHT, relay, hosting RPC, payment or persistence.
use super::{
    identity_backup, literal_peer, node_state_directory, Error, NodeIdentity, Reference,
    SealedWorkload, Snapshot, MAX_FILE,
};
use futures::StreamExt;
use libp2p::{
    identity::Keypair,
    multiaddr::Protocol,
    request_response as rr,
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        SwarmEvent,
    },
    Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{net::Ipv4Addr, path::Path, time::Duration};

pub(crate) const USAGE: &str = "p2p <port> /ip4/<remote-ip>/udp/<port>/quic-v1/p2p/<remote-peer> demo-quic-serve|demo-quic-check --bind <local-IPv4> --host <host-peer> --client <client-peer> --pin <absolute-path>";
const PROTOCOL: StreamProtocol = StreamProtocol::new("/decentral-host/demo-recovery-quic/1.0.0");

struct Route {
    listen: Multiaddr,
    remote: Multiaddr,
    local_peer: PeerId,
    remote_peer: PeerId,
    serving: bool,
    #[cfg(test)]
    disconnect_before_ack: bool,
}

impl Route {
    fn parse(args: &[String]) -> Result<Self, &'static str> {
        if args.len() != 11
            || args[3] != "--bind"
            || args[5] != "--host"
            || args[7] != "--client"
            || args[9] != "--pin"
        {
            return Err(USAGE);
        }
        let serving = match args[2].as_str() {
            "demo-quic-serve" => true,
            "demo-quic-check" => false,
            _ => return Err(USAGE),
        };
        let host = literal_peer(&args[6])?;
        let client = literal_peer(&args[8])?;
        let (local_peer, remote_peer) = if serving {
            (host, client)
        } else {
            (client, host)
        };
        let bind: Ipv4Addr = args[4].parse().map_err(|_| USAGE)?;
        let port: u16 = args[0].parse().map_err(|_| USAGE)?;
        let mut remote: Multiaddr = args[1].parse().map_err(|_| USAGE)?;
        if port < 1024
            || port.to_string() != args[0]
            || host == client
            || !(bind.is_private() || bind == Ipv4Addr::LOCALHOST)
            || remote.to_string() != args[1]
            || remote.pop() != Some(Protocol::P2p(remote_peer))
        {
            return Err(USAGE);
        }
        let listen = Multiaddr::empty()
            .with(Protocol::Ip4(bind))
            .with(Protocol::Udp(port))
            .with(Protocol::QuicV1);
        match remote.iter().collect::<Vec<_>>().as_slice() {
            [Protocol::Ip4(ip), Protocol::Udp(p), Protocol::QuicV1]
                if *p >= 1024
                    && ip.octets()[0] != 0
                    && ip.octets()[0] < 224
                    && !ip.is_link_local()
                    && ((bind == Ipv4Addr::LOCALHOST && *ip == bind)
                        || (bind.is_private() && !ip.is_loopback()))
                    && remote != listen => {}
            _ => return Err(USAGE),
        }
        Ok(Self {
            listen,
            remote,
            local_peer,
            remote_peer,
            serving,
            #[cfg(test)]
            disconnect_before_ack: false,
        })
    }

    fn accepts(&self, peer: PeerId, addr: &Multiaddr) -> bool {
        peer == self.remote_peer
            && (addr == &self.remote || addr == &self.remote.clone().with(Protocol::P2p(peer)))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Read {
        slot: String,
        digest: [u8; 32],
        discovery: [u8; 32],
    },
    Ack {
        challenge: [u8; 32],
        digest: [u8; 32],
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Reply {
    Snapshot { json: String, challenge: [u8; 32] },
    Confirmed,
}

// One transfer per session. A successful write to the QUIC stream alone
// cannot produce a positive result on either side.
enum Stage {
    Ready,
    AwaitingAck([u8; 32]),
    SendingConfirmation(rr::InboundRequestId),
    AwaitingData(rr::OutboundRequestId),
    AwaitingConfirmation(rr::OutboundRequestId),
}

fn verified_ack(reference: &Reference, json: &str, challenge: [u8; 32]) -> Result<Request, Error> {
    if json.len() > MAX_FILE
        || <[u8; 32]>::from(Sha256::digest(json.as_bytes())) != reference.digest
    {
        return Err("received demo bytes do not match pin".into());
    }
    let w: SealedWorkload = serde_json::from_str(json).map_err(|_| "invalid encrypted demo")?;
    if !reference.matches(&w) {
        return Err("received demo metadata does not match pin".into());
    }
    Ok(Request::Ack {
        challenge,
        digest: reference.digest,
    })
}

fn reply(
    stage: &Stage,
    request: Request,
    json: &str,
    reference: &Reference,
) -> Result<Reply, Error> {
    match (stage, request) {
        (
            Stage::Ready,
            Request::Read {
                slot,
                digest,
                discovery,
            },
        ) if slot == reference.slot
            && digest == reference.digest
            && discovery == reference.discovery =>
        {
            Ok(Reply::Snapshot {
                json: json.to_owned(),
                challenge: rand::random(),
            })
        }
        (Stage::AwaitingAck(expected), Request::Ack { challenge, digest })
            if *expected == challenge && digest == reference.digest =>
        {
            Ok(Reply::Confirmed)
        }
        _ => Err("unexpected demo request or acknowledgment".into()),
    }
}

async fn exchange(
    key: Keypair,
    route: &Route,
    reference: &Reference,
    snapshot: Option<&Snapshot>,
) -> Result<(), Error> {
    if key.public().to_peer_id() != route.local_peer || route.serving != snapshot.is_some() {
        return Err("wrong local demo identity or role".into());
    }
    let json = if let Some(snapshot) = snapshot {
        if snapshot.client != route.remote_peer || !reference.matches(&snapshot.workload) {
            return Err("wrong demo snapshot or client".into());
        }
        Some(serde_json::to_string(&snapshot.workload)?)
    } else {
        None
    };

    let support = if route.serving {
        rr::ProtocolSupport::Inbound
    } else {
        rr::ProtocolSupport::Outbound
    };
    let codec = rr::cbor::codec::Codec::<Request, Reply>::default()
        .set_request_size_maximum(1024)
        .set_response_size_maximum((MAX_FILE + 1024) as u64);
    let rpc = rr::cbor::Behaviour::with_codec(
        codec,
        [(PROTOCOL, support)],
        rr::Config::default()
            .with_request_timeout(Duration::from_secs(15))
            .with_max_concurrent_streams(2),
    );
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| rpc)?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    let listener = swarm.listen_on(route.listen.clone())?;
    let mut connection = None;
    let mut stage = Stage::Ready;
    let mut ready = false;
    let mut drain = None;
    loop {
        // Keep polling the transport to flush the final confirmation even
        // after request-response reports ResponseSent.
        let event = if let Some(deadline) = drain {
            match tokio::time::timeout_at(deadline, swarm.select_next_some()).await {
                Ok(event) => event,
                Err(_) => return Ok(()),
            }
        } else {
            swarm.select_next_some().await
        };
        match event {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } => {
                if listener_id != listener || address != route.listen || ready {
                    return Err("unexpected local QUIC endpoint".into());
                }
                ready = true;
                println!("[DEMO QUIC] READY");
                let dial = DialOpts::peer_id(route.remote_peer)
                    .condition(PeerCondition::Always)
                    .addresses(vec![route.remote.clone()]);
                // The serving peer opens the NAT mapping as the QUIC listener.
                let dial = if route.serving {
                    dial.override_role().allocate_new_port().build()
                } else {
                    dial.build()
                };
                swarm.dial(dial).map_err(|_| "cannot start direct QUIC")?;
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                if !ready
                    || connection.is_some()
                    || endpoint.is_relayed()
                    || !route.accepts(peer_id, endpoint.get_remote_address())
                {
                    return Err("unexpected QUIC peer or endpoint".into());
                }
                connection = Some(connection_id);
                println!("[DEMO QUIC] DIRECT AUTHENTICATED");
                if !route.serving {
                    stage = Stage::AwaitingData(swarm.behaviour_mut().send_request(
                        &peer_id,
                        Request::Read {
                            slot: reference.slot.clone(),
                            digest: reference.digest,
                            discovery: reference.discovery,
                        },
                    ));
                }
            }
            SwarmEvent::Behaviour(rr::Event::Message {
                peer,
                connection_id,
                message,
            }) => {
                if Some(connection_id) != connection || peer != route.remote_peer {
                    return Err("unexpected QUIC session".into());
                }
                match message {
                    rr::Message::Request {
                        request_id,
                        request,
                        channel,
                    } => {
                        let response = reply(
                            &stage,
                            request,
                            json.as_deref().ok_or("unexpected request")?,
                            reference,
                        )?;
                        stage = match &response {
                            Reply::Snapshot { challenge, .. } => Stage::AwaitingAck(*challenge),
                            Reply::Confirmed => Stage::SendingConfirmation(request_id),
                        };
                        swarm
                            .behaviour_mut()
                            .send_response(channel, response)
                            .map_err(|_| "closed response stream")?;
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } => match (&stage, response) {
                        (Stage::AwaitingData(id), Reply::Snapshot { json, challenge })
                            if *id == request_id =>
                        {
                            let ack = verified_ack(reference, &json, challenge)?;
                            #[cfg(test)]
                            if route.disconnect_before_ack {
                                return Err("test disconnect after verifying snapshot".into());
                            }
                            stage = Stage::AwaitingConfirmation(
                                swarm.behaviour_mut().send_request(&peer, ack),
                            );
                        }
                        (Stage::AwaitingConfirmation(id), Reply::Confirmed)
                            if *id == request_id =>
                        {
                            return Ok(())
                        }
                        _ => return Err("unexpected direct QUIC reply".into()),
                    },
                }
            }
            SwarmEvent::Behaviour(rr::Event::ResponseSent {
                peer,
                connection_id,
                request_id,
            }) => {
                if peer != route.remote_peer || connection != Some(connection_id) {
                    return Err("unexpected QUIC response session".into());
                }
                if matches!(stage, Stage::SendingConfirmation(id) if id==request_id) {
                    drain = Some(tokio::time::Instant::now() + Duration::from_secs(1));
                }
            }
            SwarmEvent::ConnectionClosed { connection_id, .. }
                if drain.is_some() && connection == Some(connection_id) =>
            {
                return Ok(())
            }
            SwarmEvent::ConnectionClosed { connection_id, .. }
                if connection == Some(connection_id) && matches!(stage, Stage::AwaitingAck(_)) =>
            {
                return Err("direct QUIC disconnected before acknowledgment".into());
            }
            SwarmEvent::OutgoingConnectionError {
                error: libp2p::swarm::DialError::WrongPeerId { .. },
                ..
            } => {
                return Err("direct QUIC peer identity mismatch".into());
            }
            SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::Behaviour(
                rr::Event::OutboundFailure { .. } | rr::Event::InboundFailure { .. },
            ) => {
                return Err("direct QUIC exchange failed".into());
            }
            _ => {}
        }
    }
}

pub(crate) async fn run(args: &[String]) -> Result<(), Error> {
    let route = Route::parse(args)?;
    let reference = Reference::read(Path::new(&args[10]))?;
    let identity = NodeIdentity {
        signing_key: identity_backup::existing(&node_state_directory()?, &args[0])?,
    };
    let key = identity.to_libp2p_keypair()?;
    if key.public().to_peer_id() != route.local_peer {
        return Err("direct demo identity mismatch".into());
    }
    let snapshot = if route.serving {
        let s = Snapshot::load(
            Path::new("."),
            &reference.slot,
            reference.digest,
            Some(reference.discovery),
            route.remote_peer,
        )?;
        s.admit()?;
        Some(s)
    } else {
        None
    };
    let mut shutdown = crate::node_shutdown::Signals::install()?;
    tokio::select! {
        result=tokio::time::timeout(Duration::from_secs(45),exchange(key,&route,&reference,snapshot.as_ref()))=>{
            result.map_err(|_|"direct QUIC timed out")??;
        }
        _=shutdown.wait()=>return Err("interrupted direct demo".into()),
    }
    if route.serving {
        println!("[DEMO QUIC] DIRECT ACK RECEIVED");
    } else {
        println!("[DEMO QUIC] DIRECT VERIFIED encrypted snapshot");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn args(host: PeerId, client: PeerId, serve: bool, a: u16, b: u16) -> Vec<String> {
        let (me, them, peer, mode) = if serve {
            (a, b, client, "demo-quic-serve")
        } else {
            (b, a, host, "demo-quic-check")
        };
        format!("{me} /ip4/127.0.0.1/udp/{them}/quic-v1/p2p/{peer} {mode} --bind 127.0.0.1 --host {host} --client {client} --pin unused")
        .split_whitespace().map(str::to_owned).collect()
    }

    fn demo() -> SealedWorkload {
        SealedWorkload::seal_for_tenant(&rand::random(), b"epoch-quic", &vec![7u8; 65536], 256)
            .unwrap()
    }

    #[test]
    fn exact_endpoints_only_no_relay_or_mixed_loopback() {
        let (host, client) = (PeerId::random(), PeerId::random());
        let valid = args(host, client, false, 14000, 14001);
        let route = Route::parse(&valid).unwrap();
        assert!(route.accepts(host, &route.remote));
        assert!(route.accepts(host, &route.remote.clone().with(Protocol::P2p(host))));
        assert!(!route.accepts(client, &route.remote));
        assert!(!route.accepts(host, &route.listen));
        for (i, s) in [
            (0, "0014001"),
            (0, "0"),
            (0, "443"),
            (0, "14000"),
            (2, "demo-quic-serve"),
            (3, "--bad"),
            (4, "0.0.0.0"),
            (4, "192.168.10.1"),
            (6, &client.to_string()),
            (8, &host.to_string()),
            (9, "--secret"),
            (1, &format!("{}/p2p-circuit", valid[1])),
            (1, &valid[1].replace("udp", "tcp")),
            (1, &valid[1].replace("14000", "0")),
            (1, &valid[1].replace("quic-v1", "quic")),
        ] {
            let mut bad = valid.clone();
            bad[i] = s.to_owned();
            assert!(Route::parse(&bad).is_err(), "unexpected field {i}");
        }
        let mut wan = valid;
        wan[4] = "192.168.10.1".into();
        wan[1] = wan[1].replace("127.0.0.1", "203.0.113.1");
        assert!(Route::parse(&wan).is_ok());
        for ip in [
            "127.0.0.2",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "169.254.1.1",
        ] {
            let mut bad = wan.clone();
            bad[1] = bad[1].replace("203.0.113.1", ip);
            assert!(Route::parse(&bad).is_err());
        }
    }

    #[test]
    fn no_ack_for_damaged_bytes_or_mixed_pins() {
        let w = demo();
        let mut pin = Reference::from_workload(&w).unwrap();
        let json = serde_json::to_string(&w).unwrap();
        let nonce = [2; 32];
        assert!(verified_ack(&pin, &json, nonce).is_ok());
        assert!(verified_ack(&pin, &json[..json.len() - 1], nonce).is_err());
        assert!(verified_ack(&pin, &format!("{json} "), nonce).is_err());
        let mut bad = json.clone();
        bad.replace_range(0..1, "[");
        assert!(verified_ack(&pin, &bad, nonce).is_err());
        pin.discovery[0] ^= 1;
        assert!(verified_ack(&pin, &json, nonce).is_err());
        pin.discovery[0] ^= 1;
        pin.slot.clear();
        assert!(verified_ack(&pin, &json, nonce).is_err());
    }

    #[test]
    fn only_a_matching_ack_can_finish_the_active_read() {
        let w = demo();
        let pin = Reference::from_workload(&w).unwrap();
        let json = serde_json::to_string(&w).unwrap();
        let read = || Request::Read {
            slot: pin.slot.clone(),
            digest: pin.digest,
            discovery: pin.discovery,
        };
        let ack = |challenge, digest| Request::Ack { challenge, digest };
        let Reply::Snapshot { challenge, .. } = reply(&Stage::Ready, read(), &json, &pin).unwrap()
        else {
            panic!("expected data")
        };
        let active = Stage::AwaitingAck(challenge);
        let mut stale = challenge;
        stale[0] ^= 1;
        let mut other = pin.digest;
        other[0] ^= 1;
        assert!(reply(&Stage::Ready, ack(challenge, pin.digest), &json, &pin).is_err());
        assert!(reply(&active, read(), &json, &pin).is_err());
        assert!(reply(&active, ack(stale, pin.digest), &json, &pin).is_err());
        assert!(reply(&active, ack(challenge, other), &json, &pin).is_err());
        assert!(matches!(
            reply(&active, ack(challenge, pin.digest), &json, &pin),
            Ok(Reply::Confirmed)
        ));
    }

    #[tokio::test]
    async fn direct_loopback_requires_read_verified_bytes_and_confirmation() {
        loopback(Case::Valid).await
    }

    #[tokio::test]
    async fn wrong_discovery_pin_stops_both_peers_before_ack() {
        loopback(Case::WrongDiscovery).await
    }

    #[tokio::test]
    async fn wrong_host_identity_denied_during_quic_handshake() {
        loopback(Case::WrongHost).await
    }

    #[tokio::test]
    async fn disconnect_after_snapshot_does_not_confirm_delivery() {
        loopback(Case::DisconnectBeforeAck).await
    }

    enum Case {
        DisconnectBeforeAck,
        Valid,
        WrongDiscovery,
        WrongHost,
    }
    async fn loopback(case: Case) {
        let host_key = Keypair::generate_ed25519();
        let client_key = Keypair::generate_ed25519();
        let host = host_key.public().to_peer_id();
        let client = client_key.public().to_peer_id();
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let a = first.local_addr().unwrap().port();
        let b = second.local_addr().unwrap().port();
        let server = Route::parse(&args(host, client, true, a, b)).unwrap();
        let expected = if matches!(case, Case::WrongHost) {
            Keypair::generate_ed25519().public().to_peer_id()
        } else {
            host
        };
        let mut checker = Route::parse(&args(expected, client, false, a, b)).unwrap();
        checker.disconnect_before_ack = matches!(case, Case::DisconnectBeforeAck);
        let snapshot = Snapshot {
            workload: demo(),
            client,
        };
        let r = Reference::from_workload(&snapshot.workload).unwrap();
        let mut client_pin = Reference::from_workload(&snapshot.workload).unwrap();
        if matches!(case, Case::WrongDiscovery) {
            client_pin.discovery[0] ^= 1;
        }
        drop((first, second));
        let (sent, verified) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                exchange(host_key, &server, &r, Some(&snapshot)),
                exchange(client_key, &checker, &client_pin, None)
            )
        })
        .await
        .expect("direct QUIC deadline");
        match case {
            Case::DisconnectBeforeAck => {
                assert_eq!(
                    verified.unwrap_err().to_string(),
                    "test disconnect after verifying snapshot"
                );
                assert_eq!(
                    sent.unwrap_err().to_string(),
                    "direct QUIC disconnected before acknowledgment"
                );
            }
            Case::Valid => {
                sent.unwrap();
                verified.unwrap();
            }
            Case::WrongDiscovery => {
                assert_eq!(
                    sent.unwrap_err().to_string(),
                    "unexpected demo request or acknowledgment"
                );
                assert!(verified.is_err());
            }
            Case::WrongHost => {
                assert_eq!(
                    verified.unwrap_err().to_string(),
                    "direct QUIC peer identity mismatch"
                );
                assert!(sent.is_err());
            }
        }
    }
}
