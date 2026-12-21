//! One direct, opt-in measurement between two pinned existing instances.
//! No other transports, DHT, relay, hosting RPC, payment or persistence.
use super::grant::{self, Grant, Policy};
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
use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) const USAGE: &str = "p2p <port> /ip4/<remote-ip>/udp/<port>/quic-v1/p2p/<remote-peer> demo-quic-serve|demo-quic-check --bind <local-IPv4> --host <host-peer> --client <client-peer> (--pin <absolute-path> | --workload <id-hex> --issuer <key-hex> [--grant <absolute-host-file>])";
const SIGNED: StreamProtocol = StreamProtocol::new("/decentral-host/demo-recovery-quic/2.0.0");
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
        let manual = args.len() == 11 && args[9] == "--pin";
        let signed = matches!(args.len(), 13 | 15)
            && args[9] == "--workload"
            && args[11] == "--issuer"
            && ((args[2] == "demo-quic-check" && args.len() == 13)
                || (args[2] == "demo-quic-serve" && args.len() == 15 && args[13] == "--grant"));
        if !(manual || signed)
            || args[3] != "--bind"
            || args[5] != "--host"
            || args[7] != "--client"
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
    Discover {
        nonce: [u8; 32],
    },
    Accept {
        nonce: [u8; 32],
        digest: [u8; 32],
    },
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
    Offer { signed: Vec<u8>, proof: Vec<u8> },
    Snapshot { json: String, challenge: [u8; 32] },
    Confirmed,
}

// One transfer per session. A successful write to the QUIC stream alone
// cannot produce a positive result on either side.
enum Stage {
    Negotiating,
    AwaitingOffer(rr::OutboundRequestId, [u8; 32]),
    AwaitingAccept([u8; 32]),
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

enum Access<'a> {
    Manual(&'a Reference),
    Publisher {
        grant: Grant,
        dir: PathBuf,
    },
    Client {
        policy: Box<Policy>,
        dir: PathBuf,
        accepted: Option<Grant>,
    },
}
impl Access<'_> {
    fn reference(&self) -> Result<&Reference, Error> {
        match self {
            Self::Manual(r) => Ok(r),
            Self::Publisher { grant, .. }
            | Self::Client {
                accepted: Some(grant),
                ..
            } => {
                grant.live(grant::now()?)?;
                Ok(&grant.reference)
            }
            _ => Err("no verified demo authorization".into()),
        }
    }

    fn start(
        &self,
        rpc: &mut rr::cbor::Behaviour<Request, Reply>,
        peer: PeerId,
    ) -> Result<Stage, Error> {
        match self {
            Self::Manual(r) => Ok(Stage::AwaitingData(rpc.send_request(
                &peer,
                Request::Read {
                    slot: r.slot.clone(),
                    digest: r.digest,
                    discovery: r.discovery,
                },
            ))),
            Self::Client { accepted: None, .. } => {
                let nonce = rand::random();
                Ok(Stage::AwaitingOffer(
                    rpc.send_request(&peer, Request::Discover { nonce }),
                    nonce,
                ))
            }
            _ => Err("invalid demo client state".into()),
        }
    }

    fn accept(&mut self, nonce: [u8; 32], signed: &[u8], proof: &[u8]) -> Result<Request, Error> {
        let Self::Client {
            policy,
            dir,
            accepted,
        } = self
        else {
            return Err("unexpected demo offer".into());
        };
        if accepted.is_some() {
            return Err("duplicate demo offer".into());
        }
        let grant = policy.accept(&nonce, signed, proof, grant::now()?)?;
        grant.consume(dir, grant::now()?)?;
        let digest = grant.reference.digest;
        *accepted = Some(grant);
        println!("[DEMO QUIC] SIGNED REFERENCE VERIFIED");
        Ok(Request::Accept { nonce, digest })
    }

    fn respond(
        &self,
        key: &Keypair,
        stage: &mut Stage,
        id: rr::InboundRequestId,
        request: Request,
        json: &str,
    ) -> Result<Reply, Error> {
        let response = match (self, &*stage, request) {
            (Self::Publisher { grant, .. }, Stage::Negotiating, Request::Discover { nonce }) => {
                grant.live(grant::now()?)?;
                let proof = grant.proof(key, &nonce)?;
                *stage = Stage::AwaitingAccept(nonce);
                return Ok(Reply::Offer {
                    signed: grant.wire.clone(),
                    proof,
                });
            }
            (
                Self::Publisher { grant, dir },
                Stage::AwaitingAccept(expected),
                Request::Accept { nonce, digest },
            ) if nonce == *expected && digest == grant.reference.digest => {
                grant.consume(dir, grant::now()?)?;
                Reply::Snapshot {
                    json: json.to_owned(),
                    challenge: rand::random(),
                }
            }
            (Self::Manual(_), _, request)
            | (Self::Publisher { .. }, Stage::AwaitingAck(_), request) => {
                reply(stage, request, json, self.reference()?)?
            }
            _ => return Err("unexpected demo control message".into()),
        };
        *stage = match &response {
            Reply::Snapshot { challenge, .. } => Stage::AwaitingAck(*challenge),
            Reply::Confirmed => Stage::SendingConfirmation(id),
            Reply::Offer { .. } => return Err("unexpected demo offer".into()),
        };
        Ok(response)
    }
}

async fn exchange(
    key: Keypair,
    route: &Route,
    mut access: Access<'_>,
    snapshot: Option<&Snapshot>,
) -> Result<(), Error> {
    if key.public().to_peer_id() != route.local_peer || route.serving != snapshot.is_some() {
        return Err("wrong local demo identity or role".into());
    }
    let signed = !matches!(access, Access::Manual(_));
    if signed && route.serving != matches!(access, Access::Publisher { .. }) {
        return Err("wrong demo control role".into());
    }
    let json = if let Some(snapshot) = snapshot {
        let reference = access.reference()?;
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
        [(if signed { SIGNED } else { PROTOCOL }, support)],
        rr::Config::default()
            .with_request_timeout(Duration::from_secs(15))
            .with_max_concurrent_streams(2),
    );
    let mut swarm = SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| rpc)?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    let listener = swarm.listen_on(route.listen.clone())?;
    let mut connection = None;
    let mut stage = if signed {
        Stage::Negotiating
    } else {
        Stage::Ready
    };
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
                    stage = access.start(swarm.behaviour_mut(), peer_id)?;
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
                        let response = access.respond(
                            &key,
                            &mut stage,
                            request_id,
                            request,
                            json.as_deref().ok_or("unexpected request")?,
                        )?;
                        swarm
                            .behaviour_mut()
                            .send_response(channel, response)
                            .map_err(|_| "closed response stream")?;
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } => match (&stage, response) {
                        (Stage::AwaitingOffer(id, nonce), Reply::Offer { signed, proof })
                            if *id == request_id =>
                        {
                            let read = access.accept(*nonce, &signed, &proof)?;
                            stage = Stage::AwaitingData(
                                swarm.behaviour_mut().send_request(&peer, read),
                            );
                        }
                        (Stage::AwaitingData(id), Reply::Snapshot { json, challenge })
                            if *id == request_id =>
                        {
                            let ack = verified_ack(access.reference()?, &json, challenge)?;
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
                            access.reference()?;
                            return Ok(());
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
    let root = node_state_directory()?;
    let dir = root.join(format!("node-{}", args[0]));
    let manual;
    let access = if args[9] == "--pin" {
        manual = Reference::read(Path::new(&args[10]))?;
        Access::Manual(&manual)
    } else {
        let (host, client) = if route.serving {
            (route.local_peer, route.remote_peer)
        } else {
            (route.remote_peer, route.local_peer)
        };
        let policy = Policy::new(host, client, &args[10], &args[12])?;
        if route.serving {
            let grant = policy.read(Path::new(&args[14]), grant::now()?)?;
            Access::Publisher { grant, dir }
        } else {
            Access::Client {
                policy: Box::new(policy),
                dir,
                accepted: None,
            }
        }
    };
    let identity = NodeIdentity {
        signing_key: identity_backup::existing(&root, &args[0])?,
    };
    let key = identity.to_libp2p_keypair()?;
    if key.public().to_peer_id() != route.local_peer {
        return Err("direct demo identity mismatch".into());
    }
    let snapshot = if route.serving {
        let reference = access.reference()?;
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
        result=tokio::time::timeout(Duration::from_secs(45),exchange(key,&route,access,snapshot.as_ref()))=>{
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

    #[tokio::test]
    async fn signed_discovery_succeeds_without_client_pin_and_burns_grant_on_both_sides() {
        loopback(Case::Signed).await
    }

    #[tokio::test]
    async fn signed_read_has_no_manual_protocol_fallback() {
        loopback(Case::Downgrade).await
    }

    #[tokio::test]
    async fn wrong_publisher_rejected_before_claim_or_read() {
        loopback(Case::WrongIssuer).await
    }

    #[test]
    fn signed_cli_requires_preconfigured_issuer_and_server_only_grant() {
        let mut a = args(PeerId::random(), PeerId::random(), true, 16101, 16102);
        let mut c = args(PeerId::random(), PeerId::random(), false, 16101, 16102);
        for values in [&mut a, &mut c] {
            values.truncate(9);
            values.extend([
                "--workload".into(),
                "label".into(),
                "--issuer".into(),
                "key".into(),
            ]);
        }
        assert!(Route::parse(&a).is_err());
        assert!(Route::parse(&c).is_ok());
        a.extend(["--grant".into(), "file".into()]);
        c.extend(["--grant".into(), "file".into()]);
        assert!(Route::parse(&a).is_ok());
        assert!(Route::parse(&c).is_err());
        a[11] = "--pin".into();
        assert!(Route::parse(&a).is_err());
        for len in 0..a.len() {
            assert!(Route::parse(&a[..len]).is_err());
        }
    }

    enum Case {
        Signed,
        Downgrade,
        WrongIssuer,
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
        let dirs = crate::owner_file_access::private_test_dir();
        let host_dir = dirs.path().join("host");
        let client_dir = dirs.path().join("client");
        let (publish, receive) =
            if matches!(case, Case::Signed | Case::WrongIssuer | Case::Downgrade) {
                use crate::owner_file_access::{init_private_directory, publish_new_private};
                init_private_directory(&host_dir).unwrap();
                init_private_directory(&client_dir).unwrap();
                let issuer = ed25519_dalek::SigningKey::generate(&mut rand_crypto::rng());
                let name = hex::encode([1; 32]);
                let mut policy = Policy::new(
                    host,
                    client,
                    &name,
                    &hex::encode(issuer.verifying_key().to_bytes()),
                )
                .unwrap();
                let at = grant::now().unwrap();
                let file = dirs.path().join("auth.dhqr");
                publish_new_private(&file, &policy.issue(&r, &issuer, at).unwrap()).unwrap();
                let grant = policy.read(&file, at).unwrap();
                if matches!(case, Case::WrongIssuer) {
                    let other = ed25519_dalek::SigningKey::generate(&mut rand_crypto::rng());
                    policy = Policy::new(
                        host,
                        client,
                        &name,
                        &hex::encode(other.verifying_key().to_bytes()),
                    )
                    .unwrap();
                }
                let check = if matches!(case, Case::Downgrade) {
                    Access::Manual(&client_pin)
                } else {
                    Access::Client {
                        policy: Box::new(policy),
                        dir: client_dir.clone(),
                        accepted: None,
                    }
                };
                (
                    Access::Publisher {
                        grant,
                        dir: host_dir.clone(),
                    },
                    check,
                )
            } else {
                (Access::Manual(&r), Access::Manual(&client_pin))
            };
        drop((first, second));
        let (sent, verified) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                exchange(host_key, &server, publish, Some(&snapshot)),
                exchange(client_key, &checker, receive, None)
            )
        })
        .await
        .expect("direct QUIC deadline");
        let claims = |p: &Path| {
            std::fs::read_dir(p)
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|s| s == "dhqr-used")
                })
                .count()
        };
        match case {
            Case::Signed => {
                sent.unwrap();
                verified.unwrap();
                assert_eq!((claims(&host_dir), claims(&client_dir)), (1, 1));
            }
            Case::WrongIssuer | Case::Downgrade => {
                if matches!(case, Case::WrongIssuer) {
                    assert_eq!(
                        verified.unwrap_err().to_string(),
                        "invalid demo publisher signature or scope"
                    );
                } else {
                    assert!(verified.is_err());
                }
                assert!(sent.is_err());
                assert_eq!((claims(&host_dir), claims(&client_dir)), (0, 0));
            }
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
