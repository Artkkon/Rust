//! Isolated, synthetic lost-ACK exercise. The normal signed exchange has
//! no resume switch. The second circuit has no operation to read data.
use super::super::fixture::{self, Prepared, Role};
use super::{
    grant, hub, identity_backup,
    path::{self, Pin},
    transfer, Access, EndpointEvent, Error, Keypair, NodeIdentity, Policy, Route, Snapshot,
    MAX_FILE,
};
use crate::owner_file_access::{open_regular, publish_new_private};
use futures::StreamExt;
use libp2p::{request_response as rr, swarm::SwarmEvent, PeerId, StreamProtocol};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    path::{Path, PathBuf},
    time::Duration,
};

const PROTOCOL: StreamProtocol = StreamProtocol::new("/decentral-host/fixture/receipt/1.0.0");
const RECORD: &[u8] = b"DH-ack-lab-v1\0";

#[derive(Debug)]
pub(super) struct Withheld;
impl std::fmt::Display for Withheld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("fixture withheld acknowledgement after commit")
    }
}
impl std::error::Error for Withheld {}

// This is an ACK on an authenticated, pinned channel, not a transferable
// signature. Both sides independently bind it to the original signed grant.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    grant: [u8; 32],
    digest: [u8; 32],
    challenge: [u8; 32],
}

fn active<'a>(access: &'a Access<'_>) -> Result<(&'a grant::Grant, &'a Path), Error> {
    let (grant, dir) = match access {
        Access::Publisher { grant, dir }
        | Access::Client {
            accepted: Some(grant),
            dir,
            ..
        } => (grant, dir),
        _ => return Err("missing verified lab grant".into()),
    };
    grant.live(grant::now()?)?;
    Ok((grant, dir))
}

impl Receipt {
    fn new(grant: &grant::Grant, challenge: [u8; 32]) -> Self {
        Self {
            grant: Sha256::digest(&grant.wire).into(),
            digest: grant.reference.digest,
            challenge,
        }
    }

    fn file(dir: &Path, id: [u8; 32]) -> PathBuf {
        dir.join(format!("{}.receipt", hex::encode(id)))
    }

    fn persist(self, dir: &Path, json: &[u8]) -> Result<(), Error> {
        if json.len() > MAX_FILE || <[u8; 32]>::from(Sha256::digest(json)) != self.digest {
            return Err("invalid receipt payload".into());
        }
        // The ciphertext and its receipt have a single publication point.
        let record = [RECORD, &self.grant, &self.challenge, json].concat();
        publish_new_private(&Self::file(dir, self.grant), &record)?;
        Ok(())
    }

    fn load(dir: &Path, id: [u8; 32], digest: [u8; 32]) -> Result<Self, Error> {
        let file = open_regular(&Self::file(dir, id), true)?;
        let mut bytes = Vec::new();
        let header = RECORD.len() + 64;
        file.take((header + MAX_FILE + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() <= header
            || bytes.len() > header + MAX_FILE
            || !bytes.starts_with(RECORD)
            || bytes[RECORD.len()..header - 32] != id
            || <[u8; 32]>::from(Sha256::digest(&bytes[header..])) != digest
        {
            return Err("missing or inconsistent committed snapshot".into());
        }
        Ok(Self {
            grant: id,
            digest,
            challenge: bytes[header - 32..header].try_into()?,
        })
    }
}

#[derive(Default)]
pub(super) struct Audit {
    pending: Option<Receipt>,
    sent: usize,
    received: usize,
    processed: usize,
}

impl Audit {
    pub(super) fn sending(
        &mut self,
        access: &Access<'_>,
        transport: &str,
        challenge: [u8; 32],
    ) -> Result<(), Error> {
        if self.sent != 0 || transport != "RELAY" || !matches!(access, Access::Publisher { .. }) {
            return Err("expected exactly one relayed release".into());
        }
        self.pending = Some(Receipt::new(active(access)?.0, challenge));
        self.sent += 1;
        Ok(())
    }

    pub(super) fn commit(
        &mut self,
        access: &Access<'_>,
        transport: &str,
        challenge: [u8; 32],
        bytes: &[u8],
    ) -> Result<(), Error> {
        if transport != "RELAY" || !matches!(access, Access::Client { .. }) {
            return Err("expected a signed relay read".into());
        }
        let (grant, dir) = active(access)?;
        self.received += 1;
        Receipt::new(grant, challenge).persist(dir, bytes)?;
        self.processed += 1;
        Ok(())
    }

    fn confirm(&mut self, received: Receipt) -> Result<(), Error> {
        if self.pending != Some(received) {
            return Err("unsolicited or mismatched receipt".into());
        }
        self.pending = None;
        Ok(())
    }
}

fn one_marker(dir: &Path) -> Result<PathBuf, Error> {
    let mut files = std::fs::read_dir(dir)?
        .map(|e| e.map(|f| f.path()))
        .collect::<Result<Vec<_>, _>>()?;
    files.retain(|p| p.extension().is_some_and(|s| s == "dhqr-used"));
    let [file] = files.as_slice() else {
        return Err("expected one replay marker".into());
    };
    let mut value = Vec::new();
    open_regular(file, true)?.take(32).read_to_end(&mut value)?;
    if value != b"DHQR-used-v1" {
        return Err("wrong replay marker".into());
    }
    Ok(file.clone())
}

// The sender only knows its pending challenge. The receiver obtains that
// challenge by reopening its own committed record after losing circuit A.
async fn receipt_only(
    key: &Keypair,
    route: &Route,
    access: &Access<'_>,
    audit: &mut Audit,
) -> Result<(), Error> {
    let via = route.via.as_ref().ok_or("missing receipt relay")?;
    if key.public().to_peer_id() != route.local_peer
        || route.serving != matches!(access, Access::Publisher { .. })
    {
        return Err("wrong receipt endpoint".into());
    }
    let support = if route.serving {
        rr::ProtocolSupport::Inbound
    } else {
        rr::ProtocolSupport::Outbound
    };
    let rpc = rr::cbor::Behaviour::with_codec(
        rr::cbor::codec::Codec::<Receipt, Receipt>::default()
            .set_request_size_maximum(512)
            .set_response_size_maximum(512),
        [(PROTOCOL, support)],
        rr::Config::default()
            .with_request_timeout(Duration::from_secs(8))
            .with_max_concurrent_streams(1),
    );
    let mut swarm = path::build(key, route, rpc, path::Channel::Snapshot)?;
    let listener = swarm.listen_on(route.listen.clone())?;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if listener_id == listener && address == route.listen => break,
            SwarmEvent::NewListenAddr { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::Behaviour(_) => return Err("unexpected receipt listener event".into()),
            _ => {}
        }
    }
    let link = path::circuit(&mut swarm, route, via).await?;
    let (grant, dir) = active(access)?;
    let sent = if route.serving {
        None
    } else {
        let record = Receipt::load(
            dir,
            Sha256::digest(&grant.wire).into(),
            grant.reference.digest,
        )?;
        Some((
            swarm
                .behaviour_mut()
                .rpc
                .send_request(&route.remote_peer, record),
            record,
        ))
    };
    let mut reply = None;
    let mut flushed = false;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(EndpointEvent::Rpc(rr::Event::Message {
                peer,
                connection_id,
                message,
            })) if peer == route.remote_peer && connection_id == link => {
                active(access)?;
                match message {
                    rr::Message::Request {
                        request_id,
                        request,
                        channel,
                    } if route.serving && reply.is_none() => {
                        audit.confirm(request)?;
                        swarm
                            .behaviour_mut()
                            .rpc
                            .send_response(channel, request)
                            .map_err(|_| "closed receipt channel")?;
                        reply = Some(request_id);
                    }
                    rr::Message::Response {
                        request_id,
                        response,
                    } if sent == Some((request_id, response)) => return Ok(()),
                    _ => return Err("invalid receipt sequence".into()),
                }
            }
            SwarmEvent::Behaviour(EndpointEvent::Rpc(rr::Event::ResponseSent {
                peer,
                connection_id,
                request_id,
            })) if peer == route.remote_peer
                && connection_id == link
                && reply == Some(request_id) =>
            {
                flushed = true;
            }
            SwarmEvent::ConnectionClosed { .. } if flushed => return Ok(()),
            SwarmEvent::Behaviour(EndpointEvent::Relay(_)) => {}
            SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::ConnectionEstablished { .. }
            | SwarmEvent::OutgoingConnectionError { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::Behaviour(_) => return Err("receipt exchange failed".into()),
            _ => {}
        }
    }
}

// Reserve all ports and pin both relay identities before A starts. B uses
// independent local sockets, with the original endpoint keys and grant.
struct Circuit {
    relay: Keypair,
    via: Pin,
    host: Pin,
    client: Pin,
    server: Route,
    reader: Route,
}

fn reserve() -> Result<UdpSocket, Error> {
    Ok(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?)
}

fn addr(socket: &UdpSocket) -> Result<libp2p::Multiaddr, Error> {
    Ok(path::quic_addr(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        socket.local_addr()?.port(),
    )))
}

impl Circuit {
    fn new(
        host_id: PeerId,
        client_id: PeerId,
        ports: &[UdpSocket; 3],
        silent: &UdpSocket,
    ) -> Result<Self, Error> {
        let relay = Keypair::generate_ed25519();
        let via = Pin {
            peer: relay.public().to_peer_id(),
            addr: addr(&ports[2])?,
        };
        let host = Pin {
            peer: host_id,
            addr: addr(&ports[0])?,
        };
        let client = Pin {
            peer: client_id,
            addr: addr(&ports[1])?,
        };
        let remote = addr(silent)?;
        let route = |local: &Pin, other: &Pin, serving: bool| Route {
            listen: local.addr.clone(),
            remote: remote.clone(),
            local_peer: local.peer,
            remote_peer: other.peer,
            serving,
            via: Some(via.clone()),
            #[cfg(test)]
            disconnect_before_ack: false,
        };
        let server = route(&host, &client, true);
        let reader = route(&client, &host, false);
        Ok(Self {
            relay,
            via,
            host,
            client,
            server,
            reader,
        })
    }

    async fn serve(&self) -> Result<(), Error> {
        hub::serve_on(
            true,
            self.host.clone(),
            self.client.clone(),
            self.relay.clone(),
            self.via.addr.clone(),
            self.via.addr.clone(),
        )
        .await
    }
}

fn reopen(prepared: &Prepared, instance: &str) -> Result<(Keypair, PathBuf), Error> {
    let dir = fixture::state_directory(&prepared.tmp.path().join("lab"));
    let key = NodeIdentity {
        signing_key: identity_backup::existing(&dir, instance)?,
    }
    .to_libp2p_keypair()?;
    if key.public().to_peer_id() != prepared.peer {
        return Err("fixture identity changed".into());
    }
    Ok((key, dir.join(format!("node-{instance}"))))
}

async fn exercise() -> Result<(), Error> {
    let silent = reserve()?;
    let first = [reserve()?, reserve()?, reserve()?];
    let second = [reserve()?, reserve()?, reserve()?];
    let host_instance = first[0].local_addr()?.port().to_string();
    let client_instance = first[1].local_addr()?.port().to_string();
    let client = fixture::prepare(Role::Client, &client_instance)?;
    let workload = hex::encode(rand::random::<[u8; 32]>());
    let host = fixture::prepare(
        Role::Publisher {
            client: client.peer,
            workload: workload.clone(),
        },
        &host_instance,
    )?;
    let issuer = host.publisher.as_ref().ok_or("missing fixture issuer")?;
    let policy = Policy::new(host.peer, client.peer, &workload, issuer)?;
    let a = Circuit::new(host.peer, client.peer, &first, &silent)?;
    let b = Circuit::new(host.peer, client.peer, &second, &silent)?;
    if a.via.peer == b.via.peer
        || a.via.addr == b.via.addr
        || [&a.via, &b.via]
            .iter()
            .any(|pin| pin.peer == host.peer || pin.peer == client.peer)
    {
        return Err("receipt relay collision".into());
    }
    for relay in [&a.via, &b.via] {
        if hex::encode(grant::peer_key(relay.peer)?.to_bytes()) == *issuer {
            return Err("relay and issuer must be distinct".into());
        }
    }

    let root = host.tmp.path().join("lab");
    let grant = policy.read(&root.join("read.dhqr"), grant::now()?)?;
    let reference = &grant.reference;
    let snapshot = Snapshot::load(
        &root,
        &reference.slot,
        reference.digest,
        Some(reference.discovery),
        client.peer,
    )?;
    snapshot.admit()?;
    let (sender, hd) = reopen(&host, &host_instance)?;
    let (reader, cd) = reopen(&client, &client_instance)?;
    let mut publish = Access::Publisher {
        grant,
        dir: hd.clone(),
    };
    let mut receive = Access::Client {
        policy: Box::new(policy),
        dir: cd.clone(),
        accepted: None,
    };
    let (mut host_log, mut client_log) = (Audit::default(), Audit::default());
    drop(first);
    let mut relay_a = Box::pin(a.serve());
    let mut sending = Box::pin(transfer(
        sender,
        &a.server,
        &mut publish,
        Some(&snapshot),
        Some(&mut host_log),
    ));
    // The failure injection is driven by successful publication, never by
    // a timer. Keep A and its sender pending until the client has committed.
    let received = tokio::select! {
        _ = &mut relay_a => return Err("relay A ended before commit".into()),
        _ = &mut sending => return Err("sender ended before commit".into()),
        result = transfer(reader, &a.reader, &mut receive, None, Some(&mut client_log)) => result,
    };
    if !received.is_err_and(|e| e.is::<Withheld>()) || client_log.processed != 1 {
        return Err("expected a withheld acknowledgement".into());
    }
    println!("RELAY_A COMMITTED_ACK_WITHHELD");
    drop(relay_a);
    if sending.await.is_ok()
        || host_log.sent != 1
        || host_log.pending.is_none()
        || client_log.received != 1
    {
        return Err("missing committed but unconfirmed read".into());
    }
    drop(snapshot);
    let markers = (one_marker(&hd)?, one_marker(&cd)?);
    if markers.0.file_name() != markers.1.file_name() {
        return Err("different claimed authorizations".into());
    }
    println!("RELAY_A STOPPED_UNCONFIRMED");
    let (sender, _) = reopen(&host, &host_instance)?;
    let (reader, _) = reopen(&client, &client_instance)?;
    drop(second);
    tokio::try_join!(
        b.serve(),
        receipt_only(&sender, &b.server, &publish, &mut host_log),
        receipt_only(&reader, &b.reader, &receive, &mut client_log),
    )?;
    if host_log.pending.is_some() || markers != (one_marker(&hd)?, one_marker(&cd)?) {
        return Err("receipt or replay marker mismatch".into());
    }
    println!(
        "RELAY_B RECEIPT_CONFIRMED sent={} processed={} duplicates={}",
        host_log.sent,
        client_log.processed,
        client_log.received - 1
    );
    host.tmp.close()?;
    client.tmp.close()?;
    println!("CLEAN");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
pub(crate) async fn run(args: Vec<OsString>) -> Result<(), Error> {
    if args.as_slice() != ["loopback"] {
        return Err("demo-quic-ack-check loopback".into());
    }
    let mut shutdown = crate::node_shutdown::Signals::install()?;
    tokio::select! {
        r=tokio::time::timeout(Duration::from_secs(60),exercise())=>r.map_err(|_|"receipt exercise timed out")?,
        _=shutdown.wait()=> Err("receipt exercise interrupted".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Receipt {
        Receipt {
            grant: [1; 32],
            digest: Sha256::digest(b"sealed example").into(),
            challenge: [2; 32],
        }
    }

    #[test]
    fn only_the_pending_grant_digest_and_challenge_can_confirm_once() {
        let expected = sample();
        let mut audit = Audit::default();
        assert!(audit.confirm(expected).is_err());
        audit.pending = Some(expected);
        for bad in [
            Receipt {
                grant: [3; 32],
                ..expected
            },
            Receipt {
                digest: [3; 32],
                ..expected
            },
            Receipt {
                challenge: [3; 32],
                ..expected
            },
        ] {
            assert!(audit.confirm(bad).is_err());
        }
        audit.confirm(expected).unwrap();
        assert!(audit.confirm(expected).is_err());
    }

    #[test]
    fn committed_bytes_are_exclusive_and_required_for_recovery() {
        let tmp = crate::owner_file_access::private_test_dir();
        let dir = tmp.path();
        let ticket = sample();
        let load = || Receipt::load(dir, ticket.grant, ticket.digest);
        assert!(load().is_err());
        assert!(ticket.persist(dir, b"wrong bytes").is_err());
        assert!(load().is_err());
        ticket.persist(dir, b"sealed example").unwrap();
        let other = Receipt {
            challenge: [4; 32],
            ..ticket
        };
        assert!(other.persist(dir, b"sealed example").is_err());
        assert!(load().unwrap() == ticket);
        assert!(Receipt::load(dir, [4; 32], ticket.digest).is_err());
        assert!(Receipt::load(dir, ticket.grant, [4; 32]).is_err());
        let file = Receipt::file(dir, ticket.grant);
        let committed = std::fs::read(&file).unwrap();
        for index in [0, RECORD.len(), committed.len() - 1] {
            let mut damaged = committed.clone();
            damaged[index] ^= 1;
            std::fs::write(&file, damaged).unwrap();
            assert!(load().is_err());
        }
        for len in [0, RECORD.len(), RECORD.len() + 64, committed.len() - 1] {
            std::fs::write(&file, &committed[..len]).unwrap();
            assert!(load().is_err());
        }
        std::fs::write(&file, vec![0; MAX_FILE + RECORD.len() + 65]).unwrap();
        assert!(load().is_err());
    }

    #[test]
    fn data_requests_and_extra_fields_are_not_receipts() {
        let mut data = serde_json::to_value(sample()).unwrap();
        data["payload"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<Receipt>(data).is_err());
        let request = super::super::Request::Discover { nonce: [1; 32] };
        assert!(serde_json::from_value::<Receipt>(serde_json::to_value(request).unwrap()).is_err());
    }
}
