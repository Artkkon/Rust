//! Explicit, temporary recovery of one operator-approved legacy demo snapshot.
//! No directory enumeration, demo key, write RPC, placement or execution.
#![allow(unreachable_code)] // known false positive from libp2p's NetworkBehaviour derive

use super::{workload_dht_record_key, BootstrapRetry, HostRpcRequest, HostRpcResponse, HostingRpc};
use crate::{
    host_offer_store::{node_state_directory, HostOfferStore},
    identity::NodeIdentity,
    identity_backup, owner_file_access,
    telemetry::{NodeResources, ServiceReceipt},
    workload::{ExecutionMode, PrivacyProfile, SealedWorkload, WorkloadNamespace},
};
use futures::StreamExt;
use libp2p::{
    allow_block_list::{AllowedPeers, Behaviour as AllowList},
    identity::Keypair,
    kad::{self, store::MemoryStore, QueryResult, RecordKey},
    multiaddr::Protocol,
    noise, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    net::Ipv4Addr,
    path::Path,
    time::{Duration, Instant},
};

#[cfg(feature = "demo-quic-fixture")]
pub(crate) mod fixture;
#[cfg(feature = "demo-quic")]
pub(crate) mod stun;
#[cfg(feature = "demo-quic")]
mod grant;
#[cfg(feature = "demo-quic")]
pub(crate) mod quic;
#[cfg(test)]
mod tests;

type Error = Box<dyn std::error::Error + Send + Sync>;
pub(crate) const USAGE:&str = "p2p <port> <bootstrap> demo-deploy --save-recovery-pin <new-absolute-path>\n\
    p2p <port> <private-tcp-bootstrap-with-peer-id> demo-reprovide --bind <IPv4> --host <host-peer> --client <client-peer> (--pin <path> | --slot <hex> --sha256 <hex>)\n\
    p2p <client-port> <private-tcp-bootstrap-with-peer-id> demo-check-provider --host <host-peer> --client <client-peer> --pin <path>";
const MAX_FILE: usize = 256 * 1024;

struct Approval {
    bind: Ipv4Addr,
    port: u16,
    bootstrap: Multiaddr,
    seed: PeerId,
    host: PeerId,
    client: PeerId,
    slot: String,
    digest: [u8; 32],
    discovery: Option<[u8; 32]>,
}

// An out-of-band reference produced before placement. This contains no
// tenant key, rendezvous secret, plaintext, host identity or payment data.
struct Reference {
    slot: String,
    digest: [u8; 32],
    discovery: [u8; 32],
}

impl Reference {
    fn from_workload(w: &SealedWorkload) -> Result<Self, &'static str> {
        let bytes = serde_json::to_vec(w).map_err(|_| "cannot encode demo reference")?;
        if bytes.len() > MAX_FILE {
            return Err("demo snapshot exceeds recovery limit");
        }
        let discovery = workload_dht_record_key(w, WorkloadNamespace::Demo)
            .try_into()
            .map_err(|_| "invalid discovery key")?;
        Ok(Self {
            slot: w.blind_slot_id.clone(),
            digest: Sha256::digest(bytes).into(),
            discovery,
        })
    }

    fn read(path: &Path) -> Result<Self, &'static str> {
        if !path.is_absolute() {
            return Err("absolute demo reference path required");
        }
        let mut bytes = Vec::new();
        owner_file_access::open_regular(path, false)?
            .take(257)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read demo reference")?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "invalid demo reference")?;
        let fields: Vec<_> = text.split(' ').collect();
        if fields.len() != 4 || fields[0] != "DH-DEMO-PIN-1" {
            return Err("invalid demo reference");
        }
        pin(fields[1])?;
        Ok(Self {
            slot: fields[1].to_owned(),
            digest: pin(fields[2])?,
            discovery: pin(fields[3])?,
        })
    }

    fn matches(&self, w: &SealedWorkload) -> bool {
        Self::from_workload(w).is_ok_and(|r| {
            r.slot == self.slot && r.digest == self.digest && r.discovery == self.discovery
        })
    }
}

pub(super) fn save_reference(path: &Path, w: &SealedWorkload) -> Result<(), &'static str> {
    if !path.is_absolute() {
        return Err("absolute demo reference path required");
    }
    let r = Reference::from_workload(w)?;
    let line = format!(
        "DH-DEMO-PIN-1 {} {} {}",
        r.slot,
        hex::encode(r.digest),
        hex::encode(r.discovery)
    );
    owner_file_access::publish_new_private(path, line.as_bytes())
}

fn bootstrap_endpoint(text: &str) -> Result<(Multiaddr, Ipv4Addr, u16, PeerId), &'static str> {
    let address: Multiaddr = text.parse().map_err(|_| USAGE)?;
    if address.to_string() != text {
        return Err(USAGE);
    }
    match address.iter().collect::<Vec<_>>().as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port), Protocol::P2p(seed)]
            if *port != 0 && (*ip == Ipv4Addr::LOCALHOST || ip.is_private()) =>
        {
            Ok((address.clone(), *ip, *port, *seed))
        }
        _ => Err(USAGE),
    }
}

fn literal_peer(value: &str) -> Result<PeerId, &'static str> {
    let peer: PeerId = value.parse().map_err(|_| USAGE)?;
    if peer.to_string() != value {
        return Err(USAGE);
    }
    Ok(peer)
}

fn pin(value: &str) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| USAGE)?;
    if bytes == [0; 32] || hex::encode(bytes) != value {
        return Err(USAGE);
    }
    Ok(bytes)
}

impl Approval {
    fn parse(args: &[String]) -> Result<Self, &'static str> {
        let with_reference = args.len() == 11 && args[9] == "--pin";
        let manual = args.len() == 13 && args[9] == "--slot" && args[11] == "--sha256";
        if !(with_reference || manual)
            || args[2] != "demo-reprovide"
            || args[3] != "--bind"
            || args[5] != "--host"
            || args[7] != "--client"
        {
            return Err(USAGE);
        }
        let port: u16 = args[0].parse().map_err(|_| USAGE)?;
        let (bootstrap, ip, remote_port, seed) = bootstrap_endpoint(&args[1])?;
        let bind: Ipv4Addr = args[4].parse().map_err(|_| USAGE)?;
        let local = bind == Ipv4Addr::LOCALHOST && ip == Ipv4Addr::LOCALHOST;
        if port == 0
            || args[0] != port.to_string()
            || !(local || (bind.is_private() && ip.is_private()))
            || (bind == ip && port == remote_port)
        {
            return Err(USAGE);
        }
        let host = literal_peer(&args[6])?;
        let client = literal_peer(&args[8])?;
        if seed == host || host == client || seed == client {
            return Err("expected three distinct demo peers");
        }
        let (slot, digest, discovery) = if with_reference {
            let r = Reference::read(Path::new(&args[10]))?;
            (r.slot, r.digest, Some(r.discovery))
        } else {
            pin(&args[10])?;
            (args[10].clone(), pin(&args[12])?, None)
        };
        Ok(Self {
            bind,
            port,
            bootstrap,
            seed,
            host,
            client,
            slot,
            digest,
            discovery,
        })
    }

    fn listen(&self) -> Multiaddr {
        Multiaddr::empty()
            .with(Protocol::Ip4(self.bind))
            .with(Protocol::Tcp(self.port))
    }

    fn load(&self, local: PeerId, base: &Path) -> Result<Snapshot, &'static str> {
        if local != self.host {
            return Err("demo host identity mismatch");
        }
        Snapshot::load(base, &self.slot, self.digest, self.discovery, self.client)
    }
}

struct Snapshot {
    workload: SealedWorkload,
    client: PeerId,
}

impl Snapshot {
    fn load(
        base: &Path,
        slot: &str,
        digest: [u8; 32],
        discovery: Option<[u8; 32]>,
        client: PeerId,
    ) -> Result<Self, &'static str> {
        let path = SealedWorkload::stored_path(slot, WorkloadNamespace::Demo)?;
        let mut bytes = Vec::new();
        owner_file_access::open_regular(&base.join(path), false)?
            .take((MAX_FILE + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read demo snapshot")?;
        if bytes.len() > MAX_FILE || <[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
            return Err("demo snapshot size or SHA-256 mismatch");
        }
        let w: SealedWorkload =
            serde_json::from_slice(&bytes).map_err(|_| "invalid demo snapshot")?;
        // Exact legacy encoding rejects ignored fields, omitted profile and other
        // rewrites. A digest is an operator pin, not a tenant authorization.
        if serde_json::to_vec(&w).map_err(|_| "invalid demo snapshot")? != bytes
            || w.blind_slot_id != slot
            || discovery.is_some_and(|expected| {
                workload_dht_record_key(&w, WorkloadNamespace::Demo) != expected
            })
            || w.rendezvous_key == [0; 32]
            || hex::encode(blake3::hash(&w.rendezvous_key).as_bytes()) != slot
        {
            return Err("noncanonical or mismatched demo slot");
        }
        if w.privacy_profile != PrivacyProfile::Standard
            || w.capabilities.execution_mode != ExecutionMode::OnDemandHttp
            || !w.capabilities.allow_inbound_http
            || w.capabilities.allow_outbound_net
            || w.capabilities.required_vram_mb != 0
            || w.capabilities.stateful_db
            || w.encrypted_state.is_some()
            || w.state_nonce.is_some()
            || w.state_seq != 0
            || w.replication_factor == 0
            || w.memory_limit_mb == 0
            || w.ciphertext.len() < 16
        {
            return Err("expected stateless Standard HTTP demo");
        }
        Ok(Snapshot {
            workload: w,
            client,
        })
    }

    fn admit(&self) -> Result<(), Error> {
        crate::tee::check_node_admission_for_workload(
            self.workload
                .privacy_profile
                .requires_hardware_attestation(),
        )?;
        NodeResources::collect().can_host_workload(
            self.workload.memory_limit_mb,
            0,
            self.workload.ciphertext.len(),
        )?;
        Ok(())
    }

    fn key(&self) -> RecordKey {
        RecordKey::new(&workload_dht_record_key(
            &self.workload,
            WorkloadNamespace::Demo,
        ))
    }

    // Serve only the already verified bytes, even if the file is replaced.
    fn authorized(&self, peer: PeerId, request: &HostRpcRequest) -> bool {
        peer == self.client
            && matches!(request,HostRpcRequest::DemoFetchSealed{blind_slot_id} if blind_slot_id==&self.workload.blind_slot_id)
    }
}

#[allow(unreachable_code)] // known false positive from libp2p's NetworkBehaviour derive
#[derive(NetworkBehaviour)]
struct Recovery {
    peers: AllowList<AllowedPeers>,
    kademlia: kad::Behaviour<MemoryStore>,
    rpc: HostingRpc,
}

fn build(key: Keypair, approval: &Approval) -> Result<Swarm<Recovery>, Error> {
    if key.public().to_peer_id() != approval.host {
        return Err("demo host identity mismatch".into());
    }
    restricted_swarm(key, approval.seed, approval.client, kad::Mode::Server)
}

fn restricted_swarm(
    key: Keypair,
    seed: PeerId,
    other: PeerId,
    mode: kad::Mode,
) -> Result<Swarm<Recovery>, Error> {
    let local = key.public().to_peer_id();
    let mut peers = AllowList::<AllowedPeers>::default();
    peers.allow_peer(seed);
    peers.allow_peer(other);
    let mut kademlia = kad::Behaviour::new(local, MemoryStore::new(local));
    kademlia.set_mode(Some(mode));
    let behaviour = Recovery {
        peers,
        kademlia,
        rpc: super::hosting_rpc(),
    };
    Ok(SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_behaviour(|_| behaviour)?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build())
}

// Reannounce only on the configured bootstrap, after binding and authenticating
// it. Disconnect cancels the local pending query. A late result cannot mark a
// new connection as published. Remote caches can outlive this process.
#[derive(Default)]
struct Publication {
    pending: Option<kad::QueryId>,
    due: Option<Instant>,
}

impl Publication {
    fn connected(&mut self, kad: &mut kad::Behaviour<MemoryStore>, a: &Approval) {
        kad.add_address(&a.seed, a.bootstrap.clone());
        self.due = Some(Instant::now());
    }

    fn disconnected(&mut self, kad: &mut kad::Behaviour<MemoryStore>, key: &RecordKey) {
        if let Some(id) = self.pending.take() {
            if let Some(mut q) = kad.query_mut(&id) {
                q.finish();
            }
        }
        kad.stop_providing(key);
        self.due = None;
    }

    fn tick(&mut self, kad: &mut kad::Behaviour<MemoryStore>, key: &RecordKey, now: Instant) {
        if self.pending.is_some() || !self.due.is_some_and(|t| now >= t) {
            return;
        }
        match kad.start_providing(key.clone()) {
            Ok(id) => {
                self.pending = Some(id);
                self.due = None;
            }
            Err(_) => self.backoff(now),
        }
    }
    fn backoff(&mut self, now: Instant) {
        self.due = Some(now + Duration::from_secs(30));
        eprintln!("[DEMO RECOVERY] Provider announcement deferred");
    }
    fn result(&mut self, id: kad::QueryId, success: bool, now: Instant) {
        if self.pending != Some(id) {
            return;
        }
        self.pending = None;
        if success {
            println!("[DEMO RECOVERY] Announcement query completed, discovery unconfirmed");
        } else {
            self.backoff(now)
        }
    }
}

async fn serve(
    mut swarm: Swarm<Recovery>,
    approval: &Approval,
    snapshot: &Snapshot,
    mut respond: impl FnMut(&SealedWorkload) -> HostRpcResponse,
    shutdown: impl std::future::Future<Output = std::io::Result<&'static str>>,
) -> Result<(), Error> {
    let mut retry =
        BootstrapRetry::new(&approval.bootstrap, approval.host, Instant::now())?.ok_or(USAGE)?;
    let address = approval.listen();
    let listener = swarm.listen_on(address.clone())?;
    let key = snapshot.key();
    let mut publication = Publication::default();
    let mut bound = false;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            stop=&mut shutdown=>{
                stop?;
                publication.disconnected(&mut swarm.behaviour_mut().kademlia,&key);
                return Ok(())
            }
            _=tick.tick(), if bound=>{
                let now=Instant::now();
                let connected=swarm.is_connected(&approval.seed);
                if let Some(opts)=retry.take_attempt(now,connected){
                    if swarm.dial(opts).is_err(){eprintln!("[DEMO RECOVERY] Bootstrap dial deferred")}
                }
                if connected{publication.tick(&mut swarm.behaviour_mut().kademlia,&key,now);}
            }
            event=swarm.select_next_some()=>match event {
                SwarmEvent::NewListenAddr{listener_id,address:actual} if listener_id==listener=>{
                    if actual!=address{return Err("unexpected demo bind address".into())}
                    swarm.add_external_address(actual);
                    bound=true;
                    println!("[DEMO RECOVERY] Pinned snapshot ready, waiting for bootstrap");
                }
                SwarmEvent::ListenerClosed{listener_id,..} if listener_id==listener=>{
                    return Err("demo listener closed".into())
                }
                SwarmEvent::ConnectionEstablished{peer_id,num_established,..}
                    if peer_id==approval.seed && num_established.get()==1=>{
                    publication.connected(&mut swarm.behaviour_mut().kademlia,approval);
                }
                SwarmEvent::ConnectionClosed{peer_id,num_established:0,..} if peer_id==approval.seed=>{
                    publication.disconnected(&mut swarm.behaviour_mut().kademlia,&key);
                    retry.connection_lost(Instant::now());
                }
                SwarmEvent::Behaviour(RecoveryEvent::Kademlia(kad::Event::OutboundQueryProgressed{
                    id, result:QueryResult::StartProviding(result),..
                }))=>publication.result(id,result.is_ok_and(|ok|ok.key==key),Instant::now()),
                SwarmEvent::Behaviour(RecoveryEvent::Rpc(request_response::Event::Message{
                    peer,message:request_response::Message::Request{request,channel,..},..
                }))=>{
                    let response=if snapshot.authorized(peer,&request){
                        respond(&snapshot.workload)
                    }else{ HostRpcResponse::Rejected("demo recovery request not approved".into()) };
                    let _=swarm.behaviour_mut().rpc.send_response(channel,response);
                }
                _=>{}
            }
        }
    }
}

// A new in-memory client must learn the approved host from the DHT before
// asking for bytes. There is deliberately no address fallback or execution.
async fn probe(
    key: Keypair,
    bootstrap: Multiaddr,
    seed: PeerId,
    host: PeerId,
    reference: &Reference,
) -> Result<(), Error> {
    let mut swarm = restricted_swarm(key, seed, host, kad::Mode::Client)?;
    let kad = &mut swarm.behaviour_mut().kademlia;
    kad.add_address(&seed, bootstrap);
    let lookup = RecordKey::new(&reference.discovery);
    let id = kad.get_providers(lookup.clone());
    let mut fetch = None;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(RecoveryEvent::Kademlia(
                kad::Event::OutboundQueryProgressed {
                    id: query,
                    result: QueryResult::GetProviders(result),
                    step,
                    ..
                },
            )) if query == id && fetch.is_none() => match result {
                Ok(kad::GetProvidersOk::FoundProviders { providers, key })
                    if key == lookup && providers.contains(&host) =>
                {
                    fetch = Some(swarm.behaviour_mut().rpc.send_request(
                        &host,
                        HostRpcRequest::DemoFetchSealed {
                            blind_slot_id: reference.slot.clone(),
                        },
                    ));
                }
                Err(_) => return Err("demo discovery failed".into()),
                _ if step.last => return Err("expected demo provider not found".into()),
                _ => {}
            },
            SwarmEvent::Behaviour(RecoveryEvent::Rpc(request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            })) if fetch == Some(request_id) => match response {
                HostRpcResponse::WorkloadData { workload, .. }
                    if peer == host && reference.matches(&workload) =>
                {
                    return Ok(())
                }
                _ => return Err("demo fetch rejected or snapshot differs from sender pin".into()),
            },
            SwarmEvent::Behaviour(RecoveryEvent::Rpc(
                request_response::Event::OutboundFailure { request_id, .. },
            )) if fetch == Some(request_id) => {
                return Err("demo provider discovered but fetch failed".into())
            }
            _ => {}
        }
    }
}

pub(crate) async fn check(args: &[String]) -> Result<(), Error> {
    if args.len() != 9
        || args[2] != "demo-check-provider"
        || args[3] != "--host"
        || args[5] != "--client"
        || args[7] != "--pin"
    {
        return Err(USAGE.into());
    }
    let port: u16 = args[0].parse().map_err(|_| USAGE)?;
    if port == 0 || port.to_string() != args[0] {
        return Err(USAGE.into());
    }
    let (bootstrap, _, _, seed) = bootstrap_endpoint(&args[1])?;
    let host = literal_peer(&args[4])?;
    let client = literal_peer(&args[6])?;
    if host == seed || client == seed || client == host {
        return Err("expected three distinct demo peers".into());
    }
    let reference = Reference::read(Path::new(&args[8]))?;
    let identity = NodeIdentity {
        signing_key: identity_backup::existing(&node_state_directory()?, &args[0])?,
    };
    let key = identity.to_libp2p_keypair()?;
    if key.public().to_peer_id() != client {
        return Err("demo client identity mismatch".into());
    }
    tokio::time::timeout(
        Duration::from_secs(40),
        probe(key, bootstrap, seed, host, &reference),
    )
    .await
    .map_err(|_| "demo provider check timed out")??;
    println!("[DEMO RECOVERY] VERIFIED discovery and exact encrypted snapshot");
    Ok(())
}

pub(crate) async fn run(args: &[String]) -> Result<(), Error> {
    let approval = Approval::parse(args)?;
    let instance = approval.port.to_string();
    let mut shutdown = crate::node_shutdown::Signals::install()?;
    // Existing-only custody honours restore intent, DPAPI and systemd. A
    // missing node instance must not create or silently migrate an identity.
    let identity = NodeIdentity {
        signing_key: identity_backup::existing(&node_state_directory()?, &instance)?,
    };
    let key = identity.to_libp2p_keypair()?;
    let snapshot = approval.load(key.public().to_peer_id(), Path::new("."))?;
    snapshot.admit()?;
    let store = HostOfferStore::open_for_node(&instance)?;
    let policy = super::protocol_policy_from_env();
    let swarm = build(key, &approval)?;
    // No STORE, deployment ACK, or synthetic receipt on restart. The exact
    // approved client's fetch uses the existing legacy SERVE receipt only.
    serve(
        swarm,
        &approval,
        &snapshot,
        |w| {
            let receipt = ServiceReceipt::issue(
                &identity.signing_key,
                &store.local_offer(),
                &policy,
                &w.blind_slot_id,
                "SERVE",
                w.ciphertext.len(),
                0,
                0,
            );
            let _ = receipt.append_to_ledger();
            HostRpcResponse::WorkloadData {
                workload: w.clone(),
                receipt,
            }
        },
        shutdown.wait(),
    )
    .await
}
