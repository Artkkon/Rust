use crate::demo_keys::DemoWorkloadKey;
use crate::economy::{HostOffer, ProtocolEconomicPolicy};
use crate::host_offer_store::HostOfferStore;
use crate::placement::{select_host, HostCapacitySnapshot, PlacementCandidate, PlacementRequest};
use crate::runtime::{build_demo_wasm_app, execute_workload_in_sandbox};
use crate::tee;
use crate::tee_provider;
use crate::telemetry::{NodeResources, ServiceReceipt};
use crate::workload::{ExecutionMode, SealedWorkload, WorkloadCapabilities, WorkloadNamespace};
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use libp2p::{
    autonat, dcutr, identify,
    identity::Keypair,
    kad::{self, store::MemoryStore, QueryResult, RecordKey},
    multiaddr::Protocol,
    noise, ping, relay,
    request_response::{self, ProtocolSupport},
    swarm::{dial_opts::{DialOpts, PeerCondition}, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod demo_reprovide;
mod neighbor;
mod relay_reservation;
use relay_reservation::RelayPool;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcRequest {
    AttestationProbe {
        challenge: tee::AttestationChallenge,
    },
    DeploySealed(SealedWorkload),
    FetchSealed {
        blind_slot_id: String,
    },
    SyncEncryptedState {
        blind_slot_id: String,
        new_seq: u64,
        new_nonce: [u8; 12],
        new_encrypted_state: Vec<u8>,
    },
    PublishHostOffer(HostOffer),
    PublishCapacity(HostCapacitySnapshot),
    /// Demo-only RPCs have a distinct wire variant so production nodes can
    /// reject them before storage, DHT publication, or execution processing.
    DemoDeploySealed(SealedWorkload),
    DemoFetchSealed {
        blind_slot_id: String,
    },
    DemoSyncEncryptedState {
        blind_slot_id: String,
        new_seq: u64,
        new_nonce: [u8; 12],
        new_encrypted_state: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcResponse {
    AttestationProbeResult {
        challenge: tee::AttestationChallenge,
        evidence: Option<tee::AttestationEvidence>,
    },
    Deployed {
        blind_slot_id: String,
        stored_bytes: usize,
        receipt: ServiceReceipt,
    },
    WorkloadData {
        workload: SealedWorkload,
        receipt: ServiceReceipt,
    },
    StateSynced {
        blind_slot_id: String,
        applied_seq: u64,
        receipt: ServiceReceipt,
    },
    HostOfferAccepted {
        offer_version: u64,
    },
    CapacityAccepted {
        reported_at_unix: u64,
    },
    Rejected(String),
}

#[derive(NetworkBehaviour)]
pub struct HostingBehaviour {
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub rpc: request_response::cbor::Behaviour<HostRpcRequest, HostRpcResponse>,
    pub relay_server: relay::Behaviour,
    pub relay_client: relay::client::Behaviour,
    pub dcutr: dcutr::Behaviour,
    pub autonat: autonat::Behaviour,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalControlPayload {
    query: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalControlCommand {
    protocol_version: u16,
    command_id: String,
    command: String,
    payload: LocalControlPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalControlResponse {
    command_id: String,
    status: String,
    offer_version: Option<u64>,
    peers_targeted: Option<usize>,
    error_code: Option<String>,
}

fn valid_control_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn emit_control_response(response: &LocalControlResponse) {
    const PREFIX: &str = "DH_CONTROL_RESPONSE:";
    if let Ok(encoded) = serde_json::to_string(response) {
        println!("{PREFIX}{encoded}");
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

#[derive(Debug, Clone, Serialize)]
struct LocalControlPeerEvent {
    command_id: String,
    status: &'static str,
    peer_id: String,
    peer_status: &'static str,
    offer_version: u64,
    error_code: Option<String>,
}

fn emit_host_offer_peer_outcome(
    command_id: &str,
    peer_id: &PeerId,
    peer_status: &'static str,
    offer_version: u64,
    error_code: Option<String>,
) {
    const PREFIX: &str = "DH_CONTROL_RESPONSE:";
    let event = LocalControlPeerEvent {
        command_id: command_id.to_string(),
        status: "peer_outcome",
        peer_id: peer_id.to_string(),
        peer_status,
        offer_version,
        error_code,
    };
    if let Ok(encoded) = serde_json::to_string(&event) {
        println!("{PREFIX}{encoded}");
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
}

struct PendingHostOfferPeer {
    command_id: String,
    peer_id: PeerId,
    offer_version: u64,
    deadline: Instant,
}

#[cfg(test)]
fn store_host_offer(
    offers: &mut HashMap<PeerId, HostOffer>,
    authenticated_publisher: PeerId,
    offer: HostOffer,
    now_unix: u64,
) -> Result<u64, &'static str> {
    offer.validate_at(now_unix)?;
    if !offers.contains_key(&authenticated_publisher) && offers.len() >= 4096 {
        return Err("offer_store_full");
    }
    match offers.get(&authenticated_publisher) {
        Some(current) if offer.offer_version < current.offer_version => Err("stale_offer_version"),
        Some(current) if offer.offer_version == current.offer_version && *current == offer => {
            Ok(current.offer_version)
        }
        Some(current) if offer.offer_version == current.offer_version => Err("conflicting_offer_version"),
        _ => {
            let version = offer.offer_version;
            offers.insert(authenticated_publisher, offer);
            Ok(version)
        }
    }
}

fn update_host_offer_from_query(
    store: &mut HostOfferStore,
    query: &str,
) -> Result<HostOffer, String> {
    validate_host_offer_query(query)?;
    let current = store.local_offer();
    let value = |key: &str, fallback: u64| -> Result<u64, String> {
        query
            .split('&')
            .find_map(|pair| pair.split_once('=').filter(|(name, _)| *name == key).map(|(_, value)| value))
            .map(|value| value.parse::<u64>().map_err(|_| format!("invalid {key} value")))
            .unwrap_or(Ok(fallback))
    };
    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    store.update_local_prices(
        value("storage", current.price_per_mb_storage)?,
        value("bw", current.price_per_mb_bandwidth)?,
        value("ram", current.price_per_mb_ram)?,
        value("vram", current.price_per_mb_vram)?,
        value("gpu_sec", current.price_per_gpu_second)?,
        now,
    )
}

fn parse_local_control_command(line: &str) -> Result<LocalControlCommand, String> {
    if line.len() > 4096 {
        return Err("Local control message exceeds 4096 bytes".to_string());
    }
    serde_json::from_str(line).map_err(|_| "invalid_envelope".to_string())
}

fn validate_host_offer_query(query: &str) -> Result<(), String> {
    if query.is_empty() || query.len() > 2048 {
        return Err("Policy query must contain 1..=2048 bytes".to_string());
    }
    let mut seen = HashSet::new();
    for pair in query.split('&') {
        let (key, value) = pair
            .split_once('=')
            .ok_or("Every host-offer parameter must use key=value syntax")?;
        if value.is_empty() || !seen.insert(key) {
            return Err("Policy parameters must be non-empty and unique".to_string());
        }
        match key {
            "storage" | "bw" | "ram" | "vram" | "gpu_sec" => {
                value.parse::<u64>().map_err(|_| "Price parameters must be unsigned integers")?;
            }
            _ => return Err(format!("Unsupported host-offer parameter: {key}")),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub enum NodeAction {
    ListenOnly,
    HostViaRelay,
    DemoDeployTestApp,
    DemoDeploySavingPin(std::path::PathBuf),
    DemoDeployBotWithDb,
    DemoDeployAiJob,
    DemoFindTestApp,
    DemoGatewayProxy,
}

impl NodeAction {
    fn initiates_demo_placement(&self) -> bool {
        matches!(
            self,
            Self::DemoDeployTestApp | Self::DemoDeploySavingPin(_) | Self::DemoDeployBotWithDb | Self::DemoDeployAiJob
        )
    }

    fn uses_demo_workload_key(&self) -> bool {
        self.initiates_demo_placement()
            || matches!(self, Self::DemoFindTestApp | Self::DemoGatewayProxy)
    }

    fn accepts_demo_workloads(&self) -> bool {
        self.uses_demo_workload_key()
    }
}

fn deployment_allowed(action: &NodeAction, namespace: WorkloadNamespace) -> bool {
    action.accepts_demo_workloads() == (namespace == WorkloadNamespace::Demo)
}

// Legacy wire formats lack owner authorization and fencing.
fn legacy_write_allowed(action: &NodeAction, namespace: WorkloadNamespace) -> bool {
    namespace == WorkloadNamespace::Demo && deployment_allowed(action, namespace)
}

fn workload_dht_record_key(
    workload: &SealedWorkload,
    namespace: WorkloadNamespace,
) -> Vec<u8> {
    dht_record_key(&workload.rendezvous_key, namespace)
}

fn dht_record_key(rendezvous_key: &[u8; 32], namespace: WorkloadNamespace) -> Vec<u8> {
    match namespace {
        WorkloadNamespace::Production => rendezvous_key.to_vec(),
        WorkloadNamespace::Demo => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"DecentralHost/demo/dht-rendezvous/v1\0");
            hasher.update(rendezvous_key);
            hasher.finalize().as_bytes().to_vec()
        }
    }
}

fn require_demo_workload_key(
    key: Option<&DemoWorkloadKey>,
) -> Result<&DemoWorkloadKey, std::io::Error> {
    key.ok_or_else(|| std::io::Error::other("demo workload key is unavailable"))
}

fn is_local_only_addr(addr: &Multiaddr) -> bool {
    for proto in addr.iter() {
        if let Protocol::Ip4(ip) = proto {
            if ip.is_loopback() || ip.is_link_local() {
                return true;
            }
        }
    }
    false
}

fn is_reserved_management_path(path: &str) -> bool {
    matches!(path, "/dashboard" | "/api/update-policy" | "/api/deploy")
}

fn peer_can_host_workload(
    workload: &SealedWorkload,
    peer: &PeerId,
    host_policy: tee::TeePolicy,
    admitted_peers: &HashSet<PeerId>,
    attested_peers: &HashSet<PeerId>,
) -> bool {
    if workload.privacy_profile.requires_hardware_attestation() {
        attested_peers.contains(peer)
    } else {
        host_policy == tee::TeePolicy::Disabled || admitted_peers.contains(peer)
    }
}

fn peer_attestation_priority(
    workload: &SealedWorkload,
    peer: &PeerId,
    admitted_peers: &HashSet<PeerId>,
    attested_peers: &HashSet<PeerId>,
) -> u8 {
    if attested_peers.contains(peer) {
        0
    } else if workload.privacy_profile == crate::workload::PrivacyProfile::Preferred
        && admitted_peers.contains(peer)
    {
        1
    } else {
        2
    }
}

fn select_placement_peer(
    workload: &SealedWorkload,
    connected_peers: &HashSet<PeerId>,
    remote_offers: &BTreeMap<String, HostOffer>,
    remote_capacity: &HashMap<PeerId, HostCapacitySnapshot>,
    admitted_peers: &HashSet<PeerId>,
    attested_peers: &HashSet<PeerId>,
    excluded_peers: &HashSet<PeerId>,
    protocol_policy: &ProtocolEconomicPolicy,
    now_unix: u64,
) -> Option<PeerId> {
    let candidates = connected_peers.iter().filter_map(|peer| {
        if excluded_peers.contains(peer) {
            return None;
        }
        let peer_id = peer.to_string();
        let offer = remote_offers.get(&peer_id)?.clone();
        let capacity = remote_capacity.get(peer)?.clone();
        Some(PlacementCandidate {
            peer_id,
            offer,
            capacity,
            admitted: admitted_peers.contains(peer),
            attested: attested_peers.contains(peer),
        })
    });
    let request = PlacementRequest {
        privacy_profile: workload.privacy_profile,
        allow_unattested_fallback: false,
        required_ram_mb: workload.memory_limit_mb,
        required_vram_mb: workload.capabilities.required_vram_mb,
        payload_bytes: workload.ciphertext.len(),
        max_total_cost: None,
    };
    let evaluation = select_host(&request, candidates, protocol_policy, now_unix);
    let selected = evaluation.decision?;
    connected_peers.iter()
        .find(|peer| peer.to_string() == selected.peer_id)
        .cloned()
}

fn current_capacity_snapshot() -> HostCapacitySnapshot {
    let resources = NodeResources::collect();
    let reported_at_unix = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    HostCapacitySnapshot {
        reported_at_unix,
        cpu_cores: resources.cpu_cores,
        available_ram_mb: resources.available_ram_mb,
        available_disk_mb: resources.available_disk_mb,
        available_vram_mb: resources.gpu.map(|gpu| gpu.available_vram_mb),
    }
}

// Retry only a configured identity-pinned bootstrap route, not arbitrary
// peers learned through Identify. Monotonic time avoids wall-clock jumps.
struct BootstrapRetry {
    peer: PeerId,
    address: Multiaddr,
    due: Instant,
    delay: Duration,
}

impl BootstrapRetry {
    fn new(address: &Multiaddr, local: PeerId, now: Instant) -> Result<Option<Self>, &'static str> {
        let Some(Protocol::P2p(peer)) = address.iter().last() else {
            return Ok(None);
        };
        if peer == local {
            return Err("bootstrap PeerId must not be the local node");
        }
        Ok(Some(Self {
            peer,
            address: address.clone(),
            due: now,
            delay: Duration::from_secs(2),
        }))
    }

    fn ready_dial(&self, now: Instant, connected: bool) -> Option<DialOpts> {
        if connected || now < self.due {
            return None;
        }
        Some(
            DialOpts::peer_id(self.peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(vec![self.address.clone()])
                .build(),
        )
    }

    fn take_attempt(&mut self, now: Instant, connected: bool) -> Option<DialOpts> {
        let opts = self.ready_dial(now, connected)?;
        self.due = now + self.delay;
        self.delay = (self.delay * 2).min(Duration::from_secs(60));
        Some(opts)
    }

    fn connection_lost(&mut self, now: Instant) {
        self.due = now + Duration::from_secs(2);
        self.delay = Duration::from_secs(2);
    }
}

type HostingRpc = request_response::cbor::Behaviour<HostRpcRequest, HostRpcResponse>;

fn hosting_rpc() -> HostingRpc {
    request_response::cbor::Behaviour::new(
        [(StreamProtocol::new("/decentral-host/blind-rpc/1.0.0"), ProtocolSupport::Full)],
        request_response::Config::default(),
    )
}

fn protocol_policy_from_env() -> ProtocolEconomicPolicy {
    let mut protocol_policy = ProtocolEconomicPolicy::default();
    if let Ok(fee_env) = std::env::var("PROTOCOL_FEE_BPS") {
        if let Ok(bps) = fee_env.parse::<u16>() {
            let _ = protocol_policy.set_fee_bps(bps);
        }
    }
    protocol_policy
}

// Shared by the node and loopback transport tests; no listeners are opened here.
async fn build_hosting_swarm(
    keypair: Keypair,
) -> Result<libp2p::Swarm<HostingBehaviour>, Box<dyn std::error::Error + Send + Sync>> {
    let swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_websocket(noise::Config::new, yamux::Config::default)
        .await?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| {
            let peer_id = PeerId::from(key.public());
            let store = MemoryStore::new(peer_id);
            let mut kademlia = kad::Behaviour::new(peer_id, store);
            kademlia.set_mode(Some(kad::Mode::Server));

            let identify = identify::Behaviour::new(identify::Config::new(
                "/decentral-host/1.0.0".to_string(),
                key.public(),
            ));

            let ping = ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(15)));

            let rpc = hosting_rpc();

            let relay_server = relay::Behaviour::new(peer_id, relay::Config::default());
            let dcutr = dcutr::Behaviour::new(peer_id);
            let autonat = autonat::Behaviour::new(peer_id, autonat::Config::default());

            Ok(HostingBehaviour {
                kademlia,
                identify,
                ping,
                rpc,
                relay_server,
                relay_client,
                dcutr,
                autonat,
            })
        })?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    Ok(swarm)
}

pub(crate) mod listeners;

#[derive(Debug)]
pub(crate) struct StartupError {
    pub code: u8,
    detail: String,
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for StartupError {}

pub async fn run_p2p_node(
    signing_key: SigningKey,
    keypair: Keypair,
    listen_port: u16,
    bootstrap_addr: Option<String>,
    action: NodeAction,
    mut shutdown: crate::node_shutdown::Signals,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());
    let ws_port = crate::node_startup::ws_port(listen_port)?;
    let (parsed_bootstrap, mut relay_reservation) = if action == NodeAction::HostViaRelay {
        let config = bootstrap_addr.as_deref().ok_or_else(|| {
            std::io::Error::other("host-relay requires pinned bootstrap address(es)")
        })?;
        (None, Some(RelayPool::new(config, local_peer_id, Instant::now())
            .map_err(std::io::Error::other)?))
    } else {
        (bootstrap_addr.as_ref().map(|addr| addr.parse::<Multiaddr>()).transpose()?, None)
    };

    let mut host_offer_store = HostOfferStore::open_for_node(&listen_port.to_string())
        .map_err(|detail| StartupError { code: crate::node_startup::OFFERS_UNAVAILABLE, detail })?;
    let demo_workload_key = if action.uses_demo_workload_key() {
        Some(DemoWorkloadKey::load_or_create().map_err(std::io::Error::other)?)
    } else {
        None
    };
    let host_offer = host_offer_store.local_offer();
    let protocol_policy = protocol_policy_from_env();
    println!(
        "[ECONOMY] Host offer v{}; protocol policy v{}: fee {} bps ({:.2}%), treasury: {}",
        host_offer.offer_version,
        protocol_policy.policy_version,
        protocol_policy.protocol_fee_bps,
        (protocol_policy.protocol_fee_bps as f64) / 100.0,
        protocol_policy.treasury_address
    );
    let protocol_policy_state = Arc::new(Mutex::new(protocol_policy));
    let signing_key_arc = Arc::new(signing_key);

    println!("Запуск цензуроустойчивого P2P-роя (TCP + WS + Noise + Circuit Relay + Kademlia)...");
    println!("libp2p PeerId: {}", local_peer_id);

    // The pinned WAN control plane owns a separate swarm. No hosting or
    // relay protocol is exposed on its UDP listener. Drop it with this loop.
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    let mut interfaces = demo_reprovide::quic::link::Interfaces::default();
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    let wan = demo_reprovide::quic::link::for_node(&action, &keypair, listen_port, &mut interfaces);
    #[cfg(not(all(feature = "demo-quic", any(windows, target_os = "linux"))))]
    let wan = None::<std::future::Pending<()>>;
    let mut neighbor = neighbor::Supervisor::new(wan);
    let mut swarm = build_hosting_swarm(keypair).await?;

    let tcp_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?;
    let _tcp_listener = swarm.listen_on(tcp_addr).map_err(|error| StartupError {
        code: crate::node_startup::TCP_UNAVAILABLE,
        detail: format!("Cannot listen on P2P TCP port {listen_port}: {error}"),
    })?;

    let ws_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}/ws", ws_port).parse()?;
    swarm.listen_on(ws_addr).map_err(|error| StartupError {
        code: crate::node_startup::WS_UNAVAILABLE,
        detail: format!("Cannot listen on WebSocket TCP port {ws_port}: {error}"),
    })?;

    let mut bootstrap_retry = match &parsed_bootstrap {
        Some(addr) => BootstrapRetry::new(addr, local_peer_id, Instant::now())
            .map_err(std::io::Error::other)?,
        None => None,
    };
    if let Some(addr) = &parsed_bootstrap {
        if bootstrap_retry.is_none() {
            // Preserve explicit unpinned legacy discovery as a one-shot dial.
            // Never silently learn a trust anchor from the first responder.
            eprintln!("[P2P] Bootstrap без закреплённого PeerId: только начальная попытка");
            swarm.dial(addr.clone())?;
        }
    }

    let mut connected_peers: HashSet<PeerId> = HashSet::new();
    let tee_policy = tee::TeePolicy::from_env();
    let challenge_store = tee::AttestationChallengeStore::new();
    let mut pending_admission: HashMap<PeerId, (request_response::OutboundRequestId, tee::AttestationChallenge)> = HashMap::new();
    let mut admitted_peers: HashSet<PeerId> = HashSet::new();
    let mut attested_peers: HashSet<PeerId> = HashSet::new();
    let mut pending_demo_placement: Option<SealedWorkload> = None;
    let mut placement_in_flight: Option<PeerId> = None;
    let mut placement_excluded_peers: HashSet<PeerId> = HashSet::new();
    let mut action_triggered = false;
    let mut pending_fetch_peers: HashSet<PeerId> = HashSet::new();
    let mut failover_replicas: VecDeque<PeerId> = VecDeque::new();
    let mut gateway_bound = false;
    let mut control_lines = crate::node_shutdown::control_reader()?;
    let mut control_stdin_open = true;
    let mut control_cache: HashMap<String, (String, LocalControlResponse, Instant)> = HashMap::new();
    let mut control_cache_order: VecDeque<String> = VecDeque::new();
    let mut pending_host_offer_peers: HashMap<request_response::OutboundRequestId, PendingHostOfferPeer> = HashMap::new();
    let mut remote_capacity: HashMap<PeerId, HostCapacitySnapshot> = HashMap::new();
    let mut last_capacity_broadcast = Instant::now();
    let mut policy_peer_timeout = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(500),
        Duration::from_millis(500),
    );

    loop {
        tokio::select! {
            _ = neighbor.run() => return Err("WAN supervisor ended unexpectedly".into()),
            signal = shutdown.wait() => {
                let signal = signal?;
                println!("[SHUTDOWN] Получен {signal}; прекращаем сетевую обработку");
                for (_, pending) in pending_host_offer_peers.drain() {
                    emit_host_offer_peer_outcome(
                        &pending.command_id, &pending.peer_id, "disconnected",
                        pending.offer_version, Some("node_shutdown".to_string()),
                    );
                }
                // State updates are synchronous and persisted before returning
                // to this loop. No extra uncommitted state is flushed here.
                // Drop the transport before releasing the local store lock.
                drop(swarm);
                drop(host_offer_store);
                println!("[SHUTDOWN] Сетевой цикл остановлен; блокировка состояния освобождена");
                return Ok(());
            }
            _ = policy_peer_timeout.tick() => {
                let now = Instant::now();
                if let Some(retry) = bootstrap_retry.as_mut() {
                    let connected = swarm.is_connected(&retry.peer);
                    if let Some(opts) = retry.take_attempt(now, connected) {
                        println!("[P2P] Попытка подключения к закреплённому bootstrap {}", retry.peer);
                        if let Err(error) = swarm.dial(opts) {
                            eprintln!("[P2P] Попытка bootstrap отложена: {error}");
                        }
                    }
                }
                if let Some(reservation) = relay_reservation.as_mut() {
                    reservation.tick(&mut swarm, now);
                }
                let now_unix = SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                pending_admission.retain(|_, (_, challenge)| challenge.expires_at_unix_secs >= now_unix);
                if let Err(error) = host_offer_store.prune_expired_remote(now_unix) {
                    eprintln!("[HOST-OFFER] Не удалось удалить истёкшие предложения: {error}");
                }
                let renewal_offer = {
                    let local_offer = host_offer_store.local_offer();
                    if local_offer.expires_at_unix <= now_unix.saturating_add(15 * 60) {
                        match host_offer_store.renew_local_offer(now_unix) {
                            Ok(renewed) => Some(renewed),
                            Err(error) => {
                                eprintln!("[HOST-OFFER] Не удалось сохранить продление: {error}");
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some(offer) = renewal_offer {
                    for peer in connected_peers.iter().copied() {
                        swarm.behaviour_mut().rpc.send_request(
                            &peer,
                            HostRpcRequest::PublishHostOffer(offer.clone()),
                        );
                    }
                    eprintln!(
                        "[HOST-OFFER] Обновлено предложение v{} и отправлено {} подключённым пирам",
                        offer.offer_version,
                        connected_peers.len()
                    );
                }
                remote_capacity.retain(|_, snapshot| snapshot.is_fresh_at(now_unix));
                if action.initiates_demo_placement() && placement_in_flight.is_none() {
                    if let Some(workload) = pending_demo_placement.as_ref() {
                        let remote_offers = host_offer_store.remote_offers();
                        let policy = protocol_policy_state.lock().unwrap().clone();
                        if let Some(target) = select_placement_peer(
                            workload,
                            &connected_peers,
                            &remote_offers,
                            &remote_capacity,
                            &admitted_peers,
                            &attested_peers,
                            &placement_excluded_peers,
                            &policy,
                            now_unix,
                        ) {
                            println!("[PLACEMENT] Выбран хост {} по offer, capacity, admission, privacy и цене", target);
                            // The legacy queue has no owner-authorized production request.
                            let request = HostRpcRequest::DemoDeploySealed(workload.clone());
                            swarm.behaviour_mut().rpc.send_request(&target, request);
                            placement_in_flight = Some(target);
                        }
                    }
                }
                if last_capacity_broadcast.elapsed() >= Duration::from_secs(30) {
                    let snapshot = current_capacity_snapshot();
                    for peer in connected_peers.iter().copied() {
                        swarm.behaviour_mut().rpc.send_request(
                            &peer,
                            HostRpcRequest::PublishCapacity(snapshot.clone()),
                        );
                    }
                    last_capacity_broadcast = Instant::now();
                }
                let expired: Vec<_> = pending_host_offer_peers
                    .iter()
                    .filter_map(|(request_id, pending)| {
                        (pending.deadline <= now).then_some(request_id.clone())
                    })
                    .collect();
                for request_id in expired {
                    if let Some(pending) = pending_host_offer_peers.remove(&request_id) {
                        emit_host_offer_peer_outcome(
                            &pending.command_id,
                            &pending.peer_id,
                            "timeout",
                            pending.offer_version,
                            Some("peer_response_timeout".to_string()),
                        );
                    }
                }
            }
            control_line = control_lines.recv(), if control_stdin_open => {
                match control_line {
                    Some(Ok(line)) => {
                        match parse_local_control_command(&line) {
                            Ok(request) => {
                                control_cache.retain(|_, (_, _, created)| created.elapsed() < Duration::from_secs(600));
                                control_cache_order.retain(|id| control_cache.contains_key(id));
                                let fingerprint = blake3::hash(
                                    format!("{}:{}:{}", request.protocol_version, request.command, request.payload.query).as_bytes()
                                ).to_hex().to_string();
                                let response = if !valid_control_id(&request.command_id) {
                                    LocalControlResponse {
                                        command_id: request.command_id.clone(),
                                        status: "rejected".to_string(),
                                        offer_version: None,
                                        peers_targeted: None,
                                        error_code: Some("invalid_command_id".to_string()),
                                    }
                                } else if let Some((previous_fingerprint, previous_response, _created)) =
                                    control_cache.get(&request.command_id)
                                {
                                    if previous_fingerprint == &fingerprint {
                                        previous_response.clone()
                                    } else {
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "rejected".to_string(),
                                            offer_version: None,
                                            peers_targeted: None,
                                            error_code: Some("command_id_reused".to_string()),
                                        }
                                    }
                                } else {
                                    let result = if request.protocol_version != 1 {
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "rejected".to_string(),
                                            offer_version: None,
                                            peers_targeted: None,
                                            error_code: Some("unsupported_protocol_version".to_string()),
                                        }
                                    } else if request.command == "suspend_neighbor" {
                                        neighbor.suspend(&request)
                                    } else if request.command != "update_host_offer" {
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "rejected".to_string(),
                                            offer_version: None,
                                            peers_targeted: None,
                                            error_code: Some("unknown_command".to_string()),
                                        }
                                    } else if validate_host_offer_query(&request.payload.query).is_err() {
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "rejected".to_string(),
                                            offer_version: None,
                                            peers_targeted: None,
                                            error_code: Some("invalid_host_offer".to_string()),
                                        }
                                    } else if let Ok(offer) =
                                        update_host_offer_from_query(&mut host_offer_store, &request.payload.query)
                                    {
                                        let version = offer.offer_version;
                                        let peers_targeted = connected_peers.len();
                                        for peer in connected_peers.iter().copied() {
                                            let request_id = swarm.behaviour_mut().rpc.send_request(
                                                &peer,
                                                HostRpcRequest::PublishHostOffer(offer.clone()),
                                            );
                                            pending_host_offer_peers.insert(
                                                request_id,
                                                PendingHostOfferPeer {
                                                    command_id: request.command_id.clone(),
                                                    peer_id: peer,
                                                    offer_version: version,
                                                    deadline: Instant::now() + Duration::from_secs(20),
                                                },
                                            );
                                            emit_host_offer_peer_outcome(
                                                &request.command_id,
                                                &peer,
                                                "pending",
                                                version,
                                                None,
                                            );
                                        }
                                        eprintln!("[LOCAL-CONTROL] Локально применено предложение хоста v{}", version);
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "applied_locally".to_string(),
                                            offer_version: Some(version),
                                            peers_targeted: Some(peers_targeted),
                                            error_code: None,
                                        }
                                    } else {
                                        LocalControlResponse {
                                            command_id: request.command_id.clone(),
                                            status: "rejected".to_string(),
                                            offer_version: None,
                                            peers_targeted: None,
                                            error_code: Some("policy_application_failed".to_string()),
                                        }
                                    };
                                    control_cache.insert(
                                        request.command_id.clone(),
                                        (fingerprint, result.clone(), Instant::now()),
                                    );
                                    control_cache_order.push_back(request.command_id.clone());
                                    while control_cache_order.len() > 256 {
                                        if let Some(expired) = control_cache_order.pop_front() {
                                            control_cache.remove(&expired);
                                        }
                                    }
                                    result
                                };
                                emit_control_response(&response);
                            }
                            Err(error_code) => {
                                eprintln!("[LOCAL-CONTROL] Отклонён управляющий кадр: {}", error_code);
                            }
                        }
                    }
                    None => control_stdin_open = false,
                    Some(Err(error)) => {
                        eprintln!("[LOCAL-CONTROL] Ошибка чтения управляющего канала: {}", error);
                        control_stdin_open = false;
                    }
                }
            }
            event = swarm.select_next_some() => {
                #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
                interfaces.observe(_tcp_listener, &event);
                if let Some(reservation) = relay_reservation.as_mut() {
                    reservation.observe(&mut swarm, &event, Instant::now());
                }
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if address.iter().last() == Some(Protocol::P2p(local_peer_id)) {
                            println!("Узел слушает адрес: {address}");
                        } else {
                            println!("Узел слушает адрес: {}/p2p/{}", address, local_peer_id);
                        }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        let first_connection = connected_peers.insert(peer_id);
                        if first_connection {
                            let now_unix = SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let local_offer = host_offer_store.local_offer();
                            let local_offer = if local_offer.expires_at_unix <= now_unix {
                                match host_offer_store.renew_local_offer(now_unix) {
                                    Ok(renewed) => Some(renewed),
                                    Err(error) => {
                                        eprintln!("[HOST-OFFER] Не удалось сохранить продление перед публикацией: {error}");
                                        None
                                    }
                                }
                            } else {
                                Some(local_offer)
                            };
                            let capacity_snapshot = current_capacity_snapshot();
                            swarm.behaviour_mut().rpc.send_request(
                                &peer_id,
                                HostRpcRequest::PublishCapacity(capacity_snapshot),
                            );
                            if let Some(local_offer) = local_offer {
                                swarm.behaviour_mut().rpc.send_request(
                                    &peer_id,
                                    HostRpcRequest::PublishHostOffer(local_offer.clone()),
                                );
                                println!(
                                    "[HOST-OFFER] Отправлено предложение v{} новому пиру {}",
                                    local_offer.offer_version,
                                    peer_id
                                );
                            }
                            if tee_policy == tee::TeePolicy::Disabled {
                                admitted_peers.insert(peer_id);
                            }
                            match challenge_store.issue(
                                peer_id.to_string(),
                                Duration::from_secs(20),
                                SystemTime::now(),
                            ) {
                                Ok(challenge) => {
                                    let request_id = swarm.behaviour_mut().rpc.send_request(
                                        &peer_id,
                                        HostRpcRequest::AttestationProbe { challenge: challenge.clone() },
                                    );
                                    pending_admission.insert(peer_id, (request_id, challenge));
                                    println!("[TEE] Запрошено подтверждение узла {}", peer_id);
                                }
                                Err(reason) => {
                                    eprintln!("[TEE] Не удалось начать admission handshake с {}: {}", peer_id, reason);
                                }
                            }
                        }
                        let remote = endpoint.get_remote_address().clone();
                        println!(
                            "[+] Шифрованный канал Noise установлен с {} ({})",
                            peer_id, remote
                        );

                        if pending_fetch_peers.remove(&peer_id) {
                            let demo_key = require_demo_workload_key(demo_workload_key.as_ref())?;
                            let dummy = demo_key.seal_for_tenant(b"epoch-1", b"", 0)?;
                            println!(
                                "[GATEWAY] Запрашиваем зашифрованный слот у реплики {}...",
                                peer_id
                            );
                            swarm.behaviour_mut().rpc.send_request(
                                &peer_id,
                                HostRpcRequest::DemoFetchSealed {
                                    blind_slot_id: dummy.blind_slot_id,
                                },
                            );
                        }

                        if !action_triggered && action.initiates_demo_placement() {
                            action_triggered = true;
                            let demo_key = require_demo_workload_key(demo_workload_key.as_ref())?;
                            let secret_app_code = build_demo_wasm_app();

                            let sealed = match action {
                                NodeAction::DemoDeployBotWithDb => demo_key.seal_with_capabilities(
                                    b"epoch-1",
                                    WorkloadCapabilities {
                                        execution_mode: ExecutionMode::AlwaysOnWorker,
                                        allow_inbound_http: true,
                                        allow_outbound_net: true,
                                        stateful_db: true,
                                        required_vram_mb: 0,
                                    },
                                    2,
                                    &secret_app_code,
                                    Some(b"{\"users_count\":1,\"last_offset\":100}"),
                                    256,
                                )?,
                                NodeAction::DemoDeployAiJob => demo_key.seal_with_capabilities(
                                    b"epoch-1",
                                    WorkloadCapabilities {
                                        execution_mode: ExecutionMode::AiInferenceJob {
                                            engine: "wasi-nn / GGUF".to_string(),
                                        },
                                        allow_inbound_http: true,
                                        allow_outbound_net: false,
                                        stateful_db: false,
                                        required_vram_mb: 4096,
                                    },
                                    1,
                                    &secret_app_code,
                                    None,
                                    1024,
                                )?,
                                _ => demo_key.seal_with_capabilities(
                                    b"epoch-1",
                                    WorkloadCapabilities::default(),
                                    2,
                                    &secret_app_code,
                                    None,
                                    256,
                                )?,
                            };

                            println!(
                                "[TENANT] Зашифрован {:?}-контейнер ({} байт, VRAM: {} МБ, реплик: {}). Слепой ID: {}...",
                                sealed.capabilities.execution_mode,
                                sealed.ciphertext.len(),
                                sealed.capabilities.required_vram_mb,
                                sealed.replication_factor,
                                &sealed.blind_slot_id[..16]
                            );
                            #[cfg(any(windows, target_os = "linux"))]
                            if let NodeAction::DemoDeploySavingPin(path) = &action {
                                demo_reprovide::save_reference(path, &sealed)?;
                                println!("[DEMO] Local reference saved before placement. Storage unconfirmed.");
                            }
                            pending_demo_placement = Some(sealed);
                            println!("[PLACEMENT] Workload поставлен в очередь: ожидаем актуальные HostOffer, capacity и admission от кандидатов");
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established != 0 {
                            // A parallel transport is still alive; retain peer admission.
                            continue;
                        }
                        println!("[P2P] Последнее соединение с {} закрыто", peer_id);
                        if let Some(retry) = bootstrap_retry.as_mut() {
                            if retry.peer == peer_id {
                                retry.connection_lost(Instant::now());
                            }
                        }
                        pending_admission.remove(&peer_id);
                        // libp2p request-response reports pending requests as OutboundFailure::ConnectionClosed.
                        // Keep host-offer control correlation entries until that event (or the bounded local timeout) arrives.
                        connected_peers.remove(&peer_id);
                        remote_capacity.remove(&peer_id);
                        admitted_peers.remove(&peer_id);
                        attested_peers.remove(&peer_id);
                        if placement_in_flight.as_ref() == Some(&peer_id) {
                            placement_in_flight = None;
                            placement_excluded_peers.insert(peer_id);
                        }
                        placement_excluded_peers.remove(&peer_id);
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                        if bootstrap_retry.as_ref().is_some_and(|retry| Some(retry.peer) == peer_id) {
                            eprintln!("[P2P] Bootstrap недоступен: {error}");
                        }
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::RelayClient(event)) => {
                        println!("[RELAY-CLIENT] Событие ретрансляции: {:?}", event);
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(event)) => {
                        println!("[RELAY-SERVER] Ретранслятор обслужил запрос: {:?}", event);
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                        request_response::Event::OutboundFailure { peer, request_id, error, .. },
                    )) => {
                        if pending_admission.get(&peer).is_some_and(|(id, _)| id == &request_id) {
                            pending_admission.remove(&peer);
                            // An admission failure is not a workload failure.
                            eprintln!("[TEE] Запрос admission к {} не завершён: {}", peer, error);
                            continue;
                        }
                        let is_host_offer_request = if let Some(pending) = pending_host_offer_peers.remove(&request_id) {
                            let (peer_status, error_code) = match &error {
                                request_response::OutboundFailure::Timeout => ("timeout", "peer_response_timeout"),
                                request_response::OutboundFailure::ConnectionClosed => ("disconnected", "peer_disconnected"),
                                _ => ("transport_failed", "peer_transport_failure"),
                            };
                            emit_host_offer_peer_outcome(
                                &pending.command_id,
                                &pending.peer_id,
                                peer_status,
                                pending.offer_version,
                                Some(error_code.to_string()),
                            );
                            true
                        } else {
                            false
                        };
                        if !is_host_offer_request {
                            if placement_in_flight.as_ref() == Some(&peer) {
                                placement_in_flight = None;
                                placement_excluded_peers.insert(peer);
                                eprintln!("[PLACEMENT] Хост {} недоступен; будет выбран следующий кандидат", peer);
                            }
                            eprintln!(
                                "[FAILOVER] Ошибка связи с репликой {} ({:?}). Пробуем следующую реплику...",
                                peer, error
                            );
                            if let Some(next_peer) = failover_replicas.pop_front() {
                                pending_fetch_peers.insert(next_peer);
                                let _ = swarm.dial(next_peer);
                            }
                        }
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                        request_response::Event::Message { peer, message, connection_id: _ },
                    )) => match message {
                        request_response::Message::Request {
                            request: HostRpcRequest::AttestationProbe { challenge },
                            channel,
                            ..
                        } => {
                            let response = if challenge.peer_id == local_peer_id.to_string()
                                && challenge.expires_at_unix_secs >= SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs()
                            {
                                let binding = tee::AttestationBinding {
                                    nonce: challenge.nonce,
                                    peer_id: challenge.peer_id.clone(),
                                };
                                let evidence = tee_provider::platform_provider()
                                    .collect(&binding)
                                    .map_err(|reason| {
                                        eprintln!("[TEE] Не удалось получить аппаратное доказательство: {reason}");
                                        reason
                                    })
                                    .ok();
                                HostRpcResponse::AttestationProbeResult {
                                    challenge,
                                    evidence,
                                }
                            } else {
                                HostRpcResponse::Rejected(
                                    "TEE challenge identity mismatch or expiry".to_string(),
                                )
                            };
                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: HostRpcRequest::PublishHostOffer(offer),
                            channel,
                            ..
                        } => {
                            // The request-response stream is authenticated by libp2p Noise.
                            // The authenticated sender is the publisher identity; it is never
                            // accepted from an untrusted field inside the offer payload.
                            let now_unix = SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let response = match host_offer_store.store_remote_offer(
                                &peer.to_string(),
                                offer,
                                now_unix,
                            ) {
                                Ok(offer_version) => {
                                    println!(
                                        "[HOST-OFFER] Принято предложение v{} от аутентифицированного пира {}",
                                        offer_version, peer
                                    );
                                    HostRpcResponse::HostOfferAccepted { offer_version }
                                }
                                Err(reason) => HostRpcResponse::Rejected(
                                    format!("Host offer rejected: {reason}")
                                ),
                            };
                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: HostRpcRequest::PublishCapacity(snapshot),
                            channel,
                            ..
                        } => {
                            let now_unix = SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let response = match snapshot.validate_at(now_unix) {
                                Ok(()) if remote_capacity.contains_key(&peer) || remote_capacity.len() < 4096 => {
                                    remote_capacity.insert(peer, snapshot.clone());
                                    HostRpcResponse::CapacityAccepted {
                                        reported_at_unix: snapshot.reported_at_unix,
                                    }
                                }
                                Ok(()) => HostRpcResponse::Rejected(
                                    "Capacity advertisement store is full".to_string()
                                ),
                                Err(reason) => HostRpcResponse::Rejected(
                                    format!("Capacity advertisement rejected: {reason}")
                                ),
                            };
                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: request @ (HostRpcRequest::DeploySealed(_)
                                | HostRpcRequest::DemoDeploySealed(_)),
                            channel,
                            ..
                        } => {
                            let (workload, namespace) = match request {
                                HostRpcRequest::DeploySealed(workload) => {
                                    (workload, WorkloadNamespace::Production)
                                }
                                HostRpcRequest::DemoDeploySealed(workload) => {
                                    (workload, WorkloadNamespace::Demo)
                                }
                                _ => unreachable!("request variant was matched above"),
                            };
                            if !legacy_write_allowed(&action, namespace) {
                                let _ = swarm.behaviour_mut().rpc.send_response(
                                    channel,
                                    HostRpcResponse::Rejected(
                                        "legacy deployment is demo-only; production requires authenticated fenced transactions".to_string(),
                                    ),
                                );
                                continue;
                            }
                            if let Err(reason) = SealedWorkload::stored_path(&workload.blind_slot_id, namespace) {
                                let _ = swarm.behaviour_mut().rpc.send_response(
                                    channel,
                                    HostRpcResponse::Rejected(reason.to_string()),
                                );
                                continue;
                            }
                            println!(
                                "[HOST] Получен зашифрованный {:?}-слот {}... ({} байт, RAM: {} МБ, VRAM: {} МБ).",
                                workload.capabilities.execution_mode,
                                &workload.blind_slot_id[..16],
                                workload.ciphertext.len(),
                                workload.memory_limit_mb,
                                workload.capabilities.required_vram_mb,
                            );

                            let hw = NodeResources::collect();
                            let response = match tee::check_node_admission_for_workload(
                                workload.privacy_profile.requires_hardware_attestation(),
                            ) {
                                Err(reason) => HostRpcResponse::Rejected(reason),
                                Ok(decision) => {
                                    println!("[TEE] Node admission policy: {:?}", decision);
                                    match hw.can_host_workload(
                                workload.memory_limit_mb,
                                workload.capabilities.required_vram_mb,
                                workload.ciphertext.len(),
                            ) {
                                Err(reason) => {
                                    println!("[HOST -> TELEMETRY] Слот отклонён: {}", reason);
                                    HostRpcResponse::Rejected(reason)
                                }
                                Ok(()) => match match namespace {
                                    WorkloadNamespace::Production => workload.store_blindly_on_host(),
                                    WorkloadNamespace::Demo => workload.store_demo_blindly_on_host(),
                                } {
                                    Ok(path) => {
                                        let dht_key = RecordKey::new(&workload_dht_record_key(&workload, namespace));
                                        let _ = swarm.behaviour_mut().kademlia.start_providing(dht_key);
                                        println!("[DEMO HOST] Сохранён зашифрованный пакет. Исполнение на хосте не запускалось.");

                                        let offer_snapshot = host_offer_store.local_offer();
                                        let protocol_snapshot = protocol_policy_state.lock().unwrap().clone();
                                        let receipt = ServiceReceipt::issue(
                                            &signing_key_arc,
                                            &offer_snapshot,
                                            &protocol_snapshot,
                                            &workload.blind_slot_id,
                                            "STORE",
                                            workload.ciphertext.len(),
                                            workload.memory_limit_mb,
                                            workload.capabilities.required_vram_mb,
                                        );
                                        let _ = receipt.append_to_ledger();
                                        println!(
                                            "[HOST -> BILLING] Слот сохранён ({}). Начислено: всего={}, хосту={}, комиссия владельца={} (sig: {}...)",
                                            path,
                                            receipt.billing.total_cost,
                                            receipt.billing.host_payout,
                                            receipt.billing.protocol_fee,
                                            &receipt.signature_hex[..16]
                                        );
                                        HostRpcResponse::Deployed {
                                            blind_slot_id: workload.blind_slot_id,
                                            stored_bytes: workload.ciphertext.len(),
                                            receipt,
                                        }
                                    }
                                    Err(e) => HostRpcResponse::Rejected(e.to_string()),
                                },
                                }
                            }
                            };

                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: request @ (HostRpcRequest::SyncEncryptedState {
                                ..
                            } | HostRpcRequest::DemoSyncEncryptedState { .. }),
                            channel,
                            ..
                        } => {
                            let (blind_slot_id, new_seq, new_nonce, new_encrypted_state, namespace) =
                                match request {
                                    HostRpcRequest::SyncEncryptedState { blind_slot_id, new_seq, new_nonce, new_encrypted_state } =>
                                        (blind_slot_id, new_seq, new_nonce, new_encrypted_state, WorkloadNamespace::Production),
                                    HostRpcRequest::DemoSyncEncryptedState { blind_slot_id, new_seq, new_nonce, new_encrypted_state } =>
                                        (blind_slot_id, new_seq, new_nonce, new_encrypted_state, WorkloadNamespace::Demo),
                                    _ => unreachable!("request variant was matched above"),
                                };
                            if !legacy_write_allowed(&action, namespace) {
                                let _ = swarm.behaviour_mut().rpc.send_response(
                                    channel,
                                    HostRpcResponse::Rejected("legacy state sync is demo-only; production requires authenticated fenced transactions".to_string()),
                                );
                                continue;
                            }
                            let file_path = match SealedWorkload::stored_path(&blind_slot_id, namespace) {
                                Ok(path) => path,
                                Err(reason) => {
                                    let _ = swarm.behaviour_mut().rpc.send_response(channel, HostRpcResponse::Rejected(reason.to_string()));
                                    continue;
                                }
                            };
                            let response = match std::fs::read(&file_path)
                                .ok()
                                .and_then(|bytes| serde_json::from_slice::<SealedWorkload>(&bytes).ok())
                            {
                                Some(mut workload) => {
                                    let bytes_len = new_encrypted_state.len();
                                    if workload.apply_replicated_state_update(
                                        new_seq,
                                        new_nonce,
                                        new_encrypted_state,
                                    ) {
                                        if let Err(error) = workload.store_demo_blindly_on_host() {
                                            let _ = swarm.behaviour_mut().rpc.send_response(channel,
                                                HostRpcResponse::Rejected(format!("state persistence failed: {error}")));
                                            continue;
                                        }
                                        let offer_snapshot = host_offer_store.local_offer();
                                        let protocol_snapshot = protocol_policy_state.lock().unwrap().clone();
                                        let receipt = ServiceReceipt::issue(
                                            &signing_key_arc,
                                            &offer_snapshot,
                                            &protocol_snapshot,
                                            &blind_slot_id,
                                            "STATE_SYNC",
                                            bytes_len,
                                            0,
                                            0,
                                        );
                                        let _ = receipt.append_to_ledger();
                                        println!(
                                            "[REPLICA -> DB SYNC] Состояние БД обновлено до seq={} для слота {}...",
                                            new_seq,
                                            &blind_slot_id[..16]
                                        );
                                        HostRpcResponse::StateSynced {
                                            blind_slot_id,
                                            applied_seq: workload.state_seq,
                                            receipt,
                                        }
                                    } else {
                                        HostRpcResponse::Rejected(format!(
                                            "Устаревшая версия БД: текущая seq={}, получена seq={}",
                                            workload.state_seq, new_seq
                                        ))
                                    }
                                }
                                None => HostRpcResponse::Rejected("Реплика слота не найдена".to_string()),
                            };

                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: request @ (HostRpcRequest::FetchSealed { .. }
                                | HostRpcRequest::DemoFetchSealed { .. }),
                            channel,
                            ..
                        } => {
                            let (blind_slot_id, namespace) = match request {
                                HostRpcRequest::FetchSealed { blind_slot_id } => (blind_slot_id, WorkloadNamespace::Production),
                                HostRpcRequest::DemoFetchSealed { blind_slot_id } => (blind_slot_id, WorkloadNamespace::Demo),
                                _ => unreachable!("request variant was matched above"),
                            };
                            if !deployment_allowed(&action, namespace) {
                                let _ = swarm.behaviour_mut().rpc.send_response(
                                    channel,
                                    HostRpcResponse::Rejected("workload namespace is not enabled on this node".to_string()),
                                );
                                continue;
                            }
                            let file_path = match SealedWorkload::stored_path(&blind_slot_id, namespace) {
                                Ok(path) => path,
                                Err(reason) => {
                                    let _ = swarm.behaviour_mut().rpc.send_response(channel, HostRpcResponse::Rejected(reason.to_string()));
                                    continue;
                                }
                            };
                            let response = match std::fs::read(&file_path)
                                .ok()
                                .and_then(|bytes| serde_json::from_slice::<SealedWorkload>(&bytes).ok())
                            {
                                Some(workload) => {
                                    let offer_snapshot = host_offer_store.local_offer();
                                        let protocol_snapshot = protocol_policy_state.lock().unwrap().clone();
                                    let receipt = ServiceReceipt::issue(
                                        &signing_key_arc,
                                        &offer_snapshot,
                                            &protocol_snapshot,
                                        &blind_slot_id,
                                        "SERVE",
                                        workload.ciphertext.len(),
                                        0,
                                        0,
                                    );
                                    let _ = receipt.append_to_ledger();
                                    println!(
                                        "[HOST -> BILLING] Отдан слот {}... (хосту={}, владельцу={}, sig: {}...)",
                                        &blind_slot_id[..16],
                                        receipt.billing.host_payout,
                                        receipt.billing.protocol_fee,
                                        &receipt.signature_hex[..16]
                                    );
                                    HostRpcResponse::WorkloadData { workload, receipt }
                                }
                                None => HostRpcResponse::Rejected("Слот не найден на этом узле".to_string()),
                            };

                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Response { request_id, response } => match response {
                            HostRpcResponse::CapacityAccepted { reported_at_unix } => {
                                println!("[PLACEMENT] Получен свежий снимок ресурсов от {} (timestamp={})", peer, reported_at_unix);
                            }
                            HostRpcResponse::HostOfferAccepted { offer_version } => {
                                if let Some(pending) = pending_host_offer_peers.remove(&request_id) {
                                    let accepted = offer_version == pending.offer_version;
                                    emit_host_offer_peer_outcome(
                                        &pending.command_id,
                                        &pending.peer_id,
                                        if accepted { "accepted" } else { "rejected" },
                                        pending.offer_version,
                                        (!accepted).then(|| "offer_version_mismatch".to_string()),
                                    );
                                } else {
                                    println!(
                                        "[HOST-OFFER] Пир {} подтвердил получение предложения v{}",
                                        peer, offer_version
                                    );
                                }
                            }
                            HostRpcResponse::AttestationProbeResult { challenge, evidence } => {
                                // An old response from a previous connection must not
                                // grant or revoke admission for a new connection.
                                if !connected_peers.contains(&peer)
                                    || !pending_admission.get(&peer).is_some_and(|(id, _)| id == &request_id)
                                {
                                    continue;
                                }
                                let Some((_, expected)) = pending_admission.remove(&peer) else {
                                    continue;
                                };
                                let binding = if expected == challenge {
                                    challenge_store.consume(&challenge, &peer.to_string(), SystemTime::now())
                                } else {
                                    Err("TEE response does not match the outstanding challenge".to_string())
                                };
                                let admission = binding.and_then(|binding| {
                                    tee::evaluate_admission_with_binding(
                                        tee_policy,
                                        evidence.as_ref(),
                                        Some(&binding),
                                        &tee::UnavailableVerifier,
                                    )
                                });
                                match admission {
                                    Ok(decision) => {
                                        println!("[TEE] Узел {} прошёл admission: {:?}", peer, decision);
                                        admitted_peers.insert(peer);
                                        if matches!(&decision, tee::AdmissionDecision::AllowedWithAttestation(_)) {
                                            attested_peers.insert(peer);
                                        } else {
                                            attested_peers.remove(&peer);
                                        }

                                    }
                                    Err(reason) => {
                                        admitted_peers.remove(&peer);
                                        attested_peers.remove(&peer);
                                        eprintln!("[TEE] Узел {} отклонён политикой {:?}: {}", peer, tee_policy, reason);
                                    }
                                }
                            }
                            HostRpcResponse::Deployed { blind_slot_id, stored_bytes, receipt } => {
                                if placement_in_flight.as_ref() == Some(&peer) {
                                    placement_in_flight = None;
                                    pending_demo_placement = None;
                                    placement_excluded_peers.clear();
                                    println!(
                                        "[DEMO PLACEMENT] Узел {} сообщил о сохранении слота {:.16} ({} байт, стоимость {}). Запуск не подтверждён.",
                                        peer, blind_slot_id, stored_bytes, receipt.billing.total_cost
                                    );
                                }
                            }
                            HostRpcResponse::WorkloadData {
                                workload: sealed,
                                receipt,
                            } => {
                                println!(
                                    "[GATEWAY -> BILLING] Квитанция реплики ({} байт, хосту={}, комиссия={}, sig: {}...)",
                                    receipt.bytes_processed,
                                    receipt.billing.host_payout,
                                    receipt.billing.protocol_fee,
                                    &receipt.signature_hex[..16]
                                );
                                let demo_key = require_demo_workload_key(demo_workload_key.as_ref())?;
                                if let Ok(Some(db_bytes)) = demo_key.unseal_db_state(&sealed) {
                                    println!(
                                        "[GATEWAY -> DB] Расшифровано состояние БД (seq={}): {}",
                                        sealed.state_seq,
                                        String::from_utf8_lossy(&db_bytes)
                                    );
                                }

                                let mem_limit = sealed.memory_limit_mb;
                                match demo_key.unseal(&sealed) {
                                    Ok(wasm_bundle) if !gateway_bound => {
                                        gateway_bound = true;
                                        tokio::spawn(async move {
                                            let listener = match tokio::net::TcpListener::bind("0.0.0.0:8080").await {
                                                Ok(listener) => listener,
                                                Err(error) => {
                                                    eprintln!("[GATEWAY] Не удалось запустить публичный listener: {}", error);
                                                    return;
                                                }
                                            };
                                            println!("[DEMO GATEWAY] HTTP-шлюз слушает 0.0.0.0:8080. WASM выполняется локально на шлюзе при запросе.");
                                            loop {
                                                match listener.accept().await {
                                                    Ok((mut stream, _)) => {
                                                        let bundle = wasm_bundle.clone();
                                                        tokio::spawn(async move {
                                                            let mut req_buf = [0u8; 2048];
                                                            let n = stream.read(&mut req_buf).await.unwrap_or(0);
                                                            let req_text = String::from_utf8_lossy(&req_buf[..n]);
                                                            let full_path = req_text
                                                                .lines()
                                                                .next()
                                                                .and_then(|line| line.split_whitespace().nth(1))
                                                                .unwrap_or("/");
                                                            let (path, _) = full_path
                                                                .split_once('?')
                                                                .unwrap_or((full_path, ""));

                                                            if is_reserved_management_path(path) {
                                                                let body = b"Not Found";
                                                                let header = format!(
                                                                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                                                                    body.len()
                                                                );
                                                                let _ = stream.write_all(header.as_bytes()).await;
                                                                let _ = stream.write_all(body).await;
                                                                return;
                                                            }

                                                            let body = match execute_workload_in_sandbox(
                                                                &bundle,
                                                                path,
                                                                mem_limit,
                                                            ) {
                                                                Ok(out) => out,
                                                                Err(error) => format!("Sandbox error: {}", error).into_bytes(),
                                                            };
                                                            let header = format!(
                                                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                                                body.len()
                                                            );
                                                            let _ = stream.write_all(header.as_bytes()).await;
                                                            let _ = stream.write_all(&body).await;
                                                        });
                                                    }
                                                    Err(error) => {
                                                        eprintln!("[GATEWAY] Ошибка accept: {}", error);
                                                        break;
                                                    }
                                                }
                                            }
                                        });
                                    }
                                    Ok(_) => {}
                                    Err(e) => eprintln!("[GATEWAY] Ошибка расшифровки: {}", e),
                                }
                            }
                            HostRpcResponse::Rejected(reason) => {
                                if pending_admission.get(&peer).is_some_and(|(id, _)| id == &request_id) {
                                    pending_admission.remove(&peer);
                                    eprintln!("[TEE] Пир {} отклонил запрос admission: {}", peer, reason);
                                    continue;
                                }
                                if let Some(pending) = pending_host_offer_peers.remove(&request_id) {
                                    emit_host_offer_peer_outcome(
                                        &pending.command_id,
                                        &pending.peer_id,
                                        "rejected",
                                        pending.offer_version,
                                        Some("remote_peer_rejected".to_string()),
                                    );
                                    eprintln!("[ECONOMY] Пир {} отклонил предложение хоста: {}", peer, reason);
                                } else if placement_in_flight.as_ref() == Some(&peer) {
                                    placement_in_flight = None;
                                    placement_excluded_peers.insert(peer);
                                    eprintln!("[PLACEMENT] Хост отклонил deployment: {}; оцениваем следующего кандидата", reason);
                                } else {
                                    eprintln!("[FAILOVER] Реплика отклонила запрос: {}", reason);
                                    if let Some(next_peer) = failover_replicas.pop_front() {
                                        pending_fetch_peers.insert(next_peer);
                                        let _ = swarm.dial(next_peer);
                                    }
                                }
                            }
                            other => println!("[TENANT] Ответ от хоста {}: {:?}", peer, other),
                        },
                    },
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Identify(identify::Event::Received {
                        peer_id,
                        info,
                        ..
                    })) => {
                        for addr in info.listen_addrs {
                            if !is_local_only_addr(&addr) || cfg!(debug_assertions) {
                                swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                            }
                        }

                        if !action_triggered
                            && (action == NodeAction::DemoFindTestApp
                                || action == NodeAction::DemoGatewayProxy)
                        {
                            action_triggered = true;
                            let demo_key = require_demo_workload_key(demo_workload_key.as_ref())?;
                            let rendezvous_key = demo_key.derive_rendezvous_key(b"epoch-1");
                            println!(
                                "[GATEWAY] Ищем в Kademlia DHT живые реплики по слепому тегу {}...",
                                hex::encode(&rendezvous_key[..8])
                            );
                            swarm
                                .behaviour_mut()
                                .kademlia
                                .get_providers(RecordKey::new(&dht_record_key(
                                    &rendezvous_key,
                                    WorkloadNamespace::Demo,
                                )));
                        }
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Kademlia(
                        kad::Event::OutboundQueryProgressed { result, .. },
                    )) => match result {
                        QueryResult::StartProviding(Ok(ok)) => {
                            println!(
                                "[DHT] Успешная публикация слепого тега: {}",
                                hex::encode(&ok.key.as_ref()[..8])
                            );
                        }
                        QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
                            providers,
                            ..
                        })) => {
                            if !providers.is_empty() {
                                println!(
                                    "[GATEWAY -> DHT] НАЙДЕНЫ ЖИВЫЕ РЕПЛИКИ ПРИЛОЖЕНИЯ ({} шт.): {:?}",
                                    providers.len(),
                                    providers
                                );
                                if action == NodeAction::DemoGatewayProxy {
                                    for p in providers {
                                        failover_replicas.push_back(p);
                                    }
                                    if let Some(primary_peer) = failover_replicas.pop_front() {
                                        if swarm.is_connected(&primary_peer) {
                                            let demo_key = require_demo_workload_key(demo_workload_key.as_ref())?;
                                            let dummy = demo_key.seal_for_tenant(b"epoch-1", b"", 0)?;
                                            swarm.behaviour_mut().rpc.send_request(
                                                &primary_peer,
                                                HostRpcRequest::DemoFetchSealed {
                                                    blind_slot_id: dummy.blind_slot_id,
                                                },
                                            );
                                        } else {
                                            pending_fetch_peers.insert(primary_peer);
                                            if let Some(ref b_addr) = parsed_bootstrap {
                                                let mut circuit_dial = b_addr.clone();
                                                circuit_dial.push(Protocol::P2pCircuit);
                                                circuit_dial.push(Protocol::P2p(primary_peer));
                                                println!(
                                                    "[GATEWAY] Прокладываем маршрут к основной реплике: {}",
                                                    circuit_dial
                                                );
                                                let _ = swarm.dial(circuit_dial);
                                            } else {
                                                let _ = swarm.dial(primary_peer);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    },
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Autonat(
                        autonat::Event::StatusChanged { old, new },
                    )) => {
                        println!(
                            "[NAT] Статус доступности узла изменился: {:?} -> {:?}",
                            old, new
                        );
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Dcutr(event)) => {
                        println!("[DCUtR] Событие пробития NAT (Hole Punching): {:?}", event);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod privacy_placement_tests {
    use super::*;
    use crate::workload::PrivacyProfile;

    #[test]
    fn bootstrap_retry_requires_a_configured_remote_peer_id() {
        let local = PeerId::random();
        let other = PeerId::random();
        let now = Instant::now();
        let unpinned: Multiaddr = "/ip4/127.0.0.1/tcp/19001".parse().unwrap();
        assert!(BootstrapRetry::new(&unpinned, local, now).unwrap().is_none());
        let self_addr: Multiaddr = format!("{}/p2p/{}", unpinned, local).parse().unwrap();
        assert!(BootstrapRetry::new(&self_addr, local, now).is_err());
        let remote: Multiaddr = format!("{}/p2p/{}", unpinned, other).parse().unwrap();
        let retry = BootstrapRetry::new(&remote, local, now).unwrap().unwrap();
        assert_eq!(retry.peer, other);
        assert_eq!(retry.address, remote);
    }

    #[test]
    fn bootstrap_retry_is_bounded_and_resets_after_connection_loss() {
        let peer = PeerId::random();
        let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/19001/p2p/{peer}").parse().unwrap();
        let start = Instant::now();
        let mut retry = BootstrapRetry::new(&addr, PeerId::random(), start).unwrap().unwrap();
        let mut now = start;
        for seconds in [2, 4, 8, 16, 32, 60, 60, 60] {
            assert!(retry.take_attempt(now, false).is_some());
            assert!(retry.take_attempt(now, false).is_none());
            assert_eq!(retry.due, now + Duration::from_secs(seconds));
            now = retry.due;
        }
        assert!(retry.take_attempt(now, true).is_none());
        retry.connection_lost(now);
        assert!(retry.take_attempt(now, false).is_none());
        assert!(retry.take_attempt(now + Duration::from_secs(2), false).is_some());
        assert_eq!(retry.delay, Duration::from_secs(4));
    }

    #[test]
    fn only_demo_deploy_commands_initiate_legacy_placement() {
        for action in [
            NodeAction::DemoDeployTestApp,
            NodeAction::DemoDeploySavingPin("demo.pin".into()),
            NodeAction::DemoDeployBotWithDb,
            NodeAction::DemoDeployAiJob,
        ] {
            assert!(action.initiates_demo_placement());
            assert!(action.uses_demo_workload_key());
        }
        for action in [
            NodeAction::ListenOnly,
            NodeAction::HostViaRelay,
            NodeAction::DemoFindTestApp,
            NodeAction::DemoGatewayProxy,
        ] {
            assert!(!action.initiates_demo_placement());
        }
    }

    #[test]
    fn only_explicit_demo_actions_use_the_demo_key_provider() {
        assert!(NodeAction::DemoDeployTestApp.uses_demo_workload_key());
        assert!(NodeAction::DemoDeployBotWithDb.uses_demo_workload_key());
        assert!(NodeAction::DemoDeployAiJob.uses_demo_workload_key());
        assert!(NodeAction::DemoFindTestApp.uses_demo_workload_key());
        assert!(NodeAction::DemoGatewayProxy.uses_demo_workload_key());
        assert!(!NodeAction::ListenOnly.uses_demo_workload_key());
        assert!(!NodeAction::HostViaRelay.uses_demo_workload_key());
    }

    #[test]
    fn a_missing_demo_key_is_an_error_and_never_uses_a_fallback() {
        assert!(require_demo_workload_key(None).is_err());
    }

    #[test]
    fn demo_rpc_namespace_is_rejected_by_production_nodes_and_is_opt_in() {
        assert!(!deployment_allowed(&NodeAction::ListenOnly, WorkloadNamespace::Demo));
        assert!(!deployment_allowed(&NodeAction::HostViaRelay, WorkloadNamespace::Demo));
        assert!(deployment_allowed(&NodeAction::DemoDeployTestApp, WorkloadNamespace::Demo));
        assert!(!deployment_allowed(&NodeAction::DemoDeployTestApp, WorkloadNamespace::Production));
        assert!(deployment_allowed(&NodeAction::ListenOnly, WorkloadNamespace::Production));
    }

    #[test]
    fn legacy_write_paths_fail_closed_for_production_nodes_and_slots() {
        for action in [NodeAction::ListenOnly, NodeAction::HostViaRelay, NodeAction::DemoDeployTestApp] {
            assert!(!legacy_write_allowed(&action, WorkloadNamespace::Production));
        }
        assert!(!legacy_write_allowed(&NodeAction::ListenOnly, WorkloadNamespace::Demo));
        assert!(legacy_write_allowed(&NodeAction::DemoDeployTestApp, WorkloadNamespace::Demo));
    }

    #[test]
    fn demo_dht_records_use_a_domain_separated_keyspace() {
        let workload = workload(PrivacyProfile::Standard);
        let production = workload_dht_record_key(&workload, WorkloadNamespace::Production);
        let demo = workload_dht_record_key(&workload, WorkloadNamespace::Demo);
        assert_eq!(production, workload.rendezvous_key);
        assert_ne!(demo, production);
        assert_eq!(demo.len(), 32);
    }

    fn peer() -> PeerId {
        PeerId::from(Keypair::generate_ed25519().public())
    }

    fn workload(profile: PrivacyProfile) -> SealedWorkload {
        SealedWorkload {
            privacy_profile: profile,
            rendezvous_key: [0; 32],
            blind_slot_id: "test-slot".to_string(),
            capabilities: WorkloadCapabilities::default(),
            replication_factor: 2,
            state_seq: 0,
            nonce: [0; 12],
            ciphertext: Vec::new(),
            state_nonce: None,
            encrypted_state: None,
            memory_limit_mb: 64,
        }
    }

    #[test]
    fn local_control_accepts_versioned_envelopes_and_rejects_unknown_fields() {
        let valid = r#"{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"update_host_offer","payload":{"query":"storage=250"}}"#;
        assert!(parse_local_control_command(valid).is_ok());
        let unknown_field = r#"{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"update_host_offer","payload":{"query":"storage=1"},"extra":true}"#;
        assert!(parse_local_control_command(unknown_field).is_err());
        assert!(parse_local_control_command(r#"{"command":"update_host_offer","payload":{"query":"storage=1"}}"#).is_err());
    }

    #[test]
    fn local_control_command_ids_must_be_uuid_shaped() {
        assert!(valid_control_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!valid_control_id("not-a-uuid"));
        assert!(!valid_control_id("550e8400e29b41d4a716446655440000"));
    }

    #[test]
    fn host_offer_query_rejects_unknown_duplicate_and_invalid_fields() {
        assert!(validate_host_offer_query("storage=10&bw=20").is_ok());
        assert!(validate_host_offer_query("fee_bps=5001").is_err());
        assert!(validate_host_offer_query("storage=10&storage=20").is_err());
        assert!(validate_host_offer_query("unexpected=1").is_err());
        assert!(validate_host_offer_query("storage=abc").is_err());
    }

    fn test_offer(version: u64, now: u64) -> HostOffer {
        HostOffer {
            offer_version: version,
            price_per_mb_storage: 10,
            price_per_mb_bandwidth: 5,
            price_per_mb_ram: 20,
            price_per_mb_vram: 150,
            price_per_gpu_second: 50,
            issued_at_unix: now,
            expires_at_unix: now + 3600,
            workload_capabilities: vec!["wasm".to_string()],
            privacy_capabilities: vec!["standard".to_string()],
        }
    }

    #[test]
    fn host_offer_is_scoped_to_authenticated_publisher_and_does_not_replace_local_offer() {
        let host_a = peer();
        let host_b = peer();
        let mut offers = HashMap::new();
        let host_b_local_offer = test_offer(7, 1_000);
        offers.insert(host_b, host_b_local_offer.clone());
        let accepted = store_host_offer(&mut offers, host_a, test_offer(1, 1_000), 1_000);
        assert_eq!(accepted, Ok(1));
        assert_eq!(offers.get(&host_a), Some(&test_offer(1, 1_000)));
        assert_eq!(offers.get(&host_b), Some(&host_b_local_offer));
    }

    #[test]
    fn host_offer_versions_are_monotonic_idempotent_and_conflict_checked() {
        let publisher = peer();
        let mut offers = HashMap::new();
        assert_eq!(store_host_offer(&mut offers, publisher, test_offer(2, 1_000), 1_000), Ok(2));
        assert_eq!(store_host_offer(&mut offers, publisher, test_offer(2, 1_000), 1_000), Ok(2));
        let mut conflict = test_offer(2, 1_000);
        conflict.price_per_mb_storage += 1;
        assert_eq!(store_host_offer(&mut offers, publisher, conflict, 1_000), Err("conflicting_offer_version"));
        assert_eq!(store_host_offer(&mut offers, publisher, test_offer(1, 1_000), 1_000), Err("stale_offer_version"));
    }

    #[test]
    fn host_offer_store_has_a_hard_entry_limit() {
        let mut offers = HashMap::new();
        for _ in 0..4096 {
            offers.insert(peer(), test_offer(1, 1_000));
        }
        let new_peer = peer();
        assert_eq!(
            store_host_offer(&mut offers, new_peer, test_offer(1, 1_000), 1_000),
            Err("offer_store_full")
        );
        assert!(!offers.contains_key(&new_peer));
    }

    #[test]
    fn expired_host_offers_are_rejected() {
        let publisher = peer();
        let mut offers = HashMap::new();
        let mut expired = test_offer(1, 1_000);
        expired.expires_at_unix = 1_100;
        assert_eq!(store_host_offer(&mut offers, publisher, expired, 1_101), Err("offer_expired_or_invalid_lifetime"));
        assert!(!offers.contains_key(&publisher));
    }
    #[test]
    fn local_control_rejects_oversized_messages() {
        let oversized = format!(
            r#"{{"protocol_version":1,"command_id":"550e8400-e29b-41d4-a716-446655440000","command":"update_host_offer","payload":{{"query":"{}"}}}}"#,
            "x".repeat(4100)
        );
        assert!(parse_local_control_command(&oversized).is_err());
    }

    #[test]
    fn public_gateway_blocks_management_routes() {
        for path in ["/dashboard", "/api/update-policy", "/api/deploy"] {
            assert!(is_reserved_management_path(path), "{path} must stay private");
        }
    }

    #[test]
    fn public_gateway_allows_application_paths() {
        for path in ["/", "/index.html", "/health", "/api/public"] {
            assert!(!is_reserved_management_path(path), "{path} is an application path");
        }
    }

    #[test]
    fn preferred_profile_ranks_attested_peer_before_admitted_fallback() {
        let attested = peer();
        let fallback = peer();
        let admitted = HashSet::from([attested, fallback]);
        let attested_peers = HashSet::from([attested]);

        assert_eq!(
            peer_attestation_priority(
                &workload(PrivacyProfile::Preferred),
                &attested,
                &admitted,
                &attested_peers,
            ),
            0
        );
        assert_eq!(
            peer_attestation_priority(
                &workload(PrivacyProfile::Preferred),
                &fallback,
                &admitted,
                &attested_peers,
            ),
            1
        );
    }

    #[test]
    fn confidential_profile_does_not_rank_unattested_peers_as_fallbacks() {
        let attested = peer();
        let unverified = peer();
        let admitted = HashSet::from([attested, unverified]);
        let attested_peers = HashSet::from([attested]);

        assert_eq!(
            peer_attestation_priority(
                &workload(PrivacyProfile::Confidential),
                &attested,
                &admitted,
                &attested_peers,
            ),
            0
        );
        assert_eq!(
            peer_attestation_priority(
                &workload(PrivacyProfile::Confidential),
                &unverified,
                &admitted,
                &attested_peers,
            ),
            2
        );
    }
}
