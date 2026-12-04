use crate::dashboard::{
    apply_policy_query, build_workload_from_query, render_dashboard_html, UiLang,
};
use crate::economy::{EconomicPolicy, SignedEconomicPolicy};
use crate::runtime::{build_demo_wasm_app, execute_workload_in_sandbox};
use crate::telemetry::{NodeResources, ServiceReceipt};
use crate::tee;
use crate::tee_provider::{self, AttestationProvider};
use crate::workload::{ExecutionMode, SealedWorkload, WorkloadCapabilities};
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use libp2p::{
    autonat, dcutr, identify,
    identity::Keypair,
    kad::{self, store::MemoryStore, QueryResult, RecordKey},
    multiaddr::Protocol,
    noise, ping, relay,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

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
    BroadcastEconomicPolicy(SignedEconomicPolicy),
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
    PolicyAccepted {
        policy_version: u64,
    },
    Rejected(String),
}

enum InternalCommand {
    BroadcastPolicy(SignedEconomicPolicy),
    DeployWorkload(SealedWorkload),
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

#[derive(Debug, Clone, PartialEq)]
pub enum NodeAction {
    ListenOnly,
    HostViaRelay,
    DeployTestApp,
    DeployBotWithDb,
    DeployAiJob,
    FindTestApp,
    GatewayProxy,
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

fn spawn_background_worker_if_needed(workload: &SealedWorkload) {
    let slot_short = &workload.blind_slot_id[..16];
    match &workload.capabilities.execution_mode {
        ExecutionMode::AlwaysOnWorker => {
            println!(
                "[HOST -> WORKER] Запущен фоновый процесс 24/7 (слот {}..., outbound_net: {}, реплик: {})",
                slot_short, workload.capabilities.allow_outbound_net, workload.replication_factor
            );
        }
        ExecutionMode::ScheduledCron { interval_secs } => {
            println!(
                "[HOST -> CRON] Зарегистрирована периодическая задача каждые {} сек (слот {}...)",
                interval_secs, slot_short
            );
        }
        ExecutionMode::AiInferenceJob { engine } => {
            println!(
                "[HOST -> GPU/AI] Запущен AI-инференс ({}, VRAM: {} МБ, слот {}...)",
                engine, workload.capabilities.required_vram_mb, slot_short
            );
        }
        ExecutionMode::OnDemandHttp => {}
    }
    if workload.capabilities.stateful_db {
        println!(
            "[HOST -> STATEFUL] Подключена реплицируемая зашифрованная БД (слот {}..., state_seq={})",
            slot_short, workload.state_seq
        );
    }
}

pub async fn run_p2p_node(
    signing_key: SigningKey,
    keypair: Keypair,
    listen_port: u16,
    bootstrap_addr: Option<String>,
    action: NodeAction,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());
    let ws_port = listen_port + 1000;

    let mut initial_policy = EconomicPolicy::default();
    if let Ok(fee_env) = std::env::var("PROTOCOL_FEE_BPS") {
        if let Ok(bps) = fee_env.parse::<u16>() {
            let _ = initial_policy.update_rates(
                initial_policy.price_per_mb_storage,
                initial_policy.price_per_mb_bandwidth,
                initial_policy.price_per_mb_ram,
                initial_policy.price_per_mb_vram,
                initial_policy.price_per_gpu_second,
                bps,
            );
        }
    }
    println!(
        "[ECONOMY] Тарифная политика v{}: комиссия владельца {} bps ({:.2}%), казна: {}",
        initial_policy.policy_version,
        initial_policy.protocol_fee_bps,
        (initial_policy.protocol_fee_bps as f64) / 100.0,
        initial_policy.treasury_address
    );
    let policy_state = Arc::new(Mutex::new(initial_policy));
    let signing_key_arc = Arc::new(signing_key);

    println!("Запуск цензуроустойчивого P2P-роя (TCP + WS + Noise + Circuit Relay + Kademlia)...");
    println!("libp2p PeerId: {}", local_peer_id);

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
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

            let rpc = request_response::cbor::Behaviour::new(
                [(StreamProtocol::new("/decentral-host/blind-rpc/1.0.0"), ProtocolSupport::Full)],
                request_response::Config::default(),
            );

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

    let tcp_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?;
    swarm.listen_on(tcp_addr)?;

    let ws_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}/ws", ws_port).parse()?;
    swarm.listen_on(ws_addr)?;

    let parsed_bootstrap: Option<Multiaddr> = match &bootstrap_addr {
        Some(addr_str) => {
            let addr: Multiaddr = addr_str.parse()?;
            println!("Подключаемся к пиру: {}", addr);
            swarm.dial(addr.clone())?;
            Some(addr)
        }
        None => None,
    };

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<InternalCommand>();
    let mut connected_peers: HashSet<PeerId> = HashSet::new();
    let tee_policy = tee::TeePolicy::from_env();
    let challenge_store = tee::AttestationChallengeStore::new();
    let mut admitted_peers: HashSet<PeerId> = HashSet::new();
    let mut attested_peers: HashSet<PeerId> = HashSet::new();
    let mut pending_deployments: HashMap<PeerId, Vec<SealedWorkload>> = HashMap::new();
    let mut action_triggered = false;
    let mut relay_listening = false;
    let mut pending_fetch_peers: HashSet<PeerId> = HashSet::new();
    let mut failover_replicas: VecDeque<PeerId> = VecDeque::new();
    let mut gateway_bound = false;

    loop {
        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    InternalCommand::BroadcastPolicy(signed_pol) => {
                        println!(
                            "[OWNER -> P2P] Рассылаем подписанную политику v{} ({} пирам)...",
                            signed_pol.policy.policy_version,
                            connected_peers.len()
                        );
                        for peer in &connected_peers {
                            swarm.behaviour_mut().rpc.send_request(
                                peer,
                                HostRpcRequest::BroadcastEconomicPolicy(signed_pol.clone()),
                            );
                        }
                    }
                    InternalCommand::DeployWorkload(workload) => {
                        let dht_key = RecordKey::new(&workload.rendezvous_key);
                        let _ = swarm.behaviour_mut().kademlia.start_providing(dht_key);
                        if connected_peers.is_empty() {
                            if workload.privacy_profile.requires_hardware_attestation() {
                                println!(
                                    "[TEE] Конфиденциальный workload {}... не размещён: нет подключённого узла с подтверждённой аппаратной аттестацией.",
                                    &workload.blind_slot_id[..16]
                                );
                            } else {
                                let _ = workload.store_blindly_on_host();
                                println!(
                                    "[TENANT -> LOCAL] Слот {}... зашифрован и сохранён локально.",
                                    &workload.blind_slot_id[..16]
                                );
                            }
                        } else {
                            println!(
                                "[TENANT -> P2P] Отправляем зашифрованный слот {}... ({} пирам)...",
                                &workload.blind_slot_id[..16],
                                connected_peers.len()
                            );
                            let mut candidates: Vec<PeerId> = connected_peers.iter().copied().collect();
                            if workload.privacy_profile.prefers_hardware_attestation() {
                                candidates.sort_by_key(|peer| {
                                    peer_attestation_priority(
                                        &workload,
                                        peer,
                                        &admitted_peers,
                                        &attested_peers,
                                    )
                                });
                            }
                            for peer in candidates
                                .into_iter()
                                .take(workload.replication_factor.max(1) as usize)
                            {
                                if peer_can_host_workload(&workload, &peer, tee_policy, &admitted_peers, &attested_peers) {
                                    swarm.behaviour_mut().rpc.send_request(
                                        &peer,
                                        HostRpcRequest::DeploySealed(workload.clone()),
                                    );
                                } else {
                                    pending_deployments
                                        .entry(peer)
                                        .or_default()
                                        .push(workload.clone());
                                    println!(
                                        "[TEE] Размещение у {} отложено до завершения admission handshake",
                                        peer
                                    );
                                }
                            }
                        }
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        println!("Узел слушает адрес: {}/p2p/{}", address, local_peer_id);
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        connected_peers.insert(peer_id);
                        if tee_policy == tee::TeePolicy::Disabled {
                            admitted_peers.insert(peer_id);
                        }
                        match challenge_store.issue(
                            peer_id.to_string(),
                            Duration::from_secs(20),
                            SystemTime::now(),
                        ) {
                            Ok(challenge) => {
                                swarm.behaviour_mut().rpc.send_request(
                                    &peer_id,
                                    HostRpcRequest::AttestationProbe { challenge },
                                );
                                println!("[TEE] Запрошено подтверждение узла {}", peer_id);
                            }
                            Err(reason) => {
                                eprintln!("[TEE] Не удалось начать admission handshake с {}: {}", peer_id, reason);
                            }
                        }
                        let remote = endpoint.get_remote_address().clone();
                        println!(
                            "[+] Шифрованный канал Noise установлен с {} ({})",
                            peer_id, remote
                        );

                        if action == NodeAction::HostViaRelay && !relay_listening {
                            if let Some(ref b_addr) = parsed_bootstrap {
                                relay_listening = true;
                                let mut circuit_addr = b_addr.clone();
                                if !circuit_addr.iter().any(|p| matches!(p, Protocol::P2p(_))) {
                                    circuit_addr.push(Protocol::P2p(peer_id));
                                }
                                circuit_addr.push(Protocol::P2pCircuit);
                                println!(
                                    "[HOST-NAT] Запрашиваем скрытый ретранслируемый адрес через Relay: {}",
                                    circuit_addr
                                );
                                let _ = swarm.listen_on(circuit_addr);
                            }
                        }

                        if pending_fetch_peers.remove(&peer_id) {
                            let tenant_key = [42u8; 32];
                            let dummy = SealedWorkload::seal_for_tenant(&tenant_key, b"epoch-1", b"", 0)?;
                            println!(
                                "[GATEWAY] Запрашиваем зашифрованный слот у реплики {}...",
                                peer_id
                            );
                            swarm.behaviour_mut().rpc.send_request(
                                &peer_id,
                                HostRpcRequest::FetchSealed {
                                    blind_slot_id: dummy.blind_slot_id,
                                },
                            );
                        }

                        if !action_triggered
                            && matches!(
                                action,
                                NodeAction::DeployTestApp
                                    | NodeAction::DeployBotWithDb
                                    | NodeAction::DeployAiJob
                            )
                        {
                            action_triggered = true;
                            let tenant_key = [42u8; 32];
                            let secret_app_code = build_demo_wasm_app();

                            let sealed = match action {
                                NodeAction::DeployBotWithDb => SealedWorkload::seal_with_capabilities(
                                    &tenant_key,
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
                                NodeAction::DeployAiJob => SealedWorkload::seal_with_capabilities(
                                    &tenant_key,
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
                                _ => SealedWorkload::seal_with_capabilities(
                                    &tenant_key,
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
                            if peer_can_host_workload(&sealed, &peer_id, tee_policy, &admitted_peers, &attested_peers) {
                                swarm
                                    .behaviour_mut()
                                    .rpc
                                    .send_request(&peer_id, HostRpcRequest::DeploySealed(sealed));
                            } else {
                                pending_deployments.entry(peer_id).or_default().push(sealed);
                                println!("[TEE] Запуск workload для {} ожидает admission handshake", peer_id);
                            }
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        connected_peers.remove(&peer_id);
                        admitted_peers.remove(&peer_id);
                        attested_peers.remove(&peer_id);
                        pending_deployments.remove(&peer_id);
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::RelayClient(event)) => {
                        println!("[RELAY-CLIENT] Событие ретрансляции: {:?}", event);
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(event)) => {
                        println!("[RELAY-SERVER] Ретранслятор обслужил запрос: {:?}", event);
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                        request_response::Event::OutboundFailure { peer, error, .. },
                    )) => {
                        eprintln!(
                            "[FAILOVER] Ошибка связи с репликой {} ({:?}). Пробуем следующую реплику...",
                            peer, error
                        );
                        if let Some(next_peer) = failover_replicas.pop_front() {
                            pending_fetch_peers.insert(next_peer);
                            let _ = swarm.dial(next_peer);
                        }
                    }
                    SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                        request_response::Event::Message { peer, message },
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
                            request: HostRpcRequest::BroadcastEconomicPolicy(signed_pol),
                            channel,
                            ..
                        } => {
                            let allowed_owner = std::env::var("ROOT_OWNER_PUBKEY").ok();
                            let owner_matches = match &allowed_owner {
                                Some(expected) => expected.eq_ignore_ascii_case(&signed_pol.owner_pubkey_hex),
                                None => true,
                            };
                            let response = if !owner_matches {
                                HostRpcResponse::Rejected("Ключ не совпадает с ROOT_OWNER_PUBKEY".to_string())
                            } else if signed_pol.verify() {
                                if let Ok(mut pol) = policy_state.lock() {
                                    if signed_pol.policy.policy_version >= pol.policy_version {
                                        *pol = signed_pol.policy.clone();
                                        println!(
                                            "[HOST -> ECONOMY] Принята подписанная тарифная политика v{} от {}",
                                            pol.policy_version,
                                            &signed_pol.owner_pubkey_hex[..16]
                                        );
                                    }
                                }
                                HostRpcResponse::PolicyAccepted {
                                    policy_version: signed_pol.policy.policy_version,
                                }
                            } else {
                                HostRpcResponse::Rejected("Неверная криптографическая подпись владельца".to_string())
                            };
                            let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                        }
                        request_response::Message::Request {
                            request: HostRpcRequest::DeploySealed(workload),
                            channel,
                            ..
                        } => {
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
                                Ok(()) => match workload.store_blindly_on_host() {
                                    Ok(path) => {
                                        let dht_key = RecordKey::new(&workload.rendezvous_key);
                                        let _ = swarm.behaviour_mut().kademlia.start_providing(dht_key);
                                        spawn_background_worker_if_needed(&workload);

                                        let pol_snapshot = policy_state.lock().unwrap().clone();
                                        let receipt = ServiceReceipt::issue(
                                            &signing_key_arc,
                                            &pol_snapshot,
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
                            request:
                                HostRpcRequest::SyncEncryptedState {
                                    blind_slot_id,
                                    new_seq,
                                    new_nonce,
                                    new_encrypted_state,
                                },
                            channel,
                            ..
                        } => {
                            let file_path = format!("vault_slots/{}.sealed", &blind_slot_id[..16]);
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
                                        let _ = workload.store_blindly_on_host();
                                        let pol_snapshot = policy_state.lock().unwrap().clone();
                                        let receipt = ServiceReceipt::issue(
                                            &signing_key_arc,
                                            &pol_snapshot,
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
                            request: HostRpcRequest::FetchSealed { blind_slot_id },
                            channel,
                            ..
                        } => {
                            let file_path = format!("vault_slots/{}.sealed", &blind_slot_id[..16]);
                            let response = match std::fs::read(&file_path)
                                .ok()
                                .and_then(|bytes| serde_json::from_slice::<SealedWorkload>(&bytes).ok())
                            {
                                Some(workload) => {
                                    let pol_snapshot = policy_state.lock().unwrap().clone();
                                    let receipt = ServiceReceipt::issue(
                                        &signing_key_arc,
                                        &pol_snapshot,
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
                        request_response::Message::Response { response, .. } => match response {
                            HostRpcResponse::AttestationProbeResult { challenge, evidence } => {
                                let binding = challenge_store.consume(
                                    &challenge,
                                    &peer.to_string(),
                                    SystemTime::now(),
                                );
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
                                        if let Some(workloads) = pending_deployments.remove(&peer) {
                                            let mut still_pending = Vec::new();
                                            for workload in workloads {
                                                if peer_can_host_workload(
                                                    &workload,
                                                    &peer,
                                                    tee_policy,
                                                    &admitted_peers,
                                                    &attested_peers,
                                                ) {
                                                    swarm.behaviour_mut().rpc.send_request(
                                                        &peer,
                                                        HostRpcRequest::DeploySealed(workload),
                                                    );
                                                } else {
                                                    still_pending.push(workload);
                                                }
                                            }
                                            if !still_pending.is_empty() {
                                                pending_deployments.insert(peer, still_pending);
                                            }
                                        }
                                    }
                                    Err(reason) => {
                                        admitted_peers.remove(&peer);
                                        attested_peers.remove(&peer);
                                        pending_deployments.remove(&peer);
                                        eprintln!("[TEE] Узел {} отклонён политикой {:?}: {}", peer, tee_policy, reason);
                                    }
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
                                let tenant_key = [42u8; 32];
                                if let Ok(Some(db_bytes)) = sealed.unseal_db_state(&tenant_key) {
                                    println!(
                                        "[GATEWAY -> DB] Расшифровано состояние БД (seq={}): {}",
                                        sealed.state_seq,
                                        String::from_utf8_lossy(&db_bytes)
                                    );
                                }

                                let mem_limit = sealed.memory_limit_mb;
                                let pol_for_http = policy_state.clone();
                                let key_for_http = signing_key_arc.clone();
                                let tx_for_http = cmd_tx.clone();
                                match sealed.unseal_with_key(&tenant_key) {
                                    Ok(wasm_bundle) if !gateway_bound => {
                                        gateway_bound = true;
                                        println!(
                                            "[GATEWAY] HTTP-шлюз и личные кабинеты слушают 0.0.0.0:8080 (/dashboard)"
                                        );
                                        tokio::spawn(async move {
                                            if let Ok(listener) =
                                                tokio::net::TcpListener::bind("0.0.0.0:8080").await
                                            {
                                                loop {
                                                    if let Ok((mut stream, _)) = listener.accept().await {
                                                        let bundle = wasm_bundle.clone();
                                                        let pol_ref = pol_for_http.clone();
                                                        let key_ref = key_for_http.clone();
                                                        let tx_ref = tx_for_http.clone();
                                                        tokio::spawn(async move {
                                                            let mut req_buf = [0u8; 2048];
                                                            let n = stream.read(&mut req_buf).await.unwrap_or(0);
                                                            let req_text = String::from_utf8_lossy(&req_buf[..n]);
                                                            let full_path = req_text
                                                                .lines()
                                                                .next()
                                                                .and_then(|line| line.split_whitespace().nth(1))
                                                                .unwrap_or("/");

                                                            let (path, query) = match full_path.split_once('?') {
                                                                Some((p, q)) => (p, q),
                                                                None => (full_path, ""),
                                                            };
                                                            let lang = UiLang::from_query(query);

                                                            if path == "/api/update-policy" {
                                                                if let Some(signed) = apply_policy_query(query, &pol_ref, &key_ref) {
                                                                    let _ = tx_ref.send(InternalCommand::BroadcastPolicy(signed));
                                                                }
                                                                let msg = if lang == UiLang::En {
                                                                    "Policy+signed+and+broadcasted+to+peers"
                                                                } else {
                                                                    "Тарифы+подписаны+и+разосланы+в+сеть"
                                                                };
                                                                let redirect = format!(
                                                                    "HTTP/1.1 302 Found\r\nLocation: /dashboard?lang={}&notice={}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                                                    lang.code(),
                                                                    msg
                                                                );
                                                                let _ = stream.write_all(redirect.as_bytes()).await;
                                                                return;
                                                            }

                                                            if path == "/api/deploy" {
                                                                let msg = match build_workload_from_query(query) {
                                                                    Ok(w) => {
                                                                        let slot_short = w.blind_slot_id[..12].to_string();
                                                                        let _ = tx_ref.send(InternalCommand::DeployWorkload(w));
                                                                        if lang == UiLang::En {
                                                                            format!("Encrypted+slot+{}...+dispatched+to+swarm", slot_short)
                                                                        } else {
                                                                            format!("Зашифрованный+слот+{}...+отправлен+в+рой", slot_short)
                                                                        }
                                                                    }
                                                                    Err(e) => format!("Error:+{}", e.replace(' ', "+")),
                                                                };
                                                                let redirect = format!(
                                                                    "HTTP/1.1 302 Found\r\nLocation: /dashboard?lang={}&notice={}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                                                    lang.code(),
                                                                    msg
                                                                );
                                                                let _ = stream.write_all(redirect.as_bytes()).await;
                                                                return;
                                                            }

                                                            let body = if path == "/dashboard" {
                                                                let notice_text = query
                                                                    .split('&')
                                                                    .find_map(|p| p.strip_prefix("notice="))
                                                                    .map(|s| s.replace('+', " "));
                                                                render_dashboard_html(
                                                                    &pol_ref,
                                                                    lang,
                                                                    notice_text.as_deref(),
                                                                )
                                                                .into_bytes()
                                                            } else {
                                                                match execute_workload_in_sandbox(
                                                                    &bundle,
                                                                    path,
                                                                    mem_limit,
                                                                ) {
                                                                    Ok(out) => out,
                                                                    Err(e) => format!("Sandbox error: {}", e).into_bytes(),
                                                                }
                                                            };

                                                            let header = format!(
                                                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                                                body.len()
                                                            );
                                                            let _ = stream.write_all(header.as_bytes()).await;
                                                            let _ = stream.write_all(&body).await;
                                                        });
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
                                eprintln!("[FAILOVER] Реплика отклонила запрос: {}", reason);
                                if let Some(next_peer) = failover_replicas.pop_front() {
                                    pending_fetch_peers.insert(next_peer);
                                    let _ = swarm.dial(next_peer);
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
                            && (action == NodeAction::FindTestApp || action == NodeAction::GatewayProxy)
                        {
                            action_triggered = true;
                            let tenant_key = [42u8; 32];
                            let rendezvous_key =
                                SealedWorkload::derive_rendezvous_key(&tenant_key, b"epoch-1");
                            println!(
                                "[GATEWAY] Ищем в Kademlia DHT живые реплики по слепому тегу {}...",
                                hex::encode(&rendezvous_key[..8])
                            );
                            swarm
                                .behaviour_mut()
                                .kademlia
                                .get_providers(RecordKey::new(&rendezvous_key));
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
                                if action == NodeAction::GatewayProxy {
                                    for p in providers {
                                        failover_replicas.push_back(p);
                                    }
                                    if let Some(primary_peer) = failover_replicas.pop_front() {
                                        if swarm.is_connected(&primary_peer) {
                                            let tenant_key = [42u8; 32];
                                            let dummy = SealedWorkload::seal_for_tenant(
                                                &tenant_key,
                                                b"epoch-1",
                                                b"",
                                                0,
                                            )?;
                                            swarm.behaviour_mut().rpc.send_request(
                                                &primary_peer,
                                                HostRpcRequest::FetchSealed {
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
