use crate::runtime::{build_demo_wasm_app, execute_workload_in_sandbox};
use crate::telemetry::{NodeResources, ServiceReceipt};
use crate::workload::SealedWorkload;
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
use std::collections::HashSet;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcRequest {
    DeploySealed(SealedWorkload),
    FetchSealed { blind_slot_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcResponse {
    Deployed {
        blind_slot_id: String,
        stored_bytes: usize,
        receipt: ServiceReceipt,
    },
    WorkloadData {
        workload: SealedWorkload,
        receipt: ServiceReceipt,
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

#[derive(Debug, Clone, PartialEq)]
pub enum NodeAction {
    ListenOnly,
    HostViaRelay,
    DeployTestApp,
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

pub async fn run_p2p_node(
    signing_key: SigningKey,
    keypair: Keypair,
    listen_port: u16,
    bootstrap_addr: Option<String>,
    action: NodeAction,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());
    let ws_port = listen_port + 1000;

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

    let mut action_triggered = false;
    let mut relay_listening = false;
    let mut pending_fetch_peers: HashSet<PeerId> = HashSet::new();

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                println!("Узел слушает адрес: {}/p2p/{}", address, local_peer_id);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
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
                        "[GATEWAY] Запрашиваем зашифрованный слот у {} по защищённому маршруту...",
                        peer_id
                    );
                    swarm.behaviour_mut().rpc.send_request(
                        &peer_id,
                        HostRpcRequest::FetchSealed {
                            blind_slot_id: dummy.blind_slot_id,
                        },
                    );
                }

                if !action_triggered && action == NodeAction::DeployTestApp {
                    action_triggered = true;
                    let tenant_key = [42u8; 32];
                    let secret_app_code = build_demo_wasm_app();

                    let sealed = SealedWorkload::seal_for_tenant(
                        &tenant_key,
                        b"epoch-1",
                        &secret_app_code,
                        256,
                    )?;

                    println!(
                        "[TENANT] Зашифрован Wasm-контейнер ({} байт). Слепой ID: {}...",
                        sealed.ciphertext.len(),
                        &sealed.blind_slot_id[..16]
                    );
                    swarm
                        .behaviour_mut()
                        .rpc
                        .send_request(&peer_id, HostRpcRequest::DeploySealed(sealed));
                }
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::RelayClient(event)) => {
                println!("[RELAY-CLIENT] Событие ретрансляции: {:?}", event);
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::RelayServer(event)) => {
                println!("[RELAY-SERVER] Ретранслятор обслужил запрос: {:?}", event);
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                request_response::Event::Message { peer, message },
            )) => match message {
                request_response::Message::Request {
                    request: HostRpcRequest::DeploySealed(workload),
                    channel,
                    ..
                } => {
                    println!(
                        "[HOST] Получен зашифрованный слот {}... ({} байт, запрос RAM: {} МБ). Расшифровка невозможна.",
                        &workload.blind_slot_id[..16],
                        workload.ciphertext.len(),
                        workload.memory_limit_mb,
                    );

                    let hw = NodeResources::collect();
                    let response = match hw
                        .can_host_workload(workload.memory_limit_mb, workload.ciphertext.len())
                    {
                        Err(reason) => {
                            println!("[HOST -> TELEMETRY] Слот отклонён: {}", reason);
                            HostRpcResponse::Rejected(reason)
                        }
                        Ok(()) => match workload.store_blindly_on_host() {
                            Ok(path) => {
                                let dht_key = RecordKey::new(&workload.rendezvous_key);
                                let _ = swarm.behaviour_mut().kademlia.start_providing(dht_key);
                                let receipt = ServiceReceipt::issue(
                                    &signing_key,
                                    &workload.blind_slot_id,
                                    "STORE",
                                    workload.ciphertext.len(),
                                );
                                let _ = receipt.append_to_ledger();
                                println!(
                                    "[HOST] Ресурсы подтверждены (свободно {} МБ RAM). Блоб сохранён ({}), квитанция: {}...",
                                    hw.available_ram_mb, path, &receipt.signature_hex[..16]
                                );
                                HostRpcResponse::Deployed {
                                    blind_slot_id: workload.blind_slot_id,
                                    stored_bytes: workload.ciphertext.len(),
                                    receipt,
                                }
                            }
                            Err(e) => HostRpcResponse::Rejected(e.to_string()),
                        },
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
                            let receipt = ServiceReceipt::issue(
                                &signing_key,
                                &blind_slot_id,
                                "SERVE",
                                workload.ciphertext.len(),
                            );
                            let _ = receipt.append_to_ledger();
                            println!(
                                "[HOST] Отдан зашифрованный слот {}..., квитанция: {}...",
                                &blind_slot_id[..16], &receipt.signature_hex[..16]
                            );
                            HostRpcResponse::WorkloadData { workload, receipt }
                        }
                        None => HostRpcResponse::Rejected("Слот не найден на этом узле".to_string()),
                    };

                    let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                }
                request_response::Message::Response { response, .. } => match response {
                    HostRpcResponse::WorkloadData {
                        workload: sealed,
                        receipt,
                    } => {
                        println!(
                            "[GATEWAY -> BILLING] Получена подписанная квитанция хоста ({} байт, sig: {}...)",
                            receipt.bytes_processed, &receipt.signature_hex[..16]
                        );
                        let tenant_key = [42u8; 32];
                        let mem_limit = sealed.memory_limit_mb;
                        match sealed.unseal_with_key(&tenant_key) {
                            Ok(wasm_bundle) => {
                                println!(
                                    "[GATEWAY] Wasm-бандл расшифрован в RAM ({} байт)! HTTP-шлюз слушает 0.0.0.0:8080",
                                    wasm_bundle.len()
                                );
                                tokio::spawn(async move {
                                    if let Ok(listener) =
                                        tokio::net::TcpListener::bind("0.0.0.0:8080").await
                                    {
                                        loop {
                                            if let Ok((mut stream, _)) = listener.accept().await {
                                                let bundle = wasm_bundle.clone();
                                                tokio::spawn(async move {
                                                    let mut req_buf = [0u8; 1024];
                                                    let n = stream.read(&mut req_buf).await.unwrap_or(0);
                                                    let req_text = String::from_utf8_lossy(&req_buf[..n]);
                                                    let path = req_text
                                                        .lines()
                                                        .next()
                                                        .and_then(|line| line.split_whitespace().nth(1))
                                                        .unwrap_or("/");

                                                    let body = match execute_workload_in_sandbox(
                                                        &bundle,
                                                        path,
                                                        mem_limit,
                                                    ) {
                                                        Ok(out) => out,
                                                        Err(e) => format!("Sandbox error: {}", e).into_bytes(),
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
                            Err(e) => eprintln!("[GATEWAY] Ошибка расшифровки: {}", e),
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
                            "[GATEWAY -> DHT] НАЙДЕНЫ ЖИВЫЕ ХОСТЫ С РЕПЛИКОЙ ПРИЛОЖЕНИЯ: {:?}",
                            providers
                        );
                        if action == NodeAction::GatewayProxy {
                            for provider_peer in providers {
                                if swarm.is_connected(&provider_peer) {
                                    let tenant_key = [42u8; 32];
                                    let dummy = SealedWorkload::seal_for_tenant(
                                        &tenant_key,
                                        b"epoch-1",
                                        b"",
                                        0,
                                    )?;
                                    swarm.behaviour_mut().rpc.send_request(
                                        &provider_peer,
                                        HostRpcRequest::FetchSealed {
                                            blind_slot_id: dummy.blind_slot_id,
                                        },
                                    );
                                } else {
                                    pending_fetch_peers.insert(provider_peer);
                                    if let Some(ref b_addr) = parsed_bootstrap {
                                        let mut circuit_dial = b_addr.clone();
                                        circuit_dial.push(Protocol::P2pCircuit);
                                        circuit_dial.push(Protocol::P2p(provider_peer));
                                        println!(
                                            "[GATEWAY] Прокладываем маршрут через ретранслятор: {}",
                                            circuit_dial
                                        );
                                        let _ = swarm.dial(circuit_dial);
                                    } else {
                                        let _ = swarm.dial(provider_peer);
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