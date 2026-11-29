use crate::workload::SealedWorkload;
use futures::StreamExt;
use libp2p::{
    identify,
    identity::Keypair,
    kad::{self, store::MemoryStore},
    noise, ping,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcRequest {
    DeploySealed(SealedWorkload),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRpcResponse {
    Deployed {
        blind_slot_id: String,
        stored_bytes: usize,
    },
    Rejected(String),
}

#[derive(NetworkBehaviour)]
pub struct HostingBehaviour {
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub rpc: request_response::cbor::Behaviour<HostRpcRequest, HostRpcResponse>,
}

/// Запускает P2P-узел. Если передан `test_deploy == true` вместе с адресом пира,
/// узел зашифрует тестовый контейнер ключом арендатора и отправит его хосту вслепую.
pub async fn run_p2p_node(
    keypair: Keypair,
    listen_port: u16,
    bootstrap_addr: Option<String>,
    test_deploy: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());
    println!("Запуск шифрованного P2P-роя (Noise + Yamux + Kademlia + Blind RPC)...");
    println!("libp2p PeerId: {}", local_peer_id);

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_behaviour(|key| {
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

            Ok(HostingBehaviour {
                kademlia,
                identify,
                ping,
                rpc,
            })
        })?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();

    let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?;
    swarm.listen_on(listen_addr)?;

    if let Some(addr_str) = bootstrap_addr {
        let remote_addr: Multiaddr = addr_str.parse()?;
        println!("Подключаемся к пиру: {}", remote_addr);
        swarm.dial(remote_addr)?;
    }

    let mut deployed_sent = false;

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                println!("Узел слушает P2P-адрес: {}/p2p/{}", address, local_peer_id);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                println!(
                    "[+] Шифрованный канал Noise установлен с {} ({:?})",
                    peer_id,
                    endpoint.get_remote_address()
                );

                // Если запущен тест деплоя от имени арендатора — шифруем и отправляем контейнер
                if test_deploy && !deployed_sent {
                    deployed_sent = true;
                    // Ключ есть ТОЛЬКО у арендатора, хост его никогда не получит
                    let tenant_key = [42u8; 32];
                    let secret_app_code = b"<html><body><h1>Secret Tenant App v1</h1></body></html>";

                    let sealed = SealedWorkload::seal_for_tenant(
                        &tenant_key,
                        b"epoch-1",
                        secret_app_code,
                        256,
                    )?;

                    println!(
                        "[TENANT] Зашифрован контейнер ({} байт). Слепой ID слота: {}...",
                        sealed.ciphertext.len(),
                        &sealed.blind_slot_id[..16]
                    );
                    swarm
                        .behaviour_mut()
                        .rpc
                        .send_request(&peer_id, HostRpcRequest::DeploySealed(sealed));
                }
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::Rpc(
                request_response::Event::Message { peer, message },
            )) => match message {
                // Сторона АРЕНДОДАТЕЛЯ: получает зашифрованный блоб и сохраняет вслепую
                request_response::Message::Request {
                    request: HostRpcRequest::DeploySealed(workload),
                    channel,
                    ..
                } => {
                    println!(
                        "[HOST] Получен зашифрованный слот {}... ({} байт, лимит RAM: {} MB). Расшифровка невозможна.",
                        &workload.blind_slot_id[..16],
                        workload.ciphertext.len(),
                        workload.memory_limit_mb
                    );

                    let response = match workload.store_blindly_on_host() {
                        Ok(path) => {
                            println!("[HOST] Зашифрованный блоб сохранён вслепую: {}", path);
                            HostRpcResponse::Deployed {
                                blind_slot_id: workload.blind_slot_id,
                                stored_bytes: workload.ciphertext.len(),
                            }
                        }
                        Err(e) => HostRpcResponse::Rejected(e.to_string()),
                    };

                    let _ = swarm.behaviour_mut().rpc.send_response(channel, response);
                }
                // Сторона АРЕНДАТОРА: получает подтверждение от хоста
                request_response::Message::Response { response, .. } => {
                    println!("[TENANT] Ответ от хоста {}: {:?}", peer, response);
                }
            },
            SwarmEvent::Behaviour(HostingBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                for addr in info.listen_addrs {
                    swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                }
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::Ping(ping::Event {
                peer,
                result: Ok(rtt),
                ..
            })) => {
                println!("[PING] Задержка до {}: {:?}", peer, rtt);
            }
            _ => {}
        }
    }
}