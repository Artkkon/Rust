use futures::StreamExt;
use libp2p::{
    identify,
    identity::Keypair,
    kad::{self, store::MemoryStore},
    noise, ping,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, SwarmBuilder,
};
use std::time::Duration;

#[derive(NetworkBehaviour)]
pub struct HostingBehaviour {
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
}

/// Запускает шифрованный P2P-узел libp2p (Noise + Yamux + Kademlia DHT)
pub async fn run_p2p_node(
    keypair: Keypair,
    listen_port: u16,
    bootstrap_addr: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let local_peer_id = PeerId::from(keypair.public());
    println!("Запуск шифрованного P2P-роя (Noise + Yamux + Kademlia)...");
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

            Ok(HostingBehaviour {
                kademlia,
                identify,
                ping,
            })
        })?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();

    let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", listen_port).parse()?;
    swarm.listen_on(listen_addr)?;

    // Если передан адрес стартового узла (bootstrap peer), подключаемся к нему
    if let Some(addr_str) = bootstrap_addr {
        let remote_addr: Multiaddr = addr_str.parse()?;
        println!("Подключаемся к bootstrap-узлу: {}", remote_addr);
        swarm.dial(remote_addr)?;
    }

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                println!("Узел слушает шифрованный P2P-адрес: {}/p2p/{}", address, local_peer_id);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                println!(
                    "[+] Установлен шифрованный канал Noise с пиром {} ({:?})",
                    peer_id,
                    endpoint.get_remote_address()
                );
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                println!(
                    "[ID] Пир {} подтвердил протокол {} (адресов: {})",
                    peer_id,
                    info.protocol_version,
                    info.listen_addrs.len()
                );
                for addr in info.listen_addrs {
                    swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                }
            }
            SwarmEvent::Behaviour(HostingBehaviourEvent::Ping(ping::Event {
                peer,
                result: Ok(rtt),
                ..
            })) => {
                println!("[PING] Задержка до пира {}: {:?}", peer, rtt);
            }
            SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                println!("[-] Соединение с {} закрыто: {:?}", peer_id, cause);
            }
            _ => {}
        }
    }
}