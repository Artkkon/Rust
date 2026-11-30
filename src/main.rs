mod dashboard;
mod economy;
mod identity;
mod p2p;
mod peers;
mod protocol;
mod runtime;
mod telemetry;
mod workload;

use identity::NodeIdentity;
use libp2p::identity::Keypair;
use peers::PeerTable;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();

    if args.get(1).map(|s| s.as_str()) == Some("p2p") {
        let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(9000);
        let bootstrap = args.get(3).cloned();
        let action = match args.get(4).map(|s| s.as_str()) {
            Some("host-relay") => p2p::NodeAction::HostViaRelay,
            Some("deploy") => p2p::NodeAction::DeployTestApp,
            Some("deploy-bot") => p2p::NodeAction::DeployBotWithDb,
            Some("deploy-ai") => p2p::NodeAction::DeployAiJob,
            Some("find") => p2p::NodeAction::FindTestApp,
            Some("gateway") => p2p::NodeAction::GatewayProxy,
            _ => p2p::NodeAction::ListenOnly,
        };
        let key_file = format!("node_{}.key", port);

        let identity = NodeIdentity::load_or_generate(&key_file)?;
        let keypair: Keypair = identity.to_libp2p_keypair()?;
        let hw = telemetry::NodeResources::collect();
        let gpu_label = hw
            .gpu
            .as_ref()
            .map(|g| format!("{} ({}/{} МБ VRAM)", g.model, g.available_vram_mb, g.total_vram_mb))
            .unwrap_or_else(|| "нет".to_string());
        println!(
            "[TELEMETRY] Ресурсы узла: CPU {} ядер | RAM {}/{} МБ | Диск {} МБ | GPU: {}",
            hw.cpu_cores, hw.available_ram_mb, hw.total_ram_mb, hw.available_disk_mb, gpu_label
        );
        return p2p::run_p2p_node(identity.signing_key, keypair, port, bootstrap, action).await;
    }

    let mut peer_table = PeerTable::new();

    if args.get(1).map(|s| s.as_str()) == Some("connect") {
        let target_addr = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1:9000".to_string());

        let identity = NodeIdentity::load_or_generate("client_node.key")?;
        println!(
            "Инициализирован клиентский узел. NodeID: {}",
            identity.node_id_hex()
        );
        println!("Подключаемся к пиру {}...", target_addr);

        let mut stream = TcpStream::connect(&target_addr)?;
        let hello = protocol::create_signed_hello(&identity, 0);
        let payload = serde_json::to_vec(&hello)?;
        stream.write_all(&payload)?;

        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf)?;
        let reply: protocol::WireMessage = serde_json::from_slice(&buf[..n])?;

        match protocol::verify_wire_message(&reply) {
            Ok(()) => {
                println!(
                    "[OK] Криптографическая подпись пира подтверждена! Удалённый NodeID: {}",
                    reply.sender_node_id
                );
                peer_table.upsert(&reply.sender_node_id, &target_addr);
                println!("Активных пиров в таблице: {}", peer_table.active_count());
            }
            Err(e) => eprintln!("[ОШИБКА БЕЗОПАСНОСТИ] {}", e),
        }
        return Ok(());
    }

    let listen_port = args.get(1).cloned().unwrap_or_else(|| "9000".to_string());
    let bind_addr = format!("0.0.0.0:{}", listen_port);
    let identity = NodeIdentity::load_or_generate("node.key")?;

    println!("Узел децентрализованного хостинга запущен.");
    println!("NodeID (публичный ключ): {}", identity.node_id_hex());
    println!("Слушаем входящие P2P-подключения на {}...", bind_addr);

    let listener = TcpListener::bind(&bind_addr)?;

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let peer_addr = stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "unknown".to_string());

                let mut buf = [0u8; 4096];
                if let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        continue;
                    }
                    if let Ok(msg) = serde_json::from_slice::<protocol::WireMessage>(&buf[..n]) {
                        match protocol::verify_wire_message(&msg) {
                            Ok(()) => {
                                println!(
                                    "[+] Входящее рукопожатие от {} (NodeID: {})",
                                    peer_addr, msg.sender_node_id
                                );
                                peer_table.upsert(&msg.sender_node_id, &peer_addr);
                                let reply = protocol::create_signed_hello(
                                    &identity,
                                    listen_port.parse().unwrap_or(9000),
                                );
                                if let Ok(reply_bytes) = serde_json::to_vec(&reply) {
                                    let _ = stream.write_all(&reply_bytes);
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[!] Отклонено сообщение от {} (неверная подпись): {}",
                                    peer_addr, e
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => eprintln!("Ошибка входящего соединения: {}", e),
        }
    }

    Ok(())
}