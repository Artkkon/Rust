mod identity;
mod protocol;

use identity::NodeIdentity;
use protocol::{perform_handshake, NodeRole};
use std::env;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    // Если передан аргумент `connect <адрес>`, запускаем тестового клиента с отдельным ключом
    if args.get(1).map(|s| s.as_str()) == Some("connect") {
        let target_addr = args.get(2).cloned().unwrap_or_else(|| "127.0.0.1:9000".to_string());
        let client_id = Arc::new(NodeIdentity::load_or_generate("client_node.key")?);
        println!("Подключаемся к узлу {} как {}...", target_addr, client_id.node_id);

        let stream = TcpStream::connect(&target_addr).await?;
        match perform_handshake(stream, &client_id, NodeRole::Gateway).await {
            Ok(peer) => println!(
                "УСПЕХ! Рукопожатие подтверждено. Удалённый узел: {} (роль: {:?})",
                peer.node_id, peer.role
            ),
            Err(e) => eprintln!("Ошибка рукопожатия: {}", e),
        }
        return Ok(());
    }

    // Основной режим: узел-арендодатель (Host)
    let identity = Arc::new(NodeIdentity::load_or_generate("node.key")?);
    println!("Инициализация P2P-узла...");
    println!("Node ID (Public Key): {}", identity.node_id);

    let bind_addr = "0.0.0.0:9000";
    let listener = TcpListener::bind(bind_addr).await?;
    println!("Узел слушает входящие соединения на {}", bind_addr);

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        let id_clone = Arc::clone(&identity);

        tokio::spawn(async move {
            match perform_handshake(socket, &id_clone, NodeRole::Host).await {
                Ok(peer) => {
                    println!(
                        "[+] Авторизован пир {} | ID: {} | Роль: {:?}",
                        peer_addr, peer.node_id, peer.role
                    );
                }
                Err(e) => {
                    println!("[-] Отклонено подключение от {}: {}", peer_addr, e);
                }
            }
        });
    }
}