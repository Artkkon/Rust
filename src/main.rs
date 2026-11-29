mod identity;
mod peers;
mod protocol;

use identity::NodeIdentity;
use peers::PeerTable;
use protocol::{perform_handshake, read_message, send_json, NetMessage, NodeRole};
use std::env;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();
    let peer_table = PeerTable::new();

    // Клиентский режим: подключение, рукопожатие, Ping и запрос списка известных пиров
    if args.get(1).map(|s| s.as_str()) == Some("connect") {
        let target_addr = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "127.0.0.1:9000".to_string());
        let client_id = Arc::new(NodeIdentity::load_or_generate("client_node.key")?);
        println!("Подключаемся к узлу {} как {}...", target_addr, client_id.node_id);

        let stream = TcpStream::connect(&target_addr).await?;
        match perform_handshake(stream, &client_id, NodeRole::Gateway, 0).await {
            Ok((peer, mut reader, mut writer)) => {
                println!(
                    "УСПЕХ! Удалённый узел: {} (роль: {:?}, порт: {})",
                    peer.node_id, peer.role, peer.listen_port
                );

                // Проверяем Ping -> Pong
                send_json(&mut writer, &NetMessage::Ping).await?;
                if let Ok(Some(reply)) = read_message(&mut reader).await {
                    println!("Ответ на Ping: {:?}", reply);
                }

                // Запрашиваем список других известных узлов в сети
                send_json(&mut writer, &NetMessage::GetPeers).await?;
                if let Ok(Some(NetMessage::PeersList(peers))) = read_message(&mut reader).await {
                    println!("Получено пиров от узла: {} шт. -> {:?}", peers.len(), peers);
                }
            }
            Err(e) => eprintln!("Ошибка рукопожатия: {}", e),
        }
        return Ok(());
    }

    // Основной режим: узел-арендодатель (Host)
    let listen_port: u16 = 9000;
    let identity = Arc::new(NodeIdentity::load_or_generate("node.key")?);
    println!("Инициализация P2P-узла...");
    println!("Node ID (Public Key): {}", identity.node_id);

    let bind_addr = format!("0.0.0.0:{}", listen_port);
    let listener = TcpListener::bind(&bind_addr).await?;
    println!("Узел слушает входящие соединения на {}", bind_addr);

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        let id_clone = Arc::clone(&identity);
        let table_clone = peer_table.clone();

        tokio::spawn(async move {
            match perform_handshake(socket, &id_clone, NodeRole::Host, listen_port).await {
                Ok((peer, mut reader, mut writer)) => {
                    let advertised_addr = format!("{}:{}", peer_addr.ip(), peer.listen_port);
                    table_clone
                        .upsert(peer.node_id.clone(), advertised_addr.clone(), peer.role.clone())
                        .await;

                    println!(
                        "[+] Авторизован пир {} ({}) | Всего в таблице: {}",
                        peer.node_id,
                        advertised_addr,
                        table_clone.count().await
                    );

                    // Основной цикл обработки сообщений от подключённого пира
                    while let Ok(Some(msg)) = read_message(&mut reader).await {
                        match msg {
                            NetMessage::Ping => {
                                let _ = send_json(&mut writer, &NetMessage::Pong).await;
                            }
                            NetMessage::GetPeers => {
                                let known = table_clone.get_all_except(&peer.node_id).await;
                                let _ = send_json(&mut writer, &NetMessage::PeersList(known)).await;
                            }
                            _ => {}
                        }
                    }
                    println!("[*] Пир {} отключился", peer.node_id);
                }
                Err(e) => {
                    println!("[-] Отклонено подключение от {}: {}", peer_addr, e);
                }
            }
        });
    }
}