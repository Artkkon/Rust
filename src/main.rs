mod identity;

use identity::NodeIdentity;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Загружаем постоянный криптографический профиль узла
    let identity = NodeIdentity::load_or_generate("node.key")?;

    println!("Инициализация P2P-узла...");
    println!("Node ID (Public Key): {}", identity.node_id);

    // 2. Поднимаем локальный TCP-сокет для входящих P2P-соединений
    let bind_addr = "0.0.0.0:9000";
    let listener = TcpListener::bind(bind_addr).await?;
    println!("Узел слушает входящие соединения на {}", bind_addr);

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        println!("Новое входящее подключение от пира: {}", peer_addr);

        tokio::spawn(async move {
            drop(socket);
        });
    }
}