use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Генерируем криптографическую пару ключей узла (идентификация арендодателя в сети)
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();
    let node_id = hex::encode(verifying_key.as_bytes());

    println!("Инициализация P2P-узла...");
    println!("Node ID (Public Key): {}", node_id);

    // 2. Поднимаем локальный TCP-сокет для входящих P2P-соединений
    let bind_addr = "0.0.0.0:9000";
    let listener = TcpListener::bind(bind_addr).await?;
    println!("Узел слушает входящие соединения на {}", bind_addr);

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        println!("Новое входящее подключение от пира: {}", peer_addr);

        tokio::spawn(async move {
            // Здесь будет рукопожатие (handshake), шифрование и обмен метаданными
            drop(socket);
        });
    }
}