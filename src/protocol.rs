use crate::identity::NodeIdentity;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum NodeRole {
    Host,    // Арендодатель мощностей
    Gateway, // Входной узел для трафика
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HandshakePacket {
    pub protocol_version: u8,
    pub node_id: String,
    pub role: NodeRole,
    pub nonce: u64,
    pub signature: String,
}

impl HandshakePacket {
    /// Формирует и подписывает приветственный пакет от имени нашего узла
    pub fn new(identity: &NodeIdentity, role: NodeRole) -> Self {
        let nonce: u64 = rand::thread_rng().gen();
        let payload = format!("v1:{}:{:?}:{}", identity.node_id, role, nonce);
        let signature = identity.sign(payload.as_bytes());

        Self {
            protocol_version: 1,
            node_id: identity.node_id.clone(),
            role,
            nonce,
            signature,
        }
    }

    /// Проверяет подлинность входящего пакета от удалённого пира
    pub fn verify(&self) -> bool {
        if self.protocol_version != 1 {
            return false;
        }
        let payload = format!("v1:{}:{:?}:{}", self.node_id, self.role, self.nonce);
        NodeIdentity::verify_peer(&self.node_id, payload.as_bytes(), &self.signature)
    }
}

/// Выполняет двусторонний обмен и проверку рукопожатий по TCP-потоку
pub async fn perform_handshake(
    stream: TcpStream,
    identity: &NodeIdentity,
    role: NodeRole,
) -> Result<HandshakePacket, Box<dyn std::error::Error + Send + Sync>> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    // 1. Отправляем свой подписанный пакет (разделитель пакетов — символ новой строки \n)
    let our_packet = HandshakePacket::new(identity, role);
    let mut json_line = serde_json::to_string(&our_packet)?;
    json_line.push('\n');
    writer.write_all(json_line.as_bytes()).await?;
    writer.flush().await?;

    // 2. Ждём ответный пакет от пира с таймаутом 5 секунд (отсекаем висящие сканеры портов)
    let mut response_line = String::new();
    let bytes_read = timeout(Duration::from_secs(5), buf_reader.read_line(&mut response_line))
        .await
        .map_err(|_| "Таймаут ожидания рукопожатия")??;

    if bytes_read == 0 {
        return Err("Пир закрыл соединение до завершения рукопожатия".into());
    }

    // 3. Парсим JSON и проверяем криптографическую подпись
    let peer_packet: HandshakePacket = serde_json::from_str(response_line.trim())?;
    if !peer_packet.verify() {
        return Err("Недействительная криптографическая подпись пира!".into());
    }

    Ok(peer_packet)
}