use crate::identity::NodeIdentity;
use crate::peers::PeerInfo;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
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
    pub listen_port: u16,
    pub nonce: u64,
    pub signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum NetMessage {
    Ping,
    Pong,
    GetPeers,
    PeersList(Vec<PeerInfo>),
}

impl HandshakePacket {
    pub fn new(identity: &NodeIdentity, role: NodeRole, listen_port: u16) -> Self {
        let nonce: u64 = rand::thread_rng().gen();
        let payload = format!("v1:{}:{:?}:{}:{}", identity.node_id, role, listen_port, nonce);
        let signature = identity.sign(payload.as_bytes());

        Self {
            protocol_version: 1,
            node_id: identity.node_id.clone(),
            role,
            listen_port,
            nonce,
            signature,
        }
    }

    pub fn verify(&self) -> bool {
        if self.protocol_version != 1 {
            return false;
        }
        let payload = format!(
            "v1:{}:{:?}:{}:{}",
            self.node_id, self.role, self.listen_port, self.nonce
        );
        NodeIdentity::verify_peer(&self.node_id, payload.as_bytes(), &self.signature)
    }
}

/// Выполняет рукопожатие и возвращает проверенный пакет пира + каналы чтения/записи
pub async fn perform_handshake(
    stream: TcpStream,
    identity: &NodeIdentity,
    role: NodeRole,
    listen_port: u16,
) -> Result<
    (HandshakePacket, BufReader<OwnedReadHalf>, OwnedWriteHalf),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    let our_packet = HandshakePacket::new(identity, role, listen_port);
    send_json(&mut writer, &our_packet).await?;

    let mut response_line = String::new();
    let bytes_read = timeout(Duration::from_secs(5), buf_reader.read_line(&mut response_line))
        .await
        .map_err(|_| "Таймаут ожидания рукопожатия")??;

    if bytes_read == 0 {
        return Err("Пир закрыл соединение до завершения рукопожатия".into());
    }

    let peer_packet: HandshakePacket = serde_json::from_str(response_line.trim())?;
    if !peer_packet.verify() {
        return Err("Недействительная криптографическая подпись пира!".into());
    }

    Ok((peer_packet, buf_reader, writer))
}

/// Отправляет любую сериализуемую структуру в виде JSON-строки с символом \n
pub async fn send_json<T: Serialize>(
    writer: &mut OwnedWriteHalf,
    msg: &T,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Читает следующее сетевое сообщение из потока
pub async fn read_message(
    reader: &mut BufReader<OwnedReadHalf>,
) -> Result<Option<NetMessage>, Box<dyn std::error::Error + Send + Sync>> {
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).await?;
    if bytes == 0 {
        return Ok(None);
    }
    let msg: NetMessage = serde_json::from_str(line.trim())?;
    Ok(Some(msg))
}