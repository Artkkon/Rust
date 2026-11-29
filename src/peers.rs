use crate::protocol::NodeRole;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub addr: String,
    pub role: NodeRole,
    pub last_seen: u64,
}

#[derive(Clone, Default)]
pub struct PeerTable {
    peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
}

impl PeerTable {
    pub fn new() -> Self {
        Self {
            peers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Добавляет или обновляет информацию о живом пире
    pub async fn upsert(&self, node_id: String, addr: String, role: NodeRole) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut map = self.peers.write().await;
        map.insert(
            node_id.clone(),
            PeerInfo {
                node_id,
                addr,
                role,
                last_seen: now,
            },
        );
    }

    /// Возвращает список всех известных пиров (кроме запрашивающего)
    pub async fn get_all_except(&self, exclude_node_id: &str) -> Vec<PeerInfo> {
        let map = self.peers.read().await;
        map.values()
            .filter(|p| p.node_id != exclude_node_id)
            .cloned()
            .collect()
    }

    /// Возвращает текущее количество активных узлов в таблице
    pub async fn count(&self) -> usize {
        self.peers.read().await.len()
    }
}