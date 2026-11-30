use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ExecutionMode {
    OnDemandHttp,
    AlwaysOnWorker,
    ScheduledCron { interval_secs: u64 },
    AiInferenceJob { engine: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadCapabilities {
    pub execution_mode: ExecutionMode,
    pub allow_inbound_http: bool,
    pub allow_outbound_net: bool,
    pub stateful_db: bool,
    pub required_vram_mb: u32,
}

impl Default for WorkloadCapabilities {
    fn default() -> Self {
        Self {
            execution_mode: ExecutionMode::OnDemandHttp,
            allow_inbound_http: true,
            allow_outbound_net: false,
            stateful_db: false,
            required_vram_mb: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedWorkload {
    pub rendezvous_key: [u8; 32],
    pub blind_slot_id: String,
    pub capabilities: WorkloadCapabilities,
    pub replication_factor: u8,
    pub state_seq: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub state_nonce: Option<[u8; 12]>,
    pub encrypted_state: Option<Vec<u8>>,
    pub memory_limit_mb: u32,
}

impl SealedWorkload {
    pub fn derive_rendezvous_key(tenant_master_key: &[u8; 32], epoch_salt: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(tenant_master_key);
        hasher.update(b"decentral-host:blind-dht-rendezvous:v1:");
        hasher.update(epoch_salt);
        *hasher.finalize().as_bytes()
    }

    pub fn seal_for_tenant(
        tenant_master_key: &[u8; 32],
        epoch_salt: &[u8],
        plaintext_payload: &[u8],
        memory_limit_mb: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::seal_with_capabilities(
            tenant_master_key,
            epoch_salt,
            WorkloadCapabilities::default(),
            2,
            plaintext_payload,
            None,
            memory_limit_mb,
        )
    }

    pub fn seal_with_capabilities(
        tenant_master_key: &[u8; 32],
        epoch_salt: &[u8],
        capabilities: WorkloadCapabilities,
        replication_factor: u8,
        plaintext_payload: &[u8],
        initial_db_state: Option<&[u8]>,
        memory_limit_mb: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_master_key.into());

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext_payload)
            .map_err(|e| format!("Ошибка шифрования контейнера: {:?}", e))?;

        let (state_nonce, encrypted_state) = match initial_db_state {
            Some(db_bytes) => {
                let mut s_nonce = [0u8; 12];
                OsRng.fill_bytes(&mut s_nonce);
                let enc_db = cipher
                    .encrypt(Nonce::from_slice(&s_nonce), db_bytes)
                    .map_err(|e| format!("Ошибка шифрования БД: {:?}", e))?;
                (Some(s_nonce), Some(enc_db))
            }
            None => (None, None),
        };

        let rendezvous_key = Self::derive_rendezvous_key(tenant_master_key, epoch_salt);
        let blind_slot_id = hex::encode(blake3::hash(&rendezvous_key).as_bytes());

        Ok(Self {
            rendezvous_key,
            blind_slot_id,
            capabilities,
            replication_factor: replication_factor.max(1),
            state_seq: if encrypted_state.is_some() { 1 } else { 0 },
            nonce: nonce_bytes,
            ciphertext,
            state_nonce,
            encrypted_state,
            memory_limit_mb,
        })
    }

    pub fn unseal_with_key(
        &self,
        tenant_master_key: &[u8; 32],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_master_key.into());
        let nonce = Nonce::from_slice(&self.nonce);
        cipher
            .decrypt(nonce, self.ciphertext.as_ref())
            .map_err(|e| format!("Ошибка расшифровки контейнера: {:?}", e).into())
    }

    pub fn unseal_db_state(
        &self,
        tenant_master_key: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        match (&self.state_nonce, &self.encrypted_state) {
            (Some(s_nonce), Some(enc_db)) => {
                let cipher = ChaCha20Poly1305::new(tenant_master_key.into());
                let plain = cipher
                    .decrypt(Nonce::from_slice(s_nonce), enc_db.as_ref())
                    .map_err(|e| format!("Ошибка расшифровки БД: {:?}", e))?;
                Ok(Some(plain))
            }
            _ => Ok(None),
        }
    }

    pub fn apply_replicated_state_update(
        &mut self,
        new_seq: u64,
        new_nonce: [u8; 12],
        new_encrypted_state: Vec<u8>,
    ) -> bool {
        if new_seq > self.state_seq {
            self.state_seq = new_seq;
            self.state_nonce = Some(new_nonce);
            self.encrypted_state = Some(new_encrypted_state);
            true
        } else {
            false
        }
    }

    pub fn store_blindly_on_host(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let dir = Path::new("vault_slots");
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
        let file_path = format!("vault_slots/{}.sealed", &self.blind_slot_id[..16]);
        let serialized = serde_json::to_vec(self)?;
        fs::write(&file_path, serialized)?;
        Ok(file_path)
    }
}