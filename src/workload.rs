use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Зашифрованный пакет приложения, который получает узел-арендодатель.
/// Хост видит только слепой ID слота, слепой ключ DHT и непрозрачный шифротекст.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedWorkload {
    pub blind_slot_id: String,    // Локальный слепой ID слота
    pub rendezvous_key: Vec<u8>,  // 32-байтный слепой ключ для публикации в Kademlia DHT
    pub memory_limit_mb: u32,     // Запрашиваемая RAM
    pub nonce: [u8; 12],          // Одноразовый вектор инициализации
    pub ciphertext: Vec<u8>,      // Зашифрованный бандл приложения
}

impl SealedWorkload {
    /// Вычисляет слепой ключ для поиска реплик в Kademlia DHT.
    /// По этому ключу невозможно восстановить ни имя сайта, ни ключ арендатора.
    pub fn derive_rendezvous_key(tenant_secret_key: &[u8; 32], app_salt: &[u8]) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"decentral-host:rendezvous:v1:");
        hasher.update(tenant_secret_key);
        hasher.update(app_salt);
        hasher.finalize().as_bytes().to_vec()
    }

    /// Выполняется на стороне АРЕНДАТОРА: шифрует код приложения перед отправкой в сеть
    pub fn seal_for_tenant(
        tenant_secret_key: &[u8; 32],
        app_salt: &[u8],
        plaintext_bundle: &[u8],
        memory_limit_mb: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_secret_key.into());

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext_bundle)
            .map_err(|e| format!("Ошибка шифрования бандла: {:?}", e))?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(tenant_secret_key);
        hasher.update(app_salt);
        let blind_slot_id = hasher.finalize().to_hex().to_string();

        let rendezvous_key = Self::derive_rendezvous_key(tenant_secret_key, app_salt);

        Ok(Self {
            blind_slot_id,
            rendezvous_key,
            memory_limit_mb,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Выполняется только внутри доверенной среды АРЕНДАТОРА (или аппаратного анклава)
    #[allow(dead_code)]
    pub fn unseal_with_key(
        &self,
        tenant_secret_key: &[u8; 32],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_secret_key.into());
        let nonce = Nonce::from_slice(&self.nonce);

        let plaintext = cipher
            .decrypt(nonce, self.ciphertext.as_ref())
            .map_err(|_| "Доступ запрещён: неверный ключ расшифровки контейнера")?;

        Ok(plaintext)
    }

    /// Выполняется на стороне АРЕНДОДАТЕЛЯ: сохраняет зашифрованный блоб на диск вслепую
    pub fn store_blindly_on_host(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let vault_dir = Path::new("vault_slots");
        if !vault_dir.exists() {
            fs::create_dir_all(vault_dir)?;
        }

        let file_path = vault_dir.join(format!("{}.sealed", &self.blind_slot_id[..16]));
        let serialized = serde_json::to_vec(self)?;
        fs::write(&file_path, serialized)?;

        Ok(file_path.to_string_lossy().to_string())
    }
}