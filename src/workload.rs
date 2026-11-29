use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Зашифрованный пакет приложения, который получает узел-арендодатель.
/// Хост видит только слепой ID слота, лимиты ресурсов и непрозрачный шифротекст.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedWorkload {
    pub blind_slot_id: String, // BLAKE3-хеш без привязки к имени сайта или владельцу
    pub memory_limit_mb: u32,  // Запрашиваемая RAM
    pub nonce: [u8; 12],       // Одноразовый вектор инициализации
    pub ciphertext: Vec<u8>,   // Зашифрованный бандл приложения (Wasm / конфиг / статика)
}

impl SealedWorkload {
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

        // Вычисляем слепой идентификатор слота: зная только blind_slot_id,
        // невозможно вычислить ни ключ арендатора, ни имя приложения
        let mut hasher = blake3::Hasher::new();
        hasher.update(tenant_secret_key);
        hasher.update(app_salt);
        let blind_slot_id = hasher.finalize().to_hex().to_string();

        Ok(Self {
            blind_slot_id,
            memory_limit_mb,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Выполняется только внутри доверенной среды АРЕНДАТОРА (или аппаратного анклава)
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