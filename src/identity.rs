use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;

pub struct NodeIdentity {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub node_id: String,
}

impl NodeIdentity {
    /// Загружает ключ из файла или генерирует новый при первом запуске
    pub fn load_or_generate<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let signing_key = if path.as_ref().exists() {
            let bytes = fs::read(&path)?;
            let key_bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Некорректная длина файла ключа (ожидалось 32 байта)")?;
            println!("Загружен существующий ключ узла из {:?}", path.as_ref());
            SigningKey::from_bytes(&key_bytes)
        } else {
            let mut csprng = OsRng;
            let key = SigningKey::generate(&mut csprng);
            fs::write(&path, key.to_bytes())?;
            println!("Сгенерирован и сохранён новый ключ узла в {:?}", path.as_ref());
            key
        };

        let verifying_key = signing_key.verifying_key();
        let node_id = hex::encode(verifying_key.as_bytes());

        Ok(Self {
            signing_key,
            verifying_key,
            node_id,
        })
    }
}