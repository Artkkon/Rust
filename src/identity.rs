use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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
    pub fn load_or_generate<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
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

    /// Подписывает произвольные байты приватным ключом узла и возвращает hex-строку
    pub fn sign(&self, message: &[u8]) -> String {
        let signature: Signature = self.signing_key.sign(message);
        hex::encode(signature.to_bytes())
    }

    /// Проверяет подпись удалённого пира по его публичному node_id
    pub fn verify_peer(peer_node_id: &str, message: &[u8], signature_hex: &str) -> bool {
        let Ok(pub_bytes) = hex::decode(peer_node_id) else {
            return false;
        };
        let Ok(pub_array): Result<[u8; 32], _> = pub_bytes.try_into() else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_array) else {
            return false;
        };

        let Ok(sig_bytes) = hex::decode(signature_hex) else {
            return false;
        };
        let Ok(sig_array): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_array);

        verifying_key.verify(message, &signature).is_ok()
    }
}