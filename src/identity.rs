use ed25519_dalek::SigningKey;
use libp2p::identity::{ed25519 as libp2p_ed25519, Keypair};
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;

pub struct NodeIdentity {
    pub signing_key: SigningKey,
}

impl NodeIdentity {
    pub fn load_or_generate(path: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let key_path = Path::new(path);
        let signing_key = if key_path.exists() {
            let bytes = fs::read(key_path)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Invalid key file length (expected 32 bytes)")?;
            println!("Загружен существующий ключ узла из {:?}", path);
            SigningKey::from_bytes(&arr)
        } else {
            let mut csprng = OsRng;
            let key = SigningKey::generate(&mut csprng);
            fs::write(key_path, key.to_bytes())?;
            println!("Сгенерирован и сохранён новый ключ узла в {:?}", path);
            key
        };

        Ok(Self { signing_key })
    }

    pub fn to_libp2p_keypair(&self) -> Result<Keypair, Box<dyn std::error::Error + Send + Sync>> {
        let mut keypair_bytes = self.signing_key.to_keypair_bytes();
        let kp = libp2p_ed25519::Keypair::try_from_bytes(&mut keypair_bytes)?;
        Ok(Keypair::from(kp))
    }
}
