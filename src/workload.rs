use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Local storage and protocol namespace for workloads. This value is not part
/// of the encrypted workload payload; P2P request variants select it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkloadNamespace {
    Production,
    Demo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ExecutionMode {
    OnDemandHttp,
    AlwaysOnWorker,
    ScheduledCron { interval_secs: u64 },
    AiInferenceJob { engine: String },
}

/// Privacy requirements are selected by the tenant for each workload.
/// Standard keeps broad host compatibility; Confidential requires verified
/// hardware-backed attestation before the workload may be placed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyProfile {
    #[default]
    Standard,
    /// Prefer attested hosts; an explicitly permitted fallback may use a standard host.
    Preferred,
    /// Require verified hardware-backed attestation; never downgrade.
    Confidential,
}

impl PrivacyProfile {
    pub fn requires_hardware_attestation(self) -> bool {
        matches!(self, Self::Confidential)
    }

    pub fn prefers_hardware_attestation(self) -> bool {
        matches!(self, Self::Preferred | Self::Confidential)
    }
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
    #[serde(default)]
    pub privacy_profile: PrivacyProfile,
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
        Self::seal_with_privacy_profile(
            tenant_master_key,
            epoch_salt,
            capabilities,
            PrivacyProfile::Standard,
            replication_factor,
            plaintext_payload,
            initial_db_state,
            memory_limit_mb,
        )
    }

    /// Seal a workload with the tenant's explicit privacy choice. The profile
    /// is authenticated as AEAD associated data to prevent downgrade tampering.
    pub fn seal_with_privacy_profile(
        tenant_master_key: &[u8; 32],
        epoch_salt: &[u8],
        capabilities: WorkloadCapabilities,
        privacy_profile: PrivacyProfile,
        replication_factor: u8,
        plaintext_payload: &[u8],
        initial_db_state: Option<&[u8]>,
        memory_limit_mb: u32,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_master_key.into());
        let aad = Self::privacy_aad(privacy_profile);

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext_payload,
                    aad,
                },
            )
            .map_err(|e| format!("Ошибка шифрования контейнера: {:?}", e))?;

        let (state_nonce, encrypted_state) = match initial_db_state {
            Some(db_bytes) => {
                let mut s_nonce = [0u8; 12];
                OsRng.fill_bytes(&mut s_nonce);
                let enc_db = cipher
                    .encrypt(Nonce::from_slice(&s_nonce), Payload { msg: db_bytes, aad })
                    .map_err(|e| format!("Ошибка шифрования БД: {:?}", e))?;
                (Some(s_nonce), Some(enc_db))
            }
            None => (None, None),
        };

        let rendezvous_key = Self::derive_rendezvous_key(tenant_master_key, epoch_salt);
        let blind_slot_id = hex::encode(blake3::hash(&rendezvous_key).as_bytes());

        Ok(Self {
            privacy_profile,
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

    fn privacy_aad(profile: PrivacyProfile) -> &'static [u8] {
        match profile {
            PrivacyProfile::Standard => b"decentralhost:sealed-workload:v1:standard",
            PrivacyProfile::Preferred => b"decentralhost:sealed-workload:v1:preferred",
            PrivacyProfile::Confidential => b"decentralhost:sealed-workload:v1:confidential",
        }
    }

    pub fn unseal_with_key(
        &self,
        tenant_master_key: &[u8; 32],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let cipher = ChaCha20Poly1305::new(tenant_master_key.into());
        let nonce = Nonce::from_slice(&self.nonce);
        match cipher.decrypt(
            nonce,
            Payload {
                msg: self.ciphertext.as_ref(),
                aad: Self::privacy_aad(self.privacy_profile),
            },
        ) {
            Ok(plaintext) => Ok(plaintext),
            // Preserve compatibility with legacy standard workloads that were
            // encrypted before privacy-profile AAD was introduced.
            Err(_) if self.privacy_profile == PrivacyProfile::Standard => cipher
                .decrypt(nonce, self.ciphertext.as_ref())
                .map_err(|e| format!("Ошибка расшифровки контейнера: {:?}", e).into()),
            Err(error) => Err(format!("Ошибка расшифровки контейнера: {:?}", error).into()),
        }
    }

    pub fn unseal_db_state(
        &self,
        tenant_master_key: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        match (&self.state_nonce, &self.encrypted_state) {
            (Some(s_nonce), Some(enc_db)) => {
                let cipher = ChaCha20Poly1305::new(tenant_master_key.into());
                let nonce = Nonce::from_slice(s_nonce);
                let plain = match cipher.decrypt(
                    nonce,
                    Payload {
                        msg: enc_db.as_ref(),
                        aad: Self::privacy_aad(self.privacy_profile),
                    },
                ) {
                    Ok(plaintext) => plaintext,
                    Err(_) if self.privacy_profile == PrivacyProfile::Standard => cipher
                        .decrypt(nonce, enc_db.as_ref())
                        .map_err(|e| format!("Ошибка расшифровки БД: {:?}", e))?,
                    Err(error) => {
                        return Err(format!("Ошибка расшифровки БД: {:?}", error).into());
                    }
                };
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

    pub fn store_blindly_on_host(
        &self,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        self.store_in_namespace(WorkloadNamespace::Production)
    }

    pub(crate) fn store_demo_blindly_on_host(
        &self,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        self.store_in_namespace(WorkloadNamespace::Demo)
    }

    pub(crate) fn stored_path(
        blind_slot_id: &str,
        namespace: WorkloadNamespace,
    ) -> Result<std::path::PathBuf, &'static str> {
        if blind_slot_id.len() != 64 || !blind_slot_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err("invalid workload slot id");
        }
        let short_id = &blind_slot_id[..16];
        let root = Path::new("vault_slots");
        Ok(match namespace {
            WorkloadNamespace::Production => root.join(format!("{short_id}.sealed")),
            WorkloadNamespace::Demo => root.join("demo").join(format!("{blind_slot_id}.sealed")),
        })
    }

    fn store_in_namespace(
        &self,
        namespace: WorkloadNamespace,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let file_path = Self::stored_path(&self.blind_slot_id, namespace)?;
        let dir = file_path.parent().ok_or("invalid workload storage path")?;
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
        let serialized = serde_json::to_vec(self)?;
        fs::write(&file_path, serialized)?;
        Ok(file_path.to_string_lossy().into_owned())
    }
}
#[cfg(test)]
mod privacy_profile_tests {
    use super::*;

    #[test]
    fn demo_and_production_storage_namespaces_are_distinct_and_slot_is_validated() {
        let production = SealedWorkload::stored_path(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            WorkloadNamespace::Production,
        )
        .unwrap();
        let demo = SealedWorkload::stored_path(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            WorkloadNamespace::Demo,
        )
        .unwrap();
        assert_ne!(production, demo);
        assert!(
            SealedWorkload::stored_path("../../../../../../", WorkloadNamespace::Demo).is_err()
        );
        assert!(SealedWorkload::stored_path("short", WorkloadNamespace::Production).is_err());
    }

    #[test]
    fn legacy_workload_defaults_to_standard_privacy() {
        let profile = PrivacyProfile::default();
        assert_eq!(profile, PrivacyProfile::Standard);
        assert!(!profile.requires_hardware_attestation());
    }

    #[test]
    fn preferred_profile_prefers_but_does_not_require_hardware_attestation() {
        assert!(PrivacyProfile::Preferred.prefers_hardware_attestation());
        assert!(!PrivacyProfile::Preferred.requires_hardware_attestation());
    }

    #[test]
    fn confidential_profile_requires_hardware_attestation() {
        assert!(PrivacyProfile::Confidential.prefers_hardware_attestation());
        assert!(PrivacyProfile::Confidential.requires_hardware_attestation());
    }

    #[test]
    fn changing_confidential_profile_to_standard_breaks_decryption() {
        let key = [9u8; 32];
        let mut workload = SealedWorkload::seal_with_privacy_profile(
            &key,
            b"downgrade-test",
            WorkloadCapabilities::default(),
            PrivacyProfile::Confidential,
            1,
            b"secret",
            None,
            64,
        )
        .unwrap();

        workload.privacy_profile = PrivacyProfile::Standard;
        assert!(workload.unseal_with_key(&key).is_err());
    }

    #[test]
    fn legacy_standard_ciphertext_remains_decryptable() {
        let key = [3u8; 32];
        let nonce_bytes = [5u8; 12];
        let cipher = ChaCha20Poly1305::new((&key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), b"legacy payload".as_ref())
            .unwrap();
        let workload = SealedWorkload {
            privacy_profile: PrivacyProfile::Standard,
            rendezvous_key: SealedWorkload::derive_rendezvous_key(&key, b"legacy"),
            blind_slot_id: "legacy-slot".to_string(),
            capabilities: WorkloadCapabilities::default(),
            replication_factor: 1,
            state_seq: 0,
            nonce: nonce_bytes,
            ciphertext,
            state_nonce: None,
            encrypted_state: None,
            memory_limit_mb: 64,
        };

        assert_eq!(workload.unseal_with_key(&key).unwrap(), b"legacy payload");
    }

    #[test]
    fn privacy_profile_survives_serialization() {
        let key = [7u8; 32];
        let workload = SealedWorkload::seal_with_privacy_profile(
            &key,
            b"privacy-test",
            WorkloadCapabilities::default(),
            PrivacyProfile::Confidential,
            1,
            b"private workload",
            Some(b"private state"),
            64,
        )
        .unwrap();
        let encoded = serde_json::to_vec(&workload).unwrap();
        let decoded: SealedWorkload = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.privacy_profile, PrivacyProfile::Confidential);
        assert_eq!(decoded.unseal_with_key(&key).unwrap(), b"private workload");
        assert_eq!(
            decoded.unseal_db_state(&key).unwrap(),
            Some(b"private state".to_vec())
        );
    }
}
