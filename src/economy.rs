use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicPolicy {
    pub policy_version: u64,
    pub price_per_mb_storage: u64,
    pub price_per_mb_bandwidth: u64,
    pub price_per_mb_ram: u64,
    pub price_per_mb_vram: u64,
    pub price_per_gpu_second: u64,
    pub protocol_fee_bps: u16,
    pub treasury_address: String,
}

impl Default for EconomicPolicy {
    fn default() -> Self {
        Self {
            policy_version: 1,
            price_per_mb_storage: 10,
            price_per_mb_bandwidth: 5,
            price_per_mb_ram: 20,
            price_per_mb_vram: 150,
            price_per_gpu_second: 50,
            protocol_fee_bps: 1000, // 10% комиссия владельца по умолчанию
            treasury_address: "treasury_owner_default".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEconomicPolicy {
    pub policy: EconomicPolicy,
    pub owner_pubkey_hex: String,
    pub signature_hex: String,
}

impl SignedEconomicPolicy {
    pub fn sign(policy: EconomicPolicy, owner_key: &SigningKey) -> Result<Self, String> {
        let payload = serde_json::to_vec(&policy).map_err(|e| e.to_string())?;
        let signature = owner_key.sign(&payload);
        Ok(Self {
            policy,
            owner_pubkey_hex: hex::encode(owner_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(signature.to_bytes()),
        })
    }

    pub fn verify(&self) -> bool {
        let Ok(pk_bytes) = hex::decode(&self.owner_pubkey_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_arr);
        let Ok(payload) = serde_json::to_vec(&self.policy) else {
            return false;
        };
        verifying_key.verify(&payload, &signature).is_ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingSplit {
    pub total_cost: u64,
    pub host_payout: u64,
    pub protocol_fee: u64,
    pub treasury_address: String,
    pub policy_version: u64,
}

impl EconomicPolicy {
    pub fn update_rates(
        &mut self,
        storage_price: u64,
        bandwidth_price: u64,
        ram_price: u64,
        vram_price: u64,
        gpu_sec_price: u64,
        fee_bps: u16,
    ) -> Result<(), String> {
        if fee_bps > 5000 {
            return Err("Комиссия платформы не может превышать 50% (5000 bps)".to_string());
        }
        self.price_per_mb_storage = storage_price;
        self.price_per_mb_bandwidth = bandwidth_price;
        self.price_per_mb_ram = ram_price;
        self.price_per_mb_vram = vram_price;
        self.price_per_gpu_second = gpu_sec_price;
        self.protocol_fee_bps = fee_bps;
        self.policy_version += 1;
        Ok(())
    }

    pub fn calculate_split(
        &self,
        operation: &str,
        bytes: usize,
        ram_mb: u32,
        vram_mb: u32,
    ) -> BillingSplit {
        let size_mb = ((bytes as u64) / (1024 * 1024)).max(1);

        let base_cost = match operation {
            "STORE" => {
                size_mb * self.price_per_mb_storage
                    + (ram_mb as u64) * self.price_per_mb_ram
                    + (vram_mb as u64) * self.price_per_mb_vram
            }
            "GPU_INFERENCE" => {
                (vram_mb as u64) * self.price_per_mb_vram + self.price_per_gpu_second
            }
            _ => size_mb * self.price_per_mb_bandwidth,
        };

        let protocol_fee = (base_cost * (self.protocol_fee_bps as u64)) / 10_000;
        let host_payout = base_cost.saturating_sub(protocol_fee);

        BillingSplit {
            total_cost: base_cost,
            host_payout,
            protocol_fee,
            treasury_address: self.treasury_address.clone(),
            policy_version: self.policy_version,
        }
    }
}