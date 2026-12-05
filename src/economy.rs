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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostOffer {
    pub offer_version: u64,
    pub price_per_mb_storage: u64,
    pub price_per_mb_bandwidth: u64,
    pub price_per_mb_ram: u64,
    pub price_per_mb_vram: u64,
    pub price_per_gpu_second: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub workload_capabilities: Vec<String>,
    pub privacy_capabilities: Vec<String>,
}

impl HostOffer {
    pub const MAX_LIFETIME_SECS: u64 = 24 * 60 * 60;

    pub fn from_local_policy(policy: &EconomicPolicy, now_unix: u64) -> Self {
        Self {
            offer_version: policy.policy_version,
            price_per_mb_storage: policy.price_per_mb_storage,
            price_per_mb_bandwidth: policy.price_per_mb_bandwidth,
            price_per_mb_ram: policy.price_per_mb_ram,
            price_per_mb_vram: policy.price_per_mb_vram,
            price_per_gpu_second: policy.price_per_gpu_second,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(60 * 60),
            workload_capabilities: Vec::new(),
            privacy_capabilities: Vec::new(),
        }
    }

    pub fn validate_at(&self, now_unix: u64) -> Result<(), &'static str> {
        if self.offer_version == 0 {
            return Err("invalid_offer_version");
        }
        if self.issued_at_unix > now_unix.saturating_add(60) {
            return Err("offer_issued_in_future");
        }
        if self.expires_at_unix <= self.issued_at_unix
            || self.expires_at_unix <= now_unix
            || self.expires_at_unix.saturating_sub(self.issued_at_unix) > Self::MAX_LIFETIME_SECS
        {
            return Err("offer_expired_or_invalid_lifetime");
        }
        Ok(())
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
    pub fn update_host_rates(
        &mut self,
        storage_price: u64,
        bandwidth_price: u64,
        ram_price: u64,
        vram_price: u64,
        gpu_sec_price: u64,
    ) -> Result<(), String> {
        self.price_per_mb_storage = storage_price;
        self.price_per_mb_bandwidth = bandwidth_price;
        self.price_per_mb_ram = ram_price;
        self.price_per_mb_vram = vram_price;
        self.price_per_gpu_second = gpu_sec_price;
        self.policy_version = self.policy_version.checked_add(1)
            .ok_or_else(|| "Host offer version exhausted".to_string())?;
        Ok(())
    }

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