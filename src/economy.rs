use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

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
    const DEFAULT_LIFETIME_SECS: u64 = 60 * 60;

    pub fn new_default(now_unix: u64) -> Self {
        Self {
            offer_version: 1,
            price_per_mb_storage: 10,
            price_per_mb_bandwidth: 5,
            price_per_mb_ram: 20,
            price_per_mb_vram: 150,
            price_per_gpu_second: 50,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(Self::DEFAULT_LIFETIME_SECS),
            workload_capabilities: Vec::new(),
            privacy_capabilities: Vec::new(),
        }
    }

    pub fn renew(&mut self, now_unix: u64) -> Result<(), String> {
        self.offer_version = self
            .offer_version
            .checked_add(1)
            .ok_or_else(|| "Host offer version exhausted".to_string())?;
        self.issued_at_unix = now_unix;
        self.expires_at_unix = now_unix.saturating_add(Self::DEFAULT_LIFETIME_SECS);
        Ok(())
    }

    pub fn update_prices(
        &mut self,
        storage_price: u64,
        bandwidth_price: u64,
        ram_price: u64,
        vram_price: u64,
        gpu_sec_price: u64,
        now_unix: u64,
    ) -> Result<(), String> {
        self.offer_version = self
            .offer_version
            .checked_add(1)
            .ok_or_else(|| "Host offer version exhausted".to_string())?;
        self.price_per_mb_storage = storage_price;
        self.price_per_mb_bandwidth = bandwidth_price;
        self.price_per_mb_ram = ram_price;
        self.price_per_mb_vram = vram_price;
        self.price_per_gpu_second = gpu_sec_price;
        self.issued_at_unix = now_unix;
        self.expires_at_unix = now_unix.saturating_add(Self::DEFAULT_LIFETIME_SECS);
        Ok(())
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
        if self.workload_capabilities.len() > 32
            || self.privacy_capabilities.len() > 32
            || self
                .workload_capabilities
                .iter()
                .chain(self.privacy_capabilities.iter())
                .any(|value| value.is_empty() || value.len() > 64)
        {
            return Err("invalid_offer_capabilities");
        }
        Ok(())
    }

    // Quantities and unit prices for the existing STORE operation. A local
    // review can check the arithmetic without inventing a protocol fee policy.
    pub(crate) fn store_terms(&self, bytes: usize, ram_mb: u32, vram_mb: u32) -> [(u64, u64); 3] {
        [
            (Self::billable_mb(bytes), self.price_per_mb_storage),
            (u64::from(ram_mb), self.price_per_mb_ram),
            (u64::from(vram_mb), self.price_per_mb_vram),
        ]
    }

    fn billable_mb(bytes: usize) -> u64 {
        ((bytes as u64) / (1024 * 1024)).max(1)
    }

    pub fn calculate_split(
        &self,
        protocol: &ProtocolEconomicPolicy,
        operation: &str,
        bytes: usize,
        ram_mb: u32,
        vram_mb: u32,
    ) -> BillingSplit {
        let base_cost = match operation {
            "STORE" => self
                .store_terms(bytes, ram_mb, vram_mb)
                .into_iter()
                .map(|(quantity, price)| quantity * price)
                .sum(),
            "GPU_INFERENCE" => {
                (vram_mb as u64) * self.price_per_mb_vram + self.price_per_gpu_second
            }
            _ => Self::billable_mb(bytes) * self.price_per_mb_bandwidth,
        };
        let protocol_fee = (base_cost * (protocol.protocol_fee_bps as u64)) / 10_000;
        let host_payout = base_cost.saturating_sub(protocol_fee);
        BillingSplit {
            total_cost: base_cost,
            host_payout,
            protocol_fee,
            treasury_address: protocol.treasury_address.clone(),
            host_offer_version: self.offer_version,
            protocol_policy_version: protocol.policy_version,
        }
    }
}

impl Default for HostOffer {
    fn default() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self::new_default(now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolEconomicPolicy {
    pub policy_version: u64,
    pub protocol_fee_bps: u16,
    pub treasury_address: String,
}

impl Default for ProtocolEconomicPolicy {
    fn default() -> Self {
        Self {
            policy_version: 1,
            protocol_fee_bps: 1000,
            treasury_address: "treasury_owner_default".to_string(),
        }
    }
}

impl ProtocolEconomicPolicy {
    pub fn set_fee_bps(&mut self, fee_bps: u16) -> Result<(), String> {
        if fee_bps > 5000 {
            return Err("Protocol fee cannot exceed 50% (5000 bps)".to_string());
        }
        self.policy_version = self
            .policy_version
            .checked_add(1)
            .ok_or_else(|| "Protocol policy version exhausted".to_string())?;
        self.protocol_fee_bps = fee_bps;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingSplit {
    pub total_cost: u64,
    pub host_payout: u64,
    pub protocol_fee: u64,
    pub treasury_address: String,
    pub host_offer_version: u64,
    pub protocol_policy_version: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_offer_has_no_protocol_fee_or_treasury_fields() {
        let offer = HostOffer::new_default(1_000);
        let encoded = serde_json::to_value(offer).unwrap();
        assert!(encoded.get("protocol_fee_bps").is_none());
        assert!(encoded.get("treasury_address").is_none());
    }

    #[test]
    fn protocol_policy_rejects_fee_above_limit() {
        let mut policy = ProtocolEconomicPolicy::default();
        assert!(policy.set_fee_bps(5001).is_err());
        assert_eq!(policy.protocol_fee_bps, 1000);
        assert!(policy.set_fee_bps(250).is_ok());
        assert_eq!(policy.protocol_fee_bps, 250);
    }

    #[test]
    fn invalid_or_oversized_capability_labels_are_rejected() {
        let mut offer = HostOffer::new_default(1_000);
        offer.workload_capabilities.push("x".repeat(65));
        assert_eq!(offer.validate_at(1_001), Err("invalid_offer_capabilities"));
    }

    #[test]
    fn host_offer_renewal_advances_version_and_expiry() {
        let mut offer = HostOffer::new_default(1_000);
        assert!(offer.renew(2_000).is_ok());
        assert_eq!(offer.offer_version, 2);
        assert_eq!(offer.issued_at_unix, 2_000);
        assert_eq!(offer.expires_at_unix, 2_000 + 3_600);
        assert!(offer.validate_at(2_001).is_ok());
    }

    #[test]
    fn host_price_updates_do_not_change_protocol_policy() {
        let mut offer = HostOffer::new_default(1_000);
        let protocol = ProtocolEconomicPolicy::default();
        assert!(offer.update_prices(100, 50, 20, 10, 5, 1_100).is_ok());
        assert_eq!(offer.offer_version, 2);
        assert_eq!(offer.price_per_mb_storage, 100);
        assert_eq!(protocol.protocol_fee_bps, 1000);
        assert_eq!(protocol.policy_version, 1);
    }

    #[test]
    fn billing_uses_host_prices_and_protocol_fee_as_separate_inputs() {
        let offer = HostOffer::new_default(1_000);
        let protocol = ProtocolEconomicPolicy::default();
        let split = offer.calculate_split(&protocol, "STORE", 1, 0, 0);
        assert_eq!(split.total_cost, 10);
        assert_eq!(split.protocol_fee, 1);
        assert_eq!(split.host_payout, 9);
        assert_eq!(split.host_offer_version, offer.offer_version);
        assert_eq!(split.protocol_policy_version, protocol.policy_version);
    }
}
