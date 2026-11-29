use serde::{Deserialize, Serialize};

/// Регулируемая тарифная сетка и комиссия владельца платформы.
/// Все параметры могут меняться динамически (через конфиг или управляющую транзакцию).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicPolicy {
    /// Версия тарифной политики
    pub policy_version: u64,
    /// Цена за 1 МБ зашифрованного хранения (в условных микро-единицах / токенах)
    pub price_per_mb_storage: u64,
    /// Цена за 1 МБ переданного трафика
    pub price_per_mb_bandwidth: u64,
    /// Цена за выделение 1 МБ RAM под Wasm-песочницу
    pub price_per_mb_ram: u64,
    /// Доля владельца платформы в базисных пунктах (100 bps = 1%, 1000 bps = 10%, макс 5000 = 50%)
    pub protocol_fee_bps: u16,
    /// Публичный ключ / адрес казны владельца проекта для зачисления комиссии
    pub treasury_address: String,
}

impl Default for EconomicPolicy {
    fn default() -> Self {
        Self {
            policy_version: 1,
            price_per_mb_storage: 10,
            price_per_mb_bandwidth: 5,
            price_per_mb_ram: 20,
            protocol_fee_bps: 1000, // 10% комиссия владельца платформы по умолчанию
            treasury_address: "treasury_owner_default".to_string(),
        }
    }
}

/// Результат биллинга операции с разделением выплаты хосту и комиссии владельца платформы
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingSplit {
    pub total_cost: u64,
    pub host_payout: u64,
    pub protocol_fee: u64,
    pub treasury_address: String,
    pub policy_version: u64,
}

impl EconomicPolicy {
    /// Валидирует и обновляет тарифы и процент владельца
    pub fn update_rates(
        &mut self,
        storage_price: u64,
        bandwidth_price: u64,
        ram_price: u64,
        fee_bps: u16,
    ) -> Result<(), String> {
        if fee_bps > 5000 {
            return Err("Комиссия платформы не может превышать 50% (5000 bps)".to_string());
        }
        self.price_per_mb_storage = storage_price;
        self.price_per_mb_bandwidth = bandwidth_price;
        self.price_per_mb_ram = ram_price;
        self.protocol_fee_bps = fee_bps;
        self.policy_version += 1;
        Ok(())
    }

    /// Рассчитывает стоимость операции и автоматически выделяет прибыль владельца проекта
    pub fn calculate_split(
        &self,
        operation: &str,
        bytes: usize,
        ram_mb: u32,
    ) -> BillingSplit {
        let size_mb = ((bytes as u64) / (1024 * 1024)).max(1);

        let base_cost = match operation {
            "STORE" => {
                size_mb * self.price_per_mb_storage + (ram_mb as u64) * self.price_per_mb_ram
            }
            "SERVE" | "STATE_SYNC" => size_mb * self.price_per_mb_bandwidth,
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