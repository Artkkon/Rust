use crate::economy::{BillingSplit, EconomicPolicy};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, System};

/// Снимок реальных свободных ресурсов ПК арендодателя
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeResources {
    pub cpu_cores: usize,
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub available_disk_mb: u64,
}

impl NodeResources {
    /// Собирает актуальные показатели RAM, CPU и диска на машине хоста
    pub fn collect() -> Self {
        let mut sys = System::new_all();
        sys.refresh_memory();

        let cpu_cores = sys.cpus().len().max(1);
        let total_ram_mb = sys.total_memory() / (1024 * 1024);
        let available_ram_mb = sys.available_memory() / (1024 * 1024);

        let disks = Disks::new_with_refreshed_list();
        let available_disk_mb = disks
            .iter()
            .map(|d| d.available_space() / (1024 * 1024))
            .max()
            .unwrap_or(0);

        Self {
            cpu_cores,
            total_ram_mb,
            available_ram_mb,
            available_disk_mb,
        }
    }

    /// Проверяет, может ли узел безопасно принять новый контейнер с учётом резерва ОС (256 МБ)
    pub fn can_host_workload(&self, required_ram_mb: u32, payload_bytes: usize) -> Result<(), String> {
        let required_disk_mb = ((payload_bytes / (1024 * 1024)) as u64).max(1);
        let safe_ram = self.available_ram_mb.saturating_sub(256);

        if (required_ram_mb as u64) > safe_ram {
            return Err(format!(
                "Недостаточно свободной RAM: требуется {} МБ, доступно {} МБ",
                required_ram_mb, safe_ram
            ));
        }

        if required_disk_mb > self.available_disk_mb {
            return Err(format!(
                "Недостаточно места на диске: требуется {} МБ, доступно {} МБ",
                required_disk_mb, self.available_disk_mb
            ));
        }

        Ok(())
    }
}

/// Криптографическая квитанция об оказанной услуге (хранение / раздача трафика)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceReceipt {
    pub blind_slot_id: String,
    pub operation: String, // "STORE" или "SERVE"
    pub bytes_processed: usize,
    pub timestamp_unix: u64,
    pub host_pubkey_hex: String,
    pub signature_hex: String,
    pub billing: BillingSplit,
}

impl ServiceReceipt {
    pub fn issue(
        signing_key: &SigningKey,
        blind_slot_id: &str,
        operation: &str,
        bytes_processed: usize,
    ) -> Self {
        let billing = EconomicPolicy::default().calculate_split(operation, bytes_processed, 256);
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let host_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"decentral-host:receipt:v1:");
        hasher.update(blind_slot_id.as_bytes());
        hasher.update(operation.as_bytes());
        hasher.update(&bytes_processed.to_le_bytes());
        hasher.update(&timestamp_unix.to_le_bytes());
        let digest = hasher.finalize();

        let signature = signing_key.sign(digest.as_bytes());

        Self {
            blind_slot_id: blind_slot_id.to_string(),
            operation: operation.to_string(),
            bytes_processed,
            timestamp_unix,
            host_pubkey_hex,
            signature_hex: hex::encode(signature.to_bytes()),
            billing,
        }
    }

    pub fn append_to_ledger(&self) -> std::io::Result<()> {
        use std::io::Write;
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("receipts.jsonl")?;
        file.write_all(line.as_bytes())
    }
}