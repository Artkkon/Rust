use crate::economy::{BillingSplit, HostOffer, ProtocolEconomicPolicy};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuInfo {
    pub model: String,
    pub total_vram_mb: u64,
    pub available_vram_mb: u64,
    pub backends: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeResources {
    pub cpu_cores: usize,
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub available_disk_mb: u64,
    pub gpu: Option<GpuInfo>,
}

fn detect_nvidia_gpu() -> Option<GpuInfo> {
    let output = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,memory.total,memory.free",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next()?.trim();
    let parts: Vec<&str> = first_line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 3 {
        return None;
    }

    Some(GpuInfo {
        model: parts[0].to_string(),
        total_vram_mb: parts[1].parse().ok()?,
        available_vram_mb: parts[2].parse().ok()?,
        backends: vec![
            "CUDA".to_string(),
            "wasi-nn".to_string(),
            "GGUF/ONNX".to_string(),
        ],
    })
}

impl NodeResources {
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
            gpu: detect_nvidia_gpu(),
        }
    }

    pub fn can_host_workload(
        &self,
        required_ram_mb: u32,
        required_vram_mb: u32,
        payload_bytes: usize,
    ) -> Result<(), String> {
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

        if required_vram_mb > 0 {
            match &self.gpu {
                None => return Err("Требуется GPU/VRAM, но видеокарта отсутствует".to_string()),
                Some(gpu) => {
                    let safe_vram = gpu.available_vram_mb.saturating_sub(512);
                    if (required_vram_mb as u64) > safe_vram {
                        return Err(format!(
                            "Недостаточно VRAM на {}: требуется {} МБ, свободно {} МБ",
                            gpu.model, required_vram_mb, safe_vram
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceReceipt {
    pub blind_slot_id: String,
    pub operation: String,
    pub bytes_processed: usize,
    pub timestamp_unix: u64,
    pub host_pubkey_hex: String,
    pub signature_hex: String,
    pub billing: BillingSplit,
}

impl ServiceReceipt {
    pub fn issue(
        signing_key: &SigningKey,
        host_offer: &HostOffer,
        protocol_policy: &ProtocolEconomicPolicy,
        blind_slot_id: &str,
        operation: &str,
        bytes_processed: usize,
        ram_mb: u32,
        vram_mb: u32,
    ) -> Self {
        let billing = host_offer.calculate_split(
            protocol_policy,
            operation,
            bytes_processed,
            ram_mb,
            vram_mb,
        );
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
