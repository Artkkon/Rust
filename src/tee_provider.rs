//! Linux configfs-TSM evidence collection.
//!
//! This module only collects opaque hardware evidence. It does not verify
//! signatures, certificate chains, revocation, TCB state, or measurements.

use crate::tee::{AttestationBinding, AttestationEvidence, TeePlatform};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const DEFAULT_TSM_REPORT_ROOT: &str = "/sys/kernel/config/tsm/report";
const MAX_REPORT_BYTES: u64 = 64 * 1024;
const MAX_AUX_BYTES: u64 = 1024 * 1024;

/// Collects fresh evidence for a live challenge. Implementations must not
/// claim that the returned evidence is verified.
pub trait AttestationProvider: Send + Sync {
    fn collect(&self, binding: &AttestationBinding) -> Result<AttestationEvidence, String>;
}

/// Select the collector available for the current operating system.
///
/// The Windows implementation is intentionally unavailable until a native
/// Windows guest-attestation adapter is integrated and independently tested.
pub fn platform_provider() -> Box<dyn AttestationProvider> {
    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxTsmProvider::default())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(WindowsGuestAttestationProvider)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Box::new(UnavailableProvider)
    }
}

/// Explicit Windows boundary. A native confidential-guest collector is not
/// wired yet; Windows TPM / Measured Boot is a separate device-health signal
/// and must not be presented as SEV-SNP or TDX evidence.
#[cfg(target_os = "windows")]
pub struct WindowsGuestAttestationProvider;

#[cfg(target_os = "windows")]
impl AttestationProvider for WindowsGuestAttestationProvider {
    fn collect(&self, _binding: &AttestationBinding) -> Result<AttestationEvidence, String> {
        Err("Windows confidential-guest attestation adapter is not integrated; TPM health data is not SEV-SNP/TDX evidence".to_string())
    }
}

/// Used on unsupported systems. It never fabricates evidence.
pub struct UnavailableProvider;

impl AttestationProvider for UnavailableProvider {
    fn collect(&self, _binding: &AttestationBinding) -> Result<AttestationEvidence, String> {
        Err("No hardware attestation collector is available on this host".to_string())
    }
}

/// Collects reports through the Linux configfs TSM ABI (Linux 6.7+).
///
/// The configfs mount must already be present and accessible to the process.
/// A separate report instance is created for every request to avoid races
/// between concurrent handshakes.
pub struct LinuxTsmProvider {
    report_root: PathBuf,
}

impl Default for LinuxTsmProvider {
    fn default() -> Self {
        Self::new(DEFAULT_TSM_REPORT_ROOT)
    }
}

impl LinuxTsmProvider {
    pub fn new(report_root: impl Into<PathBuf>) -> Self {
        Self {
            report_root: report_root.into(),
        }
    }

    fn collect_from(&self, binding: &AttestationBinding) -> Result<AttestationEvidence, String> {
        if !self.report_root.is_dir() {
            return Err(format!(
                "Linux configfs TSM report root is unavailable: {}",
                self.report_root.display()
            ));
        }

        let report_dir = self.create_report_instance()?;
        let result = self.collect_in_instance(&report_dir, binding);
        let cleanup = fs::remove_dir(&report_dir);
        if let Err(cleanup_error) = cleanup {
            if result.is_ok() {
                return Err(format!(
                    "Failed to clean up TSM report instance: {cleanup_error}"
                ));
            }
        }
        result
    }

    fn create_report_instance(&self) -> Result<PathBuf, String> {
        for _ in 0..8 {
            let mut random = [0u8; 16];
            OsRng.fill_bytes(&mut random);
            let name = format!("decentralhost-{}", hex::encode(random));
            let path = self.report_root.join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Ok(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(format!(
                        "Cannot create configfs TSM report instance {}: {error}",
                        path.display()
                    ))
                }
            }
        }
        Err("Could not allocate a unique configfs TSM report instance".to_string())
    }

    fn collect_in_instance(
        &self,
        report_dir: &Path,
        binding: &AttestationBinding,
    ) -> Result<AttestationEvidence, String> {
        let input = encode_report_data(binding);
        fs::write(report_dir.join("inblob"), input)
            .map_err(|error| format!("Cannot write TSM inblob: {error}"))?;

        let provider = fs::read_to_string(report_dir.join("provider"))
            .map_err(|error| format!("Cannot read TSM provider identifier: {error}"))?;
        let platform = platform_from_provider(&provider)?;

        let quote = read_bounded(&report_dir.join("outblob"), MAX_REPORT_BYTES, "TSM outblob")?;
        if quote.is_empty() {
            return Err("TSM provider returned an empty attestation report".to_string());
        }
        let collateral_path = report_dir.join("auxblob");
        let collateral = if collateral_path.exists() {
            read_bounded(&collateral_path, MAX_AUX_BYTES, "TSM auxblob")?
        } else {
            Vec::new()
        };

        Ok(AttestationEvidence {
            platform,
            quote,
            collateral,
        })
    }
}

impl AttestationProvider for LinuxTsmProvider {
    fn collect(&self, binding: &AttestationBinding) -> Result<AttestationEvidence, String> {
        self.collect_from(binding)
    }
}

/// Build the 64-byte report-data value accepted by the Linux TSM ABI.
///
/// The first half is the unpredictable challenge nonce; the second half is a
/// BLAKE3 digest of the peer identity. The verifier must independently
/// reconstruct this value and compare it with the signed report-data field.
pub fn encode_report_data(binding: &AttestationBinding) -> [u8; 64] {
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&binding.nonce);
    report_data[32..].copy_from_slice(blake3::hash(binding.peer_id.as_bytes()).as_bytes());
    report_data
}

fn platform_from_provider(provider: &str) -> Result<TeePlatform, String> {
    match provider
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "sev_guest" => Ok(TeePlatform::AmdSevSnp),
        "tdx_guest" => Ok(TeePlatform::IntelTdx),
        other => Err(format!("Unsupported Linux TSM provider: {other}")),
    }
}

fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("Cannot open {label}: {error}"))?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read {label}: {error}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds the {max_bytes}-byte limit"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_data_binds_nonce_and_peer_identity() {
        let first = AttestationBinding {
            nonce: [0x11; 32],
            peer_id: "peer-a".to_string(),
        };
        let second_peer = AttestationBinding {
            nonce: [0x11; 32],
            peer_id: "peer-b".to_string(),
        };
        let second_nonce = AttestationBinding {
            nonce: [0x22; 32],
            peer_id: "peer-a".to_string(),
        };

        let encoded = encode_report_data(&first);
        assert_eq!(&encoded[..32], &[0x11; 32]);
        assert_eq!(
            &encoded[32..],
            blake3::hash(b"peer-a").as_bytes().as_slice()
        );
        assert_ne!(encoded, encode_report_data(&second_peer));
        assert_ne!(encoded, encode_report_data(&second_nonce));
    }

    #[test]
    fn only_known_tsm_providers_are_accepted() {
        assert_eq!(
            platform_from_provider("sev_guest\n").unwrap(),
            TeePlatform::AmdSevSnp
        );
        assert_eq!(
            platform_from_provider("tdx-guest\n").unwrap(),
            TeePlatform::IntelTdx
        );
        assert!(platform_from_provider("unknown").is_err());
    }

    #[test]
    fn unavailable_provider_never_returns_evidence() {
        let binding = AttestationBinding {
            nonce: [0; 32],
            peer_id: "peer".to_string(),
        };
        assert!(UnavailableProvider.collect(&binding).is_err());
    }
}
