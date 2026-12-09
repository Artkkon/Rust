use serde::{Deserialize, Serialize};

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
