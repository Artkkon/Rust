use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::privacy_profile::PrivacyProfile;

/// Versioned contract shared by tenants, the scheduler, and the host agent.
/// This module validates declarations; it does not itself enforce OS-level isolation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadManifest {
    pub schema_version: u16,
    pub workload_id: String,
    pub runtime: RuntimeRequirement,
    pub resources: ResourceRequest,
    pub network: NetworkRequest,
    pub storage: StorageRequest,
    pub privacy: PrivacyProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeRequirement {
    Wasm,
    ManagedService { template: String, version: String },
    LinuxContainer,
    MicroVm { guest_os: GuestOs },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuestOs {
    Ubuntu,
    Debian,
    RockyLinux,
    AlmaLinux,
    FedoraServer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequest {
    pub cpu_millis: u32,
    pub memory_mb: u32,
    pub disk_mb: u32,
    #[serde(default)]
    pub gpu_vram_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkRequest {
    #[serde(default)]
    pub inbound: Vec<InboundPort>,
    #[serde(default)]
    pub outbound: OutboundPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InboundPort {
    pub port: u16,
    pub protocol: TransportProtocol,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OutboundPolicy {
    #[default]
    Disabled,
    /// Destination declarations are intent only. The host must enforce egress
    /// outside the guest runtime and must not trust DNS resolution performed by it.
    Restricted { destinations: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageRequest {
    #[serde(default)]
    pub persistent: bool,
    #[serde(default)]
    pub volume_count: u8,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostExecutionLimits {
    pub max_cpu_millis: u32,
    pub max_memory_mb: u32,
    pub max_disk_mb: u32,
    pub max_gpu_vram_mb: u32,
    pub max_inbound_ports: usize,
    pub max_outbound_destinations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    UnsupportedSchemaVersion,
    InvalidWorkloadId,
    ZeroCpu,
    ZeroMemory,
    ZeroDisk,
    ResourceLimitExceeded(&'static str),
    TooManyInboundPorts,
    InvalidInboundPort,
    DuplicateInboundPort,
    TooManyOutboundDestinations,
    InvalidOutboundDestination,
    InvalidStorageRequest,
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedSchemaVersion => "schema_version must be 1",
            Self::InvalidWorkloadId => {
                "workload_id must contain 1 to 64 ASCII letters, digits, hyphens or underscores"
            }
            Self::ZeroCpu => "cpu_millis must be greater than zero",
            Self::ZeroMemory => "memory_mb must be greater than zero",
            Self::ZeroDisk => "disk_mb must be greater than zero",
            Self::ResourceLimitExceeded(resource) => {
                return write!(f, "{resource} exceeds the supplied host limit")
            }
            Self::TooManyInboundPorts => "inbound port count exceeds the supplied host limit",
            Self::InvalidInboundPort => "inbound port must be greater than zero",
            Self::DuplicateInboundPort => "duplicate inbound port and protocol",
            Self::TooManyOutboundDestinations => {
                "outbound destination count exceeds the supplied host limit"
            }
            Self::InvalidOutboundDestination => {
                "invalid or duplicate restricted outbound destination"
            }
            Self::InvalidStorageRequest => {
                "volume_count must be at most 16 and requires persistent storage when positive"
            }
        })
    }
}

impl std::error::Error for ManifestError {}

impl WorkloadManifest {
    pub fn validate(&self, limits: HostExecutionLimits) -> Result<(), ManifestError> {
        if self.schema_version != 1 {
            return Err(ManifestError::UnsupportedSchemaVersion);
        }
        if self.workload_id.is_empty()
            || self.workload_id.len() > 64
            || !self
                .workload_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ManifestError::InvalidWorkloadId);
        }

        if self.resources.cpu_millis == 0 {
            return Err(ManifestError::ZeroCpu);
        }
        if self.resources.memory_mb == 0 {
            return Err(ManifestError::ZeroMemory);
        }
        if self.resources.disk_mb == 0 {
            return Err(ManifestError::ZeroDisk);
        }
        if self.resources.cpu_millis > limits.max_cpu_millis {
            return Err(ManifestError::ResourceLimitExceeded("cpu_millis"));
        }
        if self.resources.memory_mb > limits.max_memory_mb {
            return Err(ManifestError::ResourceLimitExceeded("memory_mb"));
        }
        if self.resources.disk_mb > limits.max_disk_mb {
            return Err(ManifestError::ResourceLimitExceeded("disk_mb"));
        }
        if self.resources.gpu_vram_mb > limits.max_gpu_vram_mb {
            return Err(ManifestError::ResourceLimitExceeded("gpu_vram_mb"));
        }

        if self.network.inbound.len() > limits.max_inbound_ports {
            return Err(ManifestError::TooManyInboundPorts);
        }
        let mut ports = HashSet::new();
        for entry in &self.network.inbound {
            if entry.port == 0 {
                return Err(ManifestError::InvalidInboundPort);
            }
            if !ports.insert((entry.port, entry.protocol)) {
                return Err(ManifestError::DuplicateInboundPort);
            }
        }

        if let OutboundPolicy::Restricted { destinations } = &self.network.outbound {
            if destinations.len() > limits.max_outbound_destinations {
                return Err(ManifestError::TooManyOutboundDestinations);
            }
            let mut unique = HashSet::new();
            for destination in destinations {
                let normalized = destination.trim();
                if normalized.is_empty()
                    || normalized.len() > 253
                    || normalized.contains('*')
                    || normalized.contains('/')
                    || normalized.contains('@')
                    || normalized.chars().any(char::is_whitespace)
                    || !normalized.contains('.')
                {
                    return Err(ManifestError::InvalidOutboundDestination);
                }
                if !unique.insert(normalized.to_ascii_lowercase()) {
                    return Err(ManifestError::InvalidOutboundDestination);
                }
            }
        }

        if self.storage.volume_count > 16
            || (!self.storage.persistent && self.storage.volume_count > 0)
        {
            return Err(ManifestError::InvalidStorageRequest);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> HostExecutionLimits {
        HostExecutionLimits {
            max_cpu_millis: 8_000,
            max_memory_mb: 16_384,
            max_disk_mb: 100_000,
            max_gpu_vram_mb: 24_576,
            max_inbound_ports: 8,
            max_outbound_destinations: 16,
        }
    }

    fn valid_manifest() -> WorkloadManifest {
        WorkloadManifest {
            schema_version: 1,
            workload_id: "tenant-app_01".into(),
            runtime: RuntimeRequirement::Wasm,
            resources: ResourceRequest {
                cpu_millis: 1_000,
                memory_mb: 512,
                disk_mb: 1_024,
                gpu_vram_mb: 0,
            },
            network: NetworkRequest::default(),
            storage: StorageRequest {
                persistent: false,
                volume_count: 0,
            },
            privacy: PrivacyProfile::Standard,
        }
    }

    #[test]
    fn accepts_valid_minimal_wasm_request() {
        assert_eq!(valid_manifest().validate(limits()), Ok(()));
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let mut manifest = valid_manifest();
        manifest.schema_version = 2;
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::UnsupportedSchemaVersion)
        );
    }

    #[test]
    fn rejects_zero_and_excessive_resources() {
        let mut manifest = valid_manifest();
        manifest.resources.cpu_millis = 0;
        assert_eq!(manifest.validate(limits()), Err(ManifestError::ZeroCpu));

        manifest.resources.cpu_millis = 9_000;
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::ResourceLimitExceeded("cpu_millis"))
        );
    }

    #[test]
    fn rejects_duplicate_and_zero_inbound_ports() {
        let mut manifest = valid_manifest();
        manifest.network.inbound = vec![
            InboundPort {
                port: 8080,
                protocol: TransportProtocol::Tcp,
            },
            InboundPort {
                port: 8080,
                protocol: TransportProtocol::Tcp,
            },
        ];
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::DuplicateInboundPort)
        );

        manifest.network.inbound[0].port = 0;
        manifest.network.inbound.truncate(1);
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::InvalidInboundPort)
        );
    }

    #[test]
    fn outbound_is_disabled_by_default_and_rejects_wildcards() {
        let mut manifest = valid_manifest();
        assert_eq!(manifest.network.outbound, OutboundPolicy::Disabled);

        manifest.network.outbound = OutboundPolicy::Restricted {
            destinations: vec!["*.example.com".into()],
        };
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::InvalidOutboundDestination)
        );
    }

    #[test]
    fn accepts_restricted_outbound_domain_declarations() {
        let mut manifest = valid_manifest();
        manifest.network.outbound = OutboundPolicy::Restricted {
            destinations: vec!["api.example.com".into()],
        };
        assert_eq!(manifest.validate(limits()), Ok(()));
    }

    #[test]
    fn rejects_ephemeral_storage_with_persistent_volumes() {
        let mut manifest = valid_manifest();
        manifest.storage.volume_count = 1;
        assert_eq!(
            manifest.validate(limits()),
            Err(ManifestError::InvalidStorageRequest)
        );
    }

    #[test]
    fn rejects_unknown_json_fields() {
        let json = r#"{
            "schema_version":1,
            "workload_id":"app",
            "runtime":"wasm",
            "resources":{"cpu_millis":1000,"memory_mb":512,"disk_mb":1024},
            "network":{"inbound":[],"outbound":"disabled"},
            "storage":{"persistent":false,"volume_count":0},
            "privacy":"standard",
            "run_as_root":true
        }"#;
        assert!(serde_json::from_str::<WorkloadManifest>(json).is_err());
    }
}
