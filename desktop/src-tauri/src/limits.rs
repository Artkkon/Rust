//! Pure preview command. No paths, process handles, host state or network access.
use crate::manifest::{HostExecutionLimits, ManifestError, WorkloadManifest};

const MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Check {
    Fits,
    Exceeded {
        resource: &'static str,
        requested: u64,
        limit: u64,
    },
    InvalidLimits,
    InvalidManifest,
}

#[tauri::command]
pub(crate) fn check_draft_limits(draft: &str, limits: &str) -> Check {
    if draft.len() > MAX_BYTES {
        return Check::InvalidManifest;
    }
    if limits.len() > MAX_BYTES {
        return Check::InvalidLimits;
    }
    let Ok(manifest) = serde_json::from_str::<WorkloadManifest>(draft) else {
        return Check::InvalidManifest;
    };
    let Ok(bounds) = serde_json::from_str::<HostExecutionLimits>(limits) else {
        return Check::InvalidLimits;
    };
    let r = &manifest.resources;
    let exceeded = |resource, requested, limit| Check::Exceeded {
        resource,
        requested,
        limit,
    };
    match manifest.validate(bounds) {
        Ok(()) => Check::Fits,
        Err(ManifestError::ResourceLimitExceeded("cpu_millis")) => {
            exceeded("cpu", r.cpu_millis.into(), bounds.max_cpu_millis.into())
        }
        Err(ManifestError::ResourceLimitExceeded("memory_mb")) => {
            exceeded("memory", r.memory_mb.into(), bounds.max_memory_mb.into())
        }
        Err(ManifestError::ResourceLimitExceeded("disk_mb")) => {
            exceeded("disk", r.disk_mb.into(), bounds.max_disk_mb.into())
        }
        Err(ManifestError::ResourceLimitExceeded("gpu_vram_mb")) => {
            exceeded("vram", r.gpu_vram_mb.into(), bounds.max_gpu_vram_mb.into())
        }
        Err(ManifestError::TooManyInboundPorts) => exceeded(
            "ports",
            manifest.network.inbound.len() as u64,
            bounds.max_inbound_ports as u64,
        ),
        // The editor always disables outbound connections.
        Err(_) => Check::InvalidManifest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DRAFT: &str = include_str!("../../../examples/manifests/web.json");
    const LIMITS: &str = include_str!("../../../examples/manifests/host-limits.json");

    #[test]
    fn exact_limits_fit_and_shortfalls_match_the_cli_validator() {
        let mut fields: serde_json::Value = serde_json::from_str(LIMITS).unwrap();
        for (field, resource, amount) in [
            ("max_cpu_millis", "cpu", 500),
            ("max_memory_mb", "memory", 256),
            ("max_disk_mb", "disk", 128),
            ("max_inbound_ports", "ports", 1),
        ] {
            fields[field] = amount.into();
            assert_eq!(check_draft_limits(DRAFT, &fields.to_string()), Check::Fits);
            fields[field] = (amount - 1).into();
            assert_eq!(
                check_draft_limits(DRAFT, &fields.to_string()),
                Check::Exceeded {
                    resource,
                    requested: amount,
                    limit: amount - 1
                }
            );
            fields[field] = amount.into();
        }
    }

    #[test]
    fn malformed_or_oversized_input_cannot_report_success() {
        for invalid in [
            "{}",
            "null",
            "bad",
            &LIMITS.replace("{", "{\"max_memory_mb\":1,"),
            &LIMITS.replace("{", "{\"extra\":1,"),
        ] {
            assert_eq!(check_draft_limits(DRAFT, invalid), Check::InvalidLimits);
        }
        let padded = LIMITS.to_owned() + &" ".repeat(MAX_BYTES - LIMITS.len());
        assert_eq!(check_draft_limits(DRAFT, &padded), Check::Fits);
        assert_eq!(
            check_draft_limits(DRAFT, &(padded + " ")),
            Check::InvalidLimits
        );
        assert_eq!(check_draft_limits("{}", LIMITS), Check::InvalidManifest);
        assert_eq!(
            check_draft_limits(&" ".repeat(MAX_BYTES + 1), LIMITS),
            Check::InvalidManifest
        );
    }
}
