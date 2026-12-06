use crate::manifest::{HostExecutionLimits, WorkloadManifest};
use serde::de::DeserializeOwned;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub(super) const USAGE: &str =
    "Usage: decentralhost check-manifest <manifest.json> --limits <host-limits.json>";
const MAX_FILE_BYTES: u64 = 64 * 1024;

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    let manifest_path = args.next().ok_or(USAGE)?;
    if args.next().as_deref() != Some(OsStr::new("--limits")) {
        return Err(USAGE.into());
    }
    let limits_path = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let manifest: WorkloadManifest = read_json(Path::new(&manifest_path))?;
    let limits: HostExecutionLimits = read_json(Path::new(&limits_path))?;
    manifest.validate(limits).map_err(|e| e.to_string())?;
    println!(
        "Workload {} fits the supplied limits.",
        manifest.workload_id
    );
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{} exceeds the 64 KiB limit", path.display()));
    }
    // UTF-8 files saved by Windows editors may start with a BOM.
    serde_json::from_slice(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes))
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))
}
