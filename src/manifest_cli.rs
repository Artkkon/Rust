use crate::manifest::{
    HostExecutionLimits, RuntimeRequirement, TransportProtocol, WorkloadManifest,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use wasmparser::{types::EntityType, ValType, Validator};

#[cfg(any(windows, target_os = "linux"))]
mod consume;
mod review;

pub(super) const USAGE: &str =
    "Usage: decentralhost check-manifest <manifest.json> --limits <host-limits.json> [--wasm <module.wasm> [--expect-sha256 <manifest-hex> <wasm-hex> [--review-host <peer-id> --offers <snapshot.json> [--issue-challenge --consent-store <directory> | [--challenge <file>] [--consume-local <ticket> --consent-store <directory>]]]]]";
const MAX_WASM_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 64 * 1024;

fn parse_sha256(value: OsString) -> Result<[u8; 32], String> {
    let invalid = "Expected a SHA-256 digest of exactly 64 hexadecimal digits";
    let mut digest = [0; 32];
    hex::decode_to_slice(value.to_str().ok_or(invalid)?, &mut digest).map_err(|_| invalid)?;
    Ok(digest)
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), String> {
    let manifest_path = args.next().ok_or(USAGE)?;
    if args.next().as_deref() != Some(OsStr::new("--limits")) {
        return Err(USAGE.into());
    }
    let limits_path = args.next().ok_or(USAGE)?;
    let wasm_path = match args.next() {
        None => None,
        Some(flag) if flag == "--wasm" => Some(args.next().ok_or(USAGE)?),
        _ => return Err(USAGE.into()),
    };
    let expected = match args.next() {
        None => None,
        Some(flag) if wasm_path.is_some() && flag == "--expect-sha256" => Some((
            parse_sha256(args.next().ok_or(USAGE)?)?,
            parse_sha256(args.next().ok_or(USAGE)?)?,
        )),
        _ => return Err(USAGE.into()),
    };
    let review = match args.next() {
        None => None,
        Some(flag) if expected.is_some() && flag == "--review-host" => {
            let peer = args.next().ok_or(USAGE)?;
            if args.next().as_deref() != Some(OsStr::new("--offers")) {
                return Err(USAGE.into());
            }
            Some((peer, args.next().ok_or(USAGE)?))
        }
        _ => return Err(USAGE.into()),
    };
    #[cfg(any(windows, target_os = "linux"))]
    let mut args = args.peekable();
    #[cfg(any(windows, target_os = "linux"))]
    let challenge = if review.is_some() && args.next_if(|s| s == "--challenge").is_some() {
        Some(args.next().ok_or(USAGE)?)
    } else {
        None
    };
    #[cfg(any(windows, target_os = "linux"))]
    let mut issue_store = None;
    #[cfg(any(windows, target_os = "linux"))]
    let consume = match args.next() {
        Some(flag) if review.is_some() && challenge.is_none() && flag == "--issue-challenge" => {
            if args.next().as_deref() != Some(OsStr::new("--consent-store")) {
                return Err(USAGE.into());
            }
            issue_store = Some(args.next().ok_or(USAGE)?);
            None
        }
        None => None,
        Some(flag) if review.is_some() && flag == "--consume-local" => {
            let ticket = args.next().ok_or(USAGE)?;
            if args.next().as_deref() != Some(OsStr::new("--consent-store")) {
                return Err(USAGE.into());
            }
            Some((ticket, args.next().ok_or(USAGE)?))
        }
        _ => return Err(USAGE.into()),
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let (manifest, manifest_bytes): (WorkloadManifest, _) = read_json(Path::new(&manifest_path))?;
    let (limits, _): (HostExecutionLimits, _) = read_json(Path::new(&limits_path))?;
    manifest.validate(limits).map_err(|e| e.to_string())?;
    if let Some(path) = wasm_path {
        if manifest.runtime != RuntimeRequirement::Wasm
            || !manifest
                .network
                .inbound
                .iter()
                .any(|p| p.protocol == TransportProtocol::Tcp)
        {
            return Err("HTTP check requires a wasm manifest with an inbound TCP port".into());
        }
        let wasm = read_bounded(Path::new(&path), MAX_WASM_BYTES, "16 MiB")?;
        let manifest_hash: [u8; 32] = Sha256::digest(&manifest_bytes).into();
        let wasm_hash: [u8; 32] = Sha256::digest(&wasm).into();
        if let Some((expected_manifest, expected_wasm)) = expected {
            if manifest_hash != expected_manifest {
                return Err("Manifest SHA256 mismatch".into());
            }
            if wasm_hash != expected_wasm {
                return Err("WASM SHA256 mismatch".into());
            }
        }
        check_http_module(&wasm, manifest.resources.memory_mb)?;
        if let Some((peer, snapshot)) = review {
            #[cfg(any(windows, target_os = "linux"))]
            let ticket = consume
                .as_ref()
                .map(|(file, _)| consume::load(Path::new(file)))
                .transpose()?;
            #[cfg(not(any(windows, target_os = "linux")))]
            let ticket: Option<crate::local_consent::Ticket> = None;
            let report = review::render(
                &peer,
                Path::new(&snapshot),
                &manifest,
                wasm.len(),
                manifest_hash,
                wasm_hash,
                ticket.as_ref().map(|t| (t.grant.id, t.grant.reviewed)),
            )?;
            #[cfg(any(windows, target_os = "linux"))]
            if let Some(store) = issue_store {
                println!("{}", consume::issue(Path::new(&store), &report)?);
                return Ok(());
            }
            #[cfg(any(windows, target_os = "linux"))]
            let report = if let Some(file) = challenge {
                consume::attach(report, Path::new(&file))?
            } else {
                report
            };
            let report =
                serde_json::to_string_pretty(&report).map_err(|_| "Cannot format review")?;
            #[cfg(any(windows, target_os = "linux"))]
            if let (Some(ticket), Some((_, store))) = (ticket, consume) {
                consume::once(Path::new(&store), &ticket, &report)?;
                println!("Local review consumed once. No deployment, payment or execution.");
                return Ok(());
            }
            println!("{report}");
            return Ok(());
        }
        if expected.is_some() {
            println!("Both SHA256 fingerprints match the supplied values.");
        }
        println!("Static HTTP interface checked. No module executed or placement authorized.");
        println!("manifest SHA256 {}", hex::encode(manifest_hash));
        println!("wasm SHA256 {}", hex::encode(wasm_hash));
    }
    println!(
        "Workload {} fits the supplied limits.",
        manifest.workload_id
    );
    Ok(())
}

fn read_bounded(path: &Path, limit: u64, label: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} exceeds the {label} limit", path.display()));
    }
    Ok(bytes)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<(T, Vec<u8>), String> {
    let bytes = read_bounded(path, MAX_FILE_BYTES, "64 KiB")?;
    // UTF-8 files saved by Windows editors may start with a BOM.
    let value = serde_json::from_slice(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes))
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))?;
    Ok((value, bytes))
}

// Match runtime.rs without instantiating the guest, even if it has a start function.
fn check_http_module(bytes: &[u8], memory_mb: u32) -> Result<(), String> {
    let engine = crate::runtime::sandbox_engine()?;
    wasmtime::Module::validate(&engine, bytes)
        .map_err(|_| "Invalid or unsupported binary WASM module")?;
    let validated = Validator::new()
        .validate_all(bytes)
        .map_err(|_| "Unsupported WASM interface")?;
    let types = validated.as_ref();
    if types
        .core_imports()
        .ok_or("Expected a core module")?
        .next()
        .is_some()
    {
        return Err("HTTP modules must have no imports".into());
    }
    // Include unexported tables too. A larger declared maximum is fine,
    // the store limiter enforces growth once the workload is running.
    if types.table_count() as usize > crate::runtime::SANDBOX_MAX_TABLES {
        return Err("Too many WASM tables for the HTTP sandbox".into());
    }
    for i in 0..types.table_count() {
        if types.table_at(i).initial > crate::runtime::SANDBOX_MAX_TABLE_ELEMENTS as u64 {
            return Err("Initial WASM table exceeds the HTTP sandbox limit".into());
        }
    }
    let mut memory = false;
    let mut handler = false;
    for (name, export) in types.core_exports().ok_or("Expected a core module")? {
        match (name, export) {
            ("memory", EntityType::Memory(m)) => {
                if types.memory_count() != 1
                    || m.shared
                    || m.memory64
                    || m.page_size_log2.is_some()
                    || m.initial == 0
                {
                    return Err("Expected one nonempty private wasm32 memory".into());
                }
                // Standard WASM pages are 64 KiB, so 16 pages fit in one MiB.
                if m.initial > u64::from(memory_mb) * 16 {
                    return Err("Initial WASM memory exceeds manifest memory_mb".into());
                }
                memory = true;
            }
            ("handle_http", EntityType::Func(id)) => {
                let f = types[id].unwrap_func();
                handler = f.params() == [ValType::I32] && f.results() == [ValType::I64];
            }
            _ => {}
        }
    }
    if !memory || !handler {
        return Err("Expected exports memory and handle_http(i32) -> i64".into());
    }
    Ok(())
}
