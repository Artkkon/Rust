#[cfg(windows)]
mod owner_windows;
mod privacy_profile;
mod tenant_derivation;
mod tenant_identity;
mod tenant_identity_recovery;
mod tenant_recovery;
mod workload_envelope;
mod workload_keys;

use std::io::Read;
use std::process::ExitCode;
use tenant_identity_recovery::{TenantRecoveryBundleV2, BUNDLE_LEN};

fn run() -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes an integer flag and no pointers.
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) };
        if result != 0 {
            return Err("cannot disable Linux core dumps for dh-owner");
        }
    }
    #[cfg(windows)]
    owner_windows::exclude_heap_from_error_reports()?;
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: dh-owner verify-descriptor <DHTI-v2-file> [--expect-fingerprint <32 hex digits>]";
    if args.next().as_deref() != Some(std::ffi::OsStr::new("verify-descriptor")) {
        return Err(usage);
    }
    let path = args.next().ok_or(usage)?;
    let expected = match args.next() {
        None => None,
        Some(flag) if flag == "--expect-fingerprint" => {
            let value = args.next().ok_or(usage)?;
            let invalid = "expected fingerprint must contain exactly 32 hex digits";
            let mut fingerprint = [0u8; 16];
            hex::decode_to_slice(value.to_str().ok_or(invalid)?, &mut fingerprint)
                .map_err(|_| invalid)?;
            Some(fingerprint)
        }
        Some(_) => return Err(usage),
    };
    if args.next().is_some() {
        return Err(usage);
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot open descriptor")?;
    let mut bytes = Vec::with_capacity(BUNDLE_LEN + 1);
    file.take((BUNDLE_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read descriptor")?;
    let descriptor = TenantRecoveryBundleV2::from_bytes(&bytes)?;
    if expected.as_ref().is_some_and(|pin| pin != descriptor.fingerprint()) {
        return Err("descriptor does not match the expected fingerprint");
    }
    println!("DHTI v2 fingerprint: {}", hex::encode(descriptor.fingerprint()));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
