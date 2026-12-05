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
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: dh-owner verify-descriptor <DHTI-v2-file>";
    if args.next().as_deref() != Some(std::ffi::OsStr::new("verify-descriptor")) {
        return Err(usage);
    }
    let path = args.next().ok_or(usage)?;
    if args.next().is_some() {
        return Err(usage);
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot open descriptor")?;
    let mut bytes = Vec::with_capacity(BUNDLE_LEN + 1);
    file.take((BUNDLE_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read descriptor")?;
    let descriptor = TenantRecoveryBundleV2::from_bytes(&bytes)?;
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
