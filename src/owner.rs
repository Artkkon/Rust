#[cfg(windows)]
mod owner_windows;
mod privacy_profile;
mod tenant_derivation;
mod tenant_identity;
mod tenant_identity_recovery;
mod tenant_recovery;
mod workload_envelope;
mod workload_keys;

use std::io::{Read, Write};
use std::path::Path;
use tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};
use std::process::ExitCode;
use tenant_identity_recovery::{TenantRecoveryBundleV2, BUNDLE_LEN};

fn recovery_input() -> Result<(RecoveryPhrase, RecoveryPassphrase), &'static str> {
    let phrase = {
        let words = zeroize::Zeroizing::new(
            rpassword::prompt_password("Recovery phrase (24 English words): ")
                .map_err(|_| "cannot read recovery phrase from terminal")?,
        );
        RecoveryPhrase::parse(&words)?
    };
    let passphrase = RecoveryPassphrase::new(
        rpassword::prompt_password("BIP-39 passphrase (Enter for empty): ")
            .map_err(|_| "cannot read passphrase from terminal")?,
    );
    Ok((phrase, passphrase))
}

fn save_new_descriptor(path: &Path, descriptor: &TenantRecoveryBundleV2) -> Result<(), &'static str> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| "cannot create temporary descriptor in destination directory")?;
    temp.write_all(&descriptor.to_bytes())
        .and_then(|_| temp.as_file().sync_all())
        .map_err(|_| "cannot write descriptor")?;
    temp.persist_noclobber(path).map_err(|error| match error.error.kind() {
        std::io::ErrorKind::AlreadyExists => "descriptor destination already exists",
        _ => "cannot publish descriptor",
    })?;
    #[cfg(unix)]
    std::fs::File::open(parent).and_then(|directory| directory.sync_all())
        .map_err(|_| "descriptor published but directory sync failed; verify the saved file")?;
    Ok(())
}

fn create_identity(path: &Path, slot: u32) -> Result<(), &'static str> {
    let descriptor = {
        let (phrase, passphrase) = recovery_input()?;
        TenantRecoveryBundleV2::create(&phrase, &passphrase, slot)?
    };
    eprintln!("Confirm the backup by entering the recovery phrase and passphrase again.");
    let (phrase, passphrase) = recovery_input()?;
    descriptor.verify_recovery(&phrase, &passphrase)?;
    save_new_descriptor(path, &descriptor)?;
    println!("DHTI v2 fingerprint: {}", hex::encode(descriptor.fingerprint()));
    Ok(())
}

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
    let usage = "usage: dh-owner create-identity <file> <tenant-slot> or dh-owner verify-descriptor <file> [--expect-fingerprint <hex>] or dh-owner verify-recovery <file> --expect-fingerprint <hex>";
    let verify_recovery = match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("create-identity") => {
            let path = args.next().ok_or(usage)?;
            let slot = args.next().and_then(|value| value.to_str()?.parse::<u32>().ok())
                .filter(|slot| *slot < (1 << 31))
                .ok_or("tenant slot must be an integer from 0 through 2147483647")?;
            if args.next().is_some() { return Err(usage); }
            return create_identity(Path::new(&path), slot);
        }
        Some("verify-descriptor") => false,
        Some("verify-recovery") => true,
        _ => return Err(usage),
    };
    let path = args.next().ok_or(usage)?;
    let expected = match args.next() {
        None if verify_recovery => return Err("verify-recovery requires --expect-fingerprint"),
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
    if verify_recovery {
        let (phrase, passphrase) = recovery_input()?;
        descriptor.verify_recovery(&phrase, &passphrase)?;
        println!("Recovery verified");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_a_complete_descriptor_and_preserves_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tenant.dhti");
        let bytes = hex::decode(include_str!("../tests/fixtures/dhti-v2.hex").trim()).unwrap();
        let descriptor = TenantRecoveryBundleV2::from_bytes(&bytes).unwrap();

        save_new_descriptor(&path, &descriptor).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::write(&path, b"existing backup").unwrap();
        assert!(save_new_descriptor(&path, &descriptor).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing backup");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
