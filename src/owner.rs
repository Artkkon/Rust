#[cfg(windows)]
mod owner_windows;
#[cfg(windows)]
mod user_dpapi;
#[cfg(target_os = "linux")]
mod user_secret_service;
#[cfg(any(windows, target_os = "linux"))]
mod owner_device;
#[cfg(any(windows, target_os = "linux"))]
mod repair_device_state;
#[cfg(any(windows, target_os = "linux"))]
mod process_lock;
mod owner_vault;
mod local_consent;
#[cfg(any(windows, target_os = "linux"))]
mod owner_consent;
mod owner_key_registry;
mod owner_rotation;
mod owner_data;
mod dhdr_format;
mod demo_payload_auth;
mod demo_payload_wire;
mod demo_payload_session;
mod demo_payload_transport;
mod demo_payload_owner;
mod owner_rotation_inventory;
mod owner_rotation_decision;
mod replica_readiness;
mod replica_grant;
mod replica_membership;
mod replica_transition;
#[cfg(any(windows, target_os = "linux"))]
mod replica_repair_vote;
mod replica_operation;
mod replica_session;
mod replica_receipt;
mod replica_batch;
#[cfg(all(test, any(windows, target_os = "linux")))]
#[path = "dhrp_physical/owner.rs"]
mod dhrp_physical;
mod replica_lab;
mod replica_fetch_auth;
mod replica_fetch_session;
mod owner_readiness_quorum;
mod signed_owner_envelope;
mod owner_file_access;
#[cfg(target_os = "linux")]
mod owner_file_linux;
#[cfg(windows)]
mod owner_file_windows;
#[cfg(windows)]
mod private_file_windows;
mod privacy_profile;
mod tenant_derivation;
mod tenant_identity;
mod tenant_identity_recovery;
mod tenant_recovery;
mod workload_envelope;
mod workload_keys;

use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use tenant_identity_recovery::{TenantRecoveryBundleV2, BUNDLE_LEN};
use tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};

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

fn ensure_destination_is_new(path: &Path) -> Result<(), &'static str> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err("descriptor destination already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect descriptor destination"),
    }
}

fn create_identity(path: &Path, slot: u32) -> Result<(), &'static str> {
    ensure_destination_is_new(path)?;
    let descriptor = {
        let (phrase, passphrase) = recovery_input()?;
        TenantRecoveryBundleV2::create(&phrase, &passphrase, slot)?
    };
    eprintln!("Confirm the backup by entering the recovery phrase and passphrase again.");
    let (phrase, passphrase) = recovery_input()?;
    verify_and_save_identity(path, &descriptor, &phrase, &passphrase)
}

fn generate_identity(path: &Path, slot: u32) -> Result<(), &'static str> {
    ensure_destination_is_new(path)?;
    if !std::io::stdout().is_terminal() {
        return Err("generate-identity requires an interactive terminal to protect recovery words");
    }

    let (phrase, passphrase) = {
        let phrase = RecoveryPhrase::generate()?;
        let words = phrase.words_for_backup();
        {
            let mut output = std::io::stdout().lock();
            writeln!(
                output,
                "Write down this 24-word recovery phrase and keep it offline:"
            )
            .and_then(|_| writeln!(output, "{}", words.as_str()))
            .and_then(|_| output.flush())
            .map_err(|_| "cannot display recovery phrase")?;
        }
        drop(words);
        let passphrase = RecoveryPassphrase::new(
            rpassword::prompt_password("Choose a BIP-39 passphrase (Enter for empty): ")
                .map_err(|_| "cannot read BIP-39 passphrase from terminal")?,
        );
        (phrase, passphrase)
    };

    let descriptor = TenantRecoveryBundleV2::create(&phrase, &passphrase, slot)?;
    drop(phrase);
    drop(passphrase);
    eprintln!("Confirm the backup by entering the recovery phrase and passphrase again.");
    let (confirmed_phrase, confirmed_passphrase) = recovery_input()?;
    verify_and_save_identity(path, &descriptor, &confirmed_phrase, &confirmed_passphrase)
}

fn verify_and_save_identity(
    path: &Path,
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
) -> Result<(), &'static str> {
    descriptor.verify_recovery(phrase, passphrase)?;
    save_new_descriptor(path, descriptor)?;
    println!(
        "DHTI v2 fingerprint: {}",
        hex::encode(descriptor.fingerprint())
    );
    Ok(())
}

fn protect_process() -> Result<(), &'static str> {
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
    Ok(())
}

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: dh-owner approve-local-review or approve-peer-review (Windows/Linux) or dh-owner generate-identity <file> <tenant-slot> or dh-owner create-identity <file> <tenant-slot> or dh-owner verify-descriptor <file> [--expect-fingerprint <hex>] or dh-owner verify-recovery <file> --expect-fingerprint <hex>; workload key commands: init-vault-directory <new-directory>, create-workload-key, verify-workload-key, register-workload-key, verify-registered-key, seal-owner-payload, open-owner-payload, prepare-key-rotation, verify-prepared-rotation, stage-rotation-data, sign-rotation-inventory, verify-rotation-inventory, select-key-rotation, verify-rotation-decision, request-replica-readiness, verify-replica-readiness, replica-readiness-status, collect-replica-readiness and verify-readiness-aggregate; Windows/Linux device custody: enroll-device <descriptor> <new-private-file> --expect-fingerprint <32 hex>, verify-device <descriptor> <private-file> --expect-fingerprint <32 hex> --expect-device-key <64 hex>";
    let verify_recovery = match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("create-identity") => {
            let path = args.next().ok_or(usage)?;
            let slot = args.next().and_then(|value| value.to_str()?.parse::<u32>().ok())
                .filter(|slot| *slot < (1 << 31))
                .ok_or("tenant slot must be an integer from 0 through 2147483647")?;
            if args.next().is_some() { return Err(usage); }
            return create_identity(Path::new(&path), slot);
        }
        Some("generate-identity") => {
            let path = args.next().ok_or(usage)?;
            let slot = args
                .next()
                .and_then(|value| value.to_str()?.parse::<u32>().ok())
                .filter(|slot| *slot < (1 << 31))
                .ok_or("tenant slot must be an integer from 0 through 2147483647")?;
            if args.next().is_some() {
                return Err(usage);
            }
            return generate_identity(Path::new(&path), slot);
        }
        Some("init-vault-directory") => {
            let path = args.next().ok_or(usage)?;
            if args.next().is_some() { return Err(usage); }
            owner_file_access::init_private_directory(Path::new(&path))?;
            println!("Private owner vault directory created.");
            return Ok(());
        }
        #[cfg(any(windows, target_os = "linux"))]
        Some(command @ ("approve-local-review" | "approve-peer-review")) => {
            return owner_consent::run(args, command == "approve-peer-review");
        }
        Some(command @ ("enroll-device" | "verify-device")) => {
            #[cfg(any(windows, target_os = "linux"))]
            return owner_device::run(args, command == "enroll-device");
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = command;
                return Err("OS-protected tenant device custody is supported on Windows and Linux only; no raw-key fallback");
            }
        }
        Some("create-workload-key") => return owner_vault::run(args, true),
        Some("verify-workload-key") => return owner_vault::run(args, false),
        Some("register-workload-key") => return owner_vault::run_registered(args, true),
        Some("verify-registered-key") => return owner_vault::run_registered(args, false),
        Some("seal-owner-payload") => return owner_vault::run_payload(args, true),
        Some("open-owner-payload") => return owner_vault::run_payload(args, false),
        Some("prepare-key-rotation") => return owner_vault::run_rotation(args, true),
        Some("verify-prepared-rotation") => return owner_vault::run_rotation(args, false),
        Some("stage-rotation-data") => return owner_vault::run_stage_data(args),
        Some("sign-rotation-inventory") => return owner_vault::run_inventory(args, true),
        Some("verify-rotation-inventory") => return owner_vault::run_inventory(args, false),
        Some("select-key-rotation") => return owner_vault::run_decision(args, true),
        Some("verify-rotation-decision") => return owner_vault::run_decision(args, false),
        Some("request-replica-readiness") => return owner_vault::run_readiness_request(args),
        Some("replica-readiness-status") => return owner_vault::run_readiness_status(args),
        Some("collect-replica-readiness") => return owner_vault::run_readiness_aggregate(args, true),
        Some("verify-readiness-aggregate") => return owner_vault::run_readiness_aggregate(args, false),
        Some("verify-replica-readiness") => {
            let request = args.next().ok_or("missing readiness request")?;
            let receipt = args.next().ok_or("missing readiness receipt")?;
            if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-request-hash")) {
                return Err("verify-replica-readiness <request> <receipt> --expect-request-hash <64 hex>");
            }
            let pin = replica_readiness::hash_arg(&args.next().ok_or("missing trusted request hash")?)?;
            if args.next().is_some() { return Err("unexpected readiness arguments"); }
            let request = replica_readiness::Request::load(Path::new(&request), &pin)?;
            replica_readiness::verify_file(&request, Path::new(&receipt))?;
            println!("Replica ciphertext-readiness signature verified. No distributed commitment or activation.");
            return Ok(());
        }
        Some("demo-dhpf-transfer") => return demo_payload_owner::run(args),
        Some("demo-dhrp-send") => return demo_payload_owner::run_replica(args),
        Some("demo-dhrp-multi-send") => return demo_payload_owner::run_multi(args),
        Some("demo-dhrp-multi-verify") => return replica_batch::run_verify_saved(args),
        Some("demo-dhrp-repair-plan") => return replica_batch::run_repair_plan(args),
        Some("demo-dhrp-repair-draft") => return replica_batch::run_repair_draft(args),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-device-state") => return repair_device_state::run(args),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-authorize") => return replica_batch::authorization::run(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-authorization") => return replica_batch::authorization::run(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-challenge") => return replica_batch::authorization::candidate(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-candidate") => return replica_batch::authorization::candidate(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-transfer-ticket") => return replica_batch::authorization::transfer(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-staging") => return replica_batch::authorization::transfer(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-fresh-challenge") => return replica_readiness::repair_candidate::reservation::staging::fresh::owner(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-fresh-verify") => return replica_readiness::repair_candidate::reservation::staging::fresh::owner(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-prepare-transition") => return replica_batch::authorization::transition_intent::run(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-transition-intent") => return replica_batch::authorization::transition_intent::run(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-prepare-proposal") => return replica_batch::authorization::transition_intent::run_proposal(args, true),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-proposal") => return replica_batch::authorization::transition_intent::run_proposal(args, false),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-audit-proposal") => return replica_batch::authorization::transition_intent::audit_proposal(args),
        Some("demo-dhrp-repair-audit-proposal-quorum") => return replica_batch::authorization::transition_intent::audit_proposal_quorum(args),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-authorize-ballot") => return replica_batch::authorization::transition_intent::authorize_ballot(args),
        #[cfg(any(windows, target_os = "linux"))]
        Some("demo-dhrp-repair-verify-quorum") => return replica_repair_vote::lab::verify_quorum(args),
        Some("demo-dhrf-fetch") => return demo_payload_owner::run_fetch(args),
        Some("demo-dhrf-multi-fetch") => return demo_payload_owner::run_multi_fetch(args),
        Some("demo-dhrp-verify-receipt") => return replica_lab::verify_saved(args),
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

fn write_readiness_json(
    out: &mut impl Write,
    result: Result<owner_readiness_quorum::Summary, &'static str>,
) -> ExitCode {
    // Never serialize diagnostics, paths, pins or partially verified counts.
    let (value, code) = match result {
        Ok(summary) => summary.json(),
        Err(_) => (serde_json::json!({"version": 1, "status": "error"}), 2),
    };
    if writeln!(out, "{value}").and_then(|_| out.flush()).is_err() {
        return ExitCode::from(2);
    }
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let protected = protect_process();
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("replica-readiness-status"))
        && args.next().as_deref() == Some(std::ffi::OsStr::new("--json"))
    {
        let result = protected.and_then(|_| owner_vault::readiness_json(args));
        return write_readiness_json(&mut std::io::stdout().lock(), result);
    }
    match protected.and_then(|_| run()) {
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

    #[test]
    fn concurrent_descriptor_publishers_cannot_overwrite_each_other() {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tenant.dhti");
        let bytes = hex::decode(include_str!("../tests/fixtures/dhti-v2.hex").trim()).unwrap();
        let descriptor = TenantRecoveryBundleV2::from_bytes(&bytes).unwrap();
        let start = Arc::new(Barrier::new(3));

        let first_path = path.clone();
        let first_descriptor = descriptor.clone();
        let first_start = Arc::clone(&start);
        let first = std::thread::spawn(move || {
            first_start.wait();
            save_new_descriptor(&first_path, &first_descriptor)
        });

        let second_path = path.clone();
        let second_descriptor = descriptor.clone();
        let second_start = Arc::clone(&start);
        let second = std::thread::spawn(move || {
            second_start.wait();
            save_new_descriptor(&second_path, &second_descriptor)
        });

        start.wait();
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_ne!(results[0].is_ok(), results[1].is_ok());

        let saved = std::fs::read(&path).unwrap();
        assert_eq!(saved, bytes);
        TenantRecoveryBundleV2::from_bytes(&saved).unwrap();
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn destination_preflight_rejects_existing_files_without_modifying_them() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("tenant.dhti");
        let contents = b"existing public descriptor";
        std::fs::write(&existing, contents).unwrap();

        assert_eq!(
            ensure_destination_is_new(&existing),
            Err("descriptor destination already exists")
        );
        assert_eq!(std::fs::read(&existing).unwrap(), contents);
        assert!(ensure_destination_is_new(&dir.path().join("new.dhti")).is_ok());
    }

    #[test]
    fn generated_recovery_phrase_is_confirmed_before_descriptor_publish() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tenant.dhti");
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let descriptor = TenantRecoveryBundleV2::create(&phrase, &passphrase, 7).unwrap();
        let words = phrase.words_for_backup();
        let confirmed = RecoveryPhrase::parse(words.as_str()).unwrap();

        verify_and_save_identity(&path, &descriptor, &confirmed, &passphrase).unwrap();
        let saved = TenantRecoveryBundleV2::from_bytes(&std::fs::read(path).unwrap()).unwrap();
        saved.verify_recovery(&confirmed, &passphrase).unwrap();
    }

    #[test]
    fn mismatched_recovery_confirmation_does_not_publish_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tenant.dhti");
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let descriptor = TenantRecoveryBundleV2::create(&phrase, &passphrase, 7).unwrap();
        let wrong_phrase = RecoveryPhrase::generate().unwrap();
        let wrong_passphrase = RecoveryPassphrase::new("incorrect confirmation".to_owned());

        assert!(verify_and_save_identity(&path, &descriptor, &wrong_phrase, &passphrase).is_err());
        assert!(verify_and_save_identity(&path, &descriptor, &phrase, &wrong_passphrase).is_err());
        assert!(!path.exists());
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
}
