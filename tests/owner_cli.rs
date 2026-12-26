use std::process::Command;

#[test]
fn verify_descriptor_checks_the_supplied_fingerprint() {
    let path = std::env::temp_dir().join(format!("dh-owner-cli-{:032x}", rand::random::<u128>()));
    let bytes = hex::decode(include_str!("fixtures/dhti-v2.hex").trim()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dh-owner"))
            .arg("verify-descriptor")
            .arg(&path)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    assert!(
        run(&["--expect-fingerprint", "2353934CE7D0BD324C744BF846B369F4"])
            .status
            .success()
    );
    for invalid in ["2353934ce7d0bd324c744bf846b369f5", "00", "xx"] {
        let output = run(&["--expect-fingerprint", invalid]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(!run(&["--expect-fingerprint"]).status.success());
    for (args, error) in [
        (vec![], "requires --expect-fingerprint"),
        (
            vec!["--expect-fingerprint", "2353934ce7d0bd324c744bf846b369f5"],
            "does not match",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
            .arg("verify-recovery")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(error));
        assert!(output.stdout.is_empty());
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn generate_identity_refuses_noninteractive_output_before_revealing_words() {
    let dir =
        std::env::temp_dir().join(format!("dh-owner-generate-{:032x}", rand::random::<u128>()));
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .arg("generate-identity")
        .arg(&dir)
        .arg("0")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("interactive terminal"));
    assert!(!dir.exists());
}

#[test]
fn verify_workload_key_requires_an_independent_hash_before_opening_files() {
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dh-owner"))
            .args([
                "verify-workload-key",
                "missing.dhti",
                "missing.dhwe",
                "--expect-fingerprint",
                "2353934ce7d0bd324c744bf846b369f4",
                "--workload-id",
                "0101010101010101010101010101010101010101010101010101010101010101",
                "--profile",
                "standard",
                "--manifest-hash",
                "0202020202020202020202020202020202020202020202020202020202020202",
                "--epoch",
                "1",
            ])
            .args(extra)
            .output()
            .unwrap()
    };
    for extra in [
        vec![],
        vec!["--expect-envelope-hash"],
        vec!["--expect-envelope-hash", "00"],
    ] {
        let output = run(&extra);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--expect-envelope-hash")
                || stderr.contains("invalid hex field or length")
        );
    }
}

#[test]
fn registration_rejects_noninitial_epoch_before_opening_files() {
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .args([
            "register-workload-key",
            "missing.dhti",
            "missing.dhwe",
            "--expect-fingerprint",
            "2353934ce7d0bd324c744bf846b369f4",
            "--workload-id",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--profile",
            "standard",
            "--manifest-hash",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "--epoch",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("only initial key registration"));
}

#[test]
fn registered_verification_requires_separate_freshness_argument() {
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .args([
            "verify-registered-key",
            "missing.dhti",
            "missing.dhwe",
            "--expect-fingerprint",
            "2353934ce7d0bd324c744bf846b369f4",
            "--workload-id",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--profile",
            "standard",
            "--manifest-hash",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "--epoch",
            "1",
            "--expect-checkpoint-hash",
            "0303030303030303030303030303030303030303030303030303030303030303",
            "--registry",
            "missing-registry",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--freshness"));
}

#[test]
fn rotation_selection_requires_independent_signed_report_pin() {
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .args([
            "select-key-rotation",
            "missing.dhti",
            "missing.dhwe",
            "--expect-fingerprint",
            "2353934ce7d0bd324c744bf846b369f4",
            "--workload-id",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--profile",
            "standard",
            "--manifest-hash",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "--epoch",
            "1",
            "--expect-checkpoint-hash",
            "0303030303030303030303030303030303030303030303030303030303030303",
            "--registry",
            "missing-registry",
            "--freshness",
            "missing-journal",
            "--prepared",
            "missing.dhrt",
            "--expect-prepared-hash",
            "0404040404040404040404040404040404040404040404040404040404040404",
            "--expect-inventory-hash",
            "0505050505050505050505050505050505050505050505050505050505050505",
            "--inventory",
            "missing.json",
            "--source-dir",
            "missing-source",
            "--staged-dir",
            "missing-staged",
            "--report",
            "missing.dhri",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--expect-report-hash"));
}

#[test]
fn owner_payload_open_requires_an_independent_record_hash_before_opening_files() {
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .args([
            "open-owner-payload",
            "missing.dhti",
            "missing.dhwe",
            "--expect-fingerprint",
            "2353934ce7d0bd324c744bf846b369f4",
            "--workload-id",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--profile",
            "standard",
            "--manifest-hash",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "--epoch",
            "1",
            "--expect-checkpoint-hash",
            "0303030303030303030303030303030303030303030303030303030303030303",
            "--registry",
            "missing-registry",
            "--freshness",
            "missing-journal",
            "--record-id",
            "0404040404040404040404040404040404040404040404040404040404040404",
            "--source",
            "missing.dhdr",
            "--output",
            "new.wasm",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--expect-record-hash"));
}

#[test]
fn demo_transfer_requires_checkpoint_before_opening_files_or_prompting() {
    let output = Command::new(env!("CARGO_BIN_EXE_dh-owner"))
        .args([
            "demo-dhpf-transfer",
            "missing.dhti",
            "2353934ce7d0bd324c744bf846b369f4",
            "19001",
            "fetch",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "1",
            "0202020202020202020202020202020202020202020202020202020202020202",
            "216",
            "missing.dhdr",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--expect-checkpoint-hash"));
}
