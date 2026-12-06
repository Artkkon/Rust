use std::path::Path;
use std::process::{Command, Output};

const MANIFEST: &str = include_str!("../examples/manifests/web.json");
const LIMITS: &str = include_str!("../examples/manifests/host-limits.json");

fn check(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(dir)
        .args([
            "check-manifest",
            "workload.json",
            "--limits",
            "host limits.json",
        ])
        .output()
        .unwrap()
}

fn assert_rejected(output: Output, message: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains(message), "unexpected diagnostic: {error}");
}

#[test]
fn example_validates_locally_and_respects_the_supplied_limits() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("workload.json"),
        format!("\u{feff}{MANIFEST}"),
    )
    .unwrap();
    let limits_path = dir.path().join("host limits.json");
    std::fs::write(&limits_path, LIMITS).unwrap();
    let output = check(dir.path());
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(String::from_utf8_lossy(&output.stdout).contains("web-demo"));
    assert_eq!(dir.path().read_dir().unwrap().count(), 2);

    let mut limits: serde_json::Value = serde_json::from_str(LIMITS).unwrap();
    limits["max_memory_mb"] = 255.into();
    std::fs::write(limits_path, limits.to_string()).unwrap();
    assert_rejected(
        check(dir.path()),
        "memory_mb exceeds the supplied host limit",
    );
}

#[test]
fn rejects_unknown_nested_fields_and_missing_or_invalid_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("workload.json");
    let limits_path = dir.path().join("host limits.json");
    std::fs::write(&path, MANIFEST).unwrap();
    assert_rejected(check(dir.path()), "Cannot read host limits.json");
    std::fs::write(&limits_path, "{}").unwrap();
    assert_rejected(check(dir.path()), "missing field");
    std::fs::write(&limits_path, LIMITS).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
    manifest["runtime"] = serde_json::json!({"micro_vm": {"guest_os": "debian", "ignored": true}});
    std::fs::write(&path, manifest.to_string()).unwrap();
    assert_rejected(check(dir.path()), "unknown field");
    manifest["runtime"] = "wasm".into();
    manifest["network"]["outbound"] =
        serde_json::json!({"restricted": {"destinations": [], "ignored": true}});
    std::fs::write(path, manifest.to_string()).unwrap();
    assert_rejected(check(dir.path()), "unknown field");
}

#[test]
fn enforces_the_byte_limit_on_both_files() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("workload.json");
    let limits = dir.path().join("host limits.json");
    let mut bytes = MANIFEST.as_bytes().to_vec();
    bytes.resize(64 * 1024, b' ');
    std::fs::write(&manifest, &bytes).unwrap();
    std::fs::write(&limits, LIMITS).unwrap();
    assert!(check(dir.path()).status.success());
    bytes.push(b' ');
    std::fs::write(&manifest, &bytes).unwrap();
    assert_rejected(check(dir.path()), "workload.json exceeds the 64 KiB limit");
    std::fs::write(&manifest, MANIFEST).unwrap();
    std::fs::write(limits, bytes).unwrap();
    assert_rejected(
        check(dir.path()),
        "host limits.json exceeds the 64 KiB limit",
    );
}

#[test]
fn requires_both_paths_and_rejects_extra_arguments() {
    for args in [
        &["check-manifest"][..],
        &["check-manifest", "workload.json"],
        &["check-manifest", "workload.json", "--limits"],
        &["check-manifest", "workload.json", "--other", "limits.json"],
        &[
            "check-manifest",
            "workload.json",
            "--limits",
            "limits.json",
            "extra",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rust"))
            .args(args)
            .output()
            .unwrap();
        assert_rejected(output, "Usage:");
    }
}
