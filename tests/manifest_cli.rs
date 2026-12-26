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
        &[
            "check-manifest",
            "workload.json",
            "--limits",
            "limits.json",
            "--wasm",
        ],
        &[
            "check-manifest",
            "workload.json",
            "--limits",
            "limits.json",
            "--wasm",
            "app.wasm",
            "extra",
        ],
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

fn check_wasm(dir: &Path) -> Output {
    check_with_args(dir, &[])
}

fn check_with_args(dir: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(dir)
        .args([
            "check-manifest",
            "workload.json",
            "--limits",
            "host limits.json",
            "--wasm",
            "app.wasm",
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn package_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("workload.json"), MANIFEST).unwrap();
    std::fs::write(dir.path().join("host limits.json"), LIMITS).unwrap();
    dir
}

const HTTP: &str = r#"(module
    (memory (export "memory") 1)
    (func (export "handle_http") (param i32) (result i64) i64.const 0)
    (func $trap unreachable) (start $trap))"#;

#[test]
fn static_review_checks_all_declared_tables_without_starting_the_guest() {
    let dir = package_dir();
    let check = |tables: &str| {
        let wasm =
            wat::parse_str(HTTP.replacen("(module", &format!("(module {tables}"), 1)).unwrap();
        std::fs::write(dir.path().join("app.wasm"), wasm).unwrap();
        check_wasm(dir.path())
    };
    assert!(check("(table 65536 funcref)").status.success());
    assert_rejected(check("(table 65537 funcref)"), "Initial WASM table");
    assert_rejected(
        check("(table 1 funcref) (table 1 funcref)"),
        "Too many WASM tables",
    );
}

#[test]
fn pins_cover_both_exact_files_and_do_not_bypass_validation() {
    use sha2::{Digest, Sha256};
    let temp = package_dir();
    let dir = temp.path();
    let wasm = wat::parse_str(HTTP).unwrap();
    let path = dir.join("app.wasm");
    std::fs::write(&path, &wasm).unwrap();
    let m = format!("{:X}", Sha256::digest(MANIFEST.as_bytes()));
    let w = format!("{:x}", Sha256::digest(&wasm));
    let verify = |a: &str, b: &str| check_with_args(dir, &["--expect-sha256", a, b]);
    let out = verify(&m, &w);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Both SHA256 fingerprints match"));
    assert_rejected(verify(&w, &m), "Manifest SHA256 mismatch");

    let manifest = dir.join("workload.json");
    std::fs::write(&manifest, format!("{MANIFEST} ")).unwrap();
    assert_rejected(verify(&m, &w), "Manifest SHA256 mismatch");
    std::fs::write(manifest, MANIFEST).unwrap();
    std::fs::write(
        &path,
        wat::parse_str(HTTP.replace("const 0", "const 1")).unwrap(),
    )
    .unwrap();
    assert_rejected(verify(&m, &w), "WASM SHA256 mismatch");
    let invalid = b"invalid";
    std::fs::write(path, invalid).unwrap();
    assert_rejected(
        verify(&m, &hex::encode(Sha256::digest(invalid))),
        "binary WASM",
    );
}

#[test]
fn pins_are_a_strict_pair_after_wasm_only() {
    let dir = package_dir();
    let good = "a".repeat(64);
    let flag = "--expect-sha256";
    let check = |args: &[&str]| check_with_args(dir.path(), args);
    for bad in [
        "".into(),
        "0".repeat(63),
        "0".repeat(65),
        "z".repeat(64),
        format!(" {good}"),
    ] {
        assert_rejected(check(&[flag, &bad, &good]), "64 hexadecimal");
        assert_rejected(check(&[flag, &good, &bad]), "64 hexadecimal");
    }
    assert_rejected(check(&[flag, &good]), "Usage:");
    assert_rejected(check(&[flag, &good, &good, flag, &good, &good]), "Usage:");
    let out = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(dir.path())
        .args([
            "check-manifest",
            "workload.json",
            "--limits",
            "host limits.json",
            flag,
            &good,
            &good,
        ])
        .output()
        .unwrap();
    assert_rejected(out, "Usage:");
}

#[test]
fn checks_exact_files_without_running_the_start_function() {
    use sha2::{Digest, Sha256};
    let dir = package_dir();
    let dir = dir.path();
    let wasm = wat::parse_str(HTTP).unwrap();
    std::fs::write(dir.join("app.wasm"), &wasm).unwrap();
    for json in [MANIFEST.to_owned(), format!("\u{feff}{MANIFEST} ")] {
        std::fs::write(dir.join("workload.json"), &json).unwrap();
        let out = check_wasm(dir);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(&format!(
            "manifest SHA256 {:x}",
            Sha256::digest(json.as_bytes())
        )));
        assert!(text.contains(&format!("wasm SHA256 {:x}", Sha256::digest(&wasm))));
        assert_eq!(dir.read_dir().unwrap().count(), 3);
    }
}

#[test]
fn rejects_incompatible_http_interfaces_and_memory() {
    let dir = package_dir();
    for (wat, reason) in [
        (HTTP.replace("handle_http", "other"), "Expected exports"),
        (HTTP.replace("param i32", "param i64"), "Expected exports"),
        (
            HTTP.replace("param i32", "param i32 i32"),
            "Expected exports",
        ),
        (HTTP.replace("i64", "i32"), "Expected exports"),
        (
            HTTP.replace("export \"memory\"", "export \"other\""),
            "Expected exports",
        ),
        (
            HTTP.replace("(module", r#"(module (import "env" "f" (func))"#),
            "no imports",
        ),
        (HTTP.replace(") 1)", ") 0)"), "nonempty"),
        (HTTP.replace(") 1)", ") 4097)"), "memory_mb"),
    ] {
        std::fs::write(dir.path().join("app.wasm"), wat::parse_str(wat).unwrap()).unwrap();
        assert_rejected(check_wasm(dir.path()), reason);
    }
}

#[test]
fn distinguishes_invalid_binary_from_valid_module_missing_http_exports() {
    let dir = package_dir();
    let path = dir.path().join("app.wasm");
    for bytes in [
        &b""[..],
        b"\0asm",
        b"\0asm\x02\0\0\0",
        b"\0asm\x01\0\0\0\x01\x80",
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert_rejected(check_wasm(dir.path()), "binary WASM");
    }
    std::fs::write(&path, b"\0asm\x01\0\0\0").unwrap();
    assert_rejected(check_wasm(dir.path()), "Expected exports");
    let exact = wat::parse_str(HTTP.replace(") 1)", ") 4096)")).unwrap();
    std::fs::write(&path, exact).unwrap();
    assert!(check_wasm(dir.path()).status.success());
}

#[test]
fn rejects_missing_text_oversized_and_mismatched_packages() {
    let dir = package_dir();
    let dir = dir.path();
    let path = dir.join("app.wasm");
    assert_rejected(check_wasm(dir), "Cannot read app.wasm");
    std::fs::write(&path, HTTP).unwrap();
    assert_rejected(check_wasm(dir), "binary WASM");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert_rejected(check_wasm(dir), "16 MiB");
    std::fs::write(&path, wat::parse_str(HTTP).unwrap()).unwrap();
    for json in [
        MANIFEST.replace("wasm", "linux_container"),
        MANIFEST.replace("tcp", "udp"),
    ] {
        std::fs::write(dir.join("workload.json"), json).unwrap();
        assert_rejected(check_wasm(dir), "inbound TCP");
    }
}

mod placement_review {
    use super::*;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn snapshot(peer: &str) -> Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let offer = json!({
            "offer_version": 7,
            "issued_at_unix": now,
            "expires_at_unix": now+3600,
            "price_per_mb_storage": 10,
            "price_per_mb_bandwidth": 5,
            "price_per_mb_ram": 20,
            "price_per_mb_vram": 150,
            "price_per_gpu_second": 50,
            "privacy_capabilities": ["confidential"],
            "workload_capabilities": ["wasm"]
        });
        let mut local = offer.clone();
        local["price_per_mb_storage"] = 999.into();
        json!({"schema_version":1,"local_offer":local,"remote_offers":{(peer):offer}})
    }

    fn review(dir: &Path, peer: &str, data: &str) -> Output {
        let wasm = wat::parse_str(HTTP).unwrap();
        std::fs::write(dir.join("app.wasm"), &wasm).unwrap();
        let file = dir.join("offers.json");
        std::fs::write(&file, data).unwrap();
        let manifest = std::fs::read(dir.join("workload.json")).unwrap();
        let output = check_with_args(
            dir,
            &[
                "--expect-sha256",
                &hex::encode(Sha256::digest(manifest)),
                &hex::encode(Sha256::digest(&wasm)),
                "--review-host",
                peer,
                "--offers",
                "offers.json",
            ],
        );
        assert_eq!(std::fs::read_to_string(file).unwrap(), data);
        assert_eq!(dir.read_dir().unwrap().count(), 4);
        output
    }

    #[test]
    fn only_selected_remote_terms_are_shown_without_claiming_admission() {
        let temp = package_dir();
        let dir = temp.path();
        let peer = libp2p::PeerId::random().to_string();
        let other = libp2p::PeerId::random().to_string();
        let mut data = snapshot(&peer);
        data["remote_offers"][&other] = data["local_offer"].clone();
        std::fs::write(
            dir.join("workload.json"),
            MANIFEST.replace("standard", "confidential"),
        )
        .unwrap();
        let render = || {
            let out = review(dir, &peer, &data.to_string());
            assert!(out.status.success(), "{:?}", out.stderr);
            assert!(!String::from_utf8_lossy(&out.stdout).contains(&other));
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        };
        let report = render();
        assert_eq!(report["status"], "local_review_only");
        assert_eq!(report["manifest"]["privacy"], "confidential");
        assert_eq!(report["attestation"], "not_checked");
        assert_eq!(report["limits_binding_to_peer"], "unverified");
        assert_eq!(report["target_peer_id"], peer);
        assert_eq!(report["offer_version"], "7");
        assert_eq!(report["store_estimate"]["storage"]["subtotal"], "10");
        assert_eq!(report["store_estimate"]["ram"]["subtotal"], "5120");
        assert_eq!(report["store_estimate"]["total"], "5130");
        assert_ne!(report["review_id"], render()["review_id"]);
    }

    #[test]
    fn rejects_missing_invalid_expired_and_ambiguous_offers() {
        let temp = package_dir();
        let peer = libp2p::PeerId::random().to_string();
        let data = snapshot(&peer);
        let run = |who: &str, body: &str| review(temp.path(), who, body);
        assert_rejected(run("bad", &data.to_string()), "PeerId");
        assert_rejected(
            run(&libp2p::PeerId::random().to_string(), &data.to_string()),
            "no remote offer",
        );
        let entry = format!("\"{peer}\":{}", data["remote_offers"][&peer]);
        let duplicate = data
            .to_string()
            .replace(&entry, &format!("{entry},{entry}"));
        assert_rejected(run(&peer, &duplicate), "ambiguous");
        let mut invalid = data.clone();
        invalid["schema_version"] = 2.into();
        assert_rejected(run(&peer, &invalid.to_string()), "version");
        let mut expired = data.clone();
        let now = expired["remote_offers"][&peer]["issued_at_unix"]
            .as_u64()
            .unwrap();
        expired["remote_offers"][&peer]["issued_at_unix"] = (now - 60).into();
        expired["remote_offers"][&peer]["expires_at_unix"] = now.into();
        assert_rejected(run(&peer, &expired.to_string()), "offer_expired");
        assert_rejected(run(&peer, &" ".repeat(8 * 1024 * 1024 + 1)), "8 MiB");
        for (field, value, reason) in [
            ("issued_at_unix", now + 3600, "offer_issued_in_future"),
            ("offer_version", 0, "invalid_offer_version"),
            ("price_per_mb_ram", u64::MAX, "exceeds u64"),
            ("price_per_mb_storage", u64::MAX, "exceeds u64"),
        ] {
            let mut bad = data.clone();
            bad["remote_offers"][&peer][field] = value.into();
            assert_rejected(run(&peer, &bad.to_string()), reason);
        }
    }

    #[test]
    fn review_requires_both_package_pins_and_snapshot_path() {
        let temp = package_dir();
        let check = |args: &[&str]| check_with_args(temp.path(), args);
        assert_rejected(
            check(&["--review-host", "peer", "--offers", "offers.json"]),
            "Usage:",
        );
        let pin = "0".repeat(64);
        assert_rejected(
            check(&["--expect-sha256", &pin, &pin, "--review-host", "peer"]),
            "Usage:",
        );
        std::fs::write(temp.path().join("app.wasm"), wat::parse_str(HTTP).unwrap()).unwrap();
        assert_rejected(
            check(&[
                "--expect-sha256",
                &pin,
                &pin,
                "--review-host",
                "peer",
                "--offers",
                "missing.json",
            ]),
            "Manifest SHA256 mismatch",
        );
    }
}
