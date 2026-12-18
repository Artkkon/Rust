use super::*;
use crate::{
    owner_file_access::{private_test_dir, publish_new_private},
    tenant_identity_recovery::TenantRecoveryBundleV2,
    tenant_recovery::{RecoveryPassphrase, RecoveryPhrase},
};
use serde_json::json;
use std::process::Command;

pub(super) fn signer() -> WorkloadAuthoritySigner {
    let phrase = RecoveryPhrase::generate().unwrap();
    let pass = RecoveryPassphrase::empty();
    let descriptor = TenantRecoveryBundleV2::create(&phrase, &pass, 0).unwrap();
    descriptor
        .derive_workload_authority(&phrase, &pass, WorkloadId::from_bytes([7; 32]), 1)
        .unwrap()
}

#[test]
fn both_signatures_scope_time_and_format_are_mandatory() {
    let authority = signer();
    let ticket = issue(&authority, [5; 16], 100, b"report");
    let public = authority.public_key();
    let check = |t: &Ticket, at| t.verify(&[7; 32], 1, &public, b"report", at);
    check(&ticket, 100).unwrap();
    check(&ticket, 399).unwrap();
    assert!(check(&ticket, 99).is_err());
    assert!(check(&ticket, 400).is_err());
    assert!(ticket.verify(&[7; 32], 2, &public, b"report", 101).is_err());
    assert!(ticket.verify(&[8; 32], 1, &public, b"report", 101).is_err());
    assert!(ticket.verify(&[7; 32], 1, &public, b"other", 101).is_err());
    assert!(ticket
        .verify(&[7; 32], 1, &signer().public_key(), b"report", 101)
        .is_err());
    let bytes = ticket.encode();
    check(&Ticket::decode(&bytes).unwrap(), 101).unwrap();
    for index in [0, 6, 29, 30, 62, 94, 158, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(Ticket::decode(&bad).and_then(|t| check(&t, 101)).is_err());
    }
    assert!(Ticket::decode(&bytes[1..]).is_err());
    assert!(Ticket::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
}

// Explicit opt-in because Cargo does not build the sibling binary for unit tests.
#[test]
#[ignore = "set DH_LOCAL_TEST_CLI to the freshly built rust executable"]
fn real_receiver_rebuilds_terms_and_consumes_once_across_processes() {
    let exe = std::env::var_os("DH_LOCAL_TEST_CLI").unwrap();
    let dir = private_test_dir();
    let root = dir.path();
    let put = |name: &str, data: &[u8]| publish_new_private(&root.join(name), data).unwrap();
    let manifest = include_bytes!("../../examples/manifests/web.json");
    let wasm = wat::parse_str(
        r#"(module (memory (export "memory") 1)
        (func (export "handle_http") (param i32) (result i64) i64.const 0)
        (func $trap unreachable) (start $trap))"#,
    )
    .unwrap();
    put("web.json", manifest);
    put("app.wasm", &wasm);
    put(
        "limits.json",
        include_bytes!("../../examples/manifests/host-limits.json"),
    );
    let m = hex::encode(Sha256::digest(manifest));
    let w = hex::encode(Sha256::digest(&wasm));
    let peer = libp2p::PeerId::random().to_string();
    let other = libp2p::PeerId::random().to_string();
    let at = now().unwrap();
    for (name, price) in [("offers.json", 4), ("changed.json", 5)] {
        let offer = json!({"offer_version":7,"issued_at_unix":at,"expires_at_unix":at+600,
            "price_per_mb_storage":price,"price_per_mb_bandwidth":0,"price_per_mb_ram":3,
            "price_per_mb_vram":2,"price_per_gpu_second":0,"workload_capabilities":[],"privacy_capabilities":[]});
        put(name,json!({"schema_version":1,"local_offer":offer,"remote_offers":{(peer.clone()):offer,(other.clone()):offer}}).to_string().as_bytes());
    }
    let cli = |target: &str, file: &str| {
        let mut c = Command::new(&exe);
        c.current_dir(root).args([
            "check-manifest",
            "web.json",
            "--limits",
            "limits.json",
            "--wasm",
            "app.wasm",
            "--expect-sha256",
            &m,
            &w,
            "--review-host",
            target,
            "--offers",
            file,
        ]);
        c
    };
    let output = cli(&peer, "offers.json").output().unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let json = std::str::from_utf8(&output.stdout).unwrap().trim_end();
    let (id, reviewed, deadline) = check_report(json, at + 10).unwrap();
    assert!(check_report(json, deadline).is_err());
    assert!(check_report(&json.replace("local_review_only", "deployed"), at + 10).is_err());
    let authority = signer();
    for file in ["first.dhlc", "second.dhlc"] {
        put(
            file,
            &issue(&authority, id, reviewed, json.as_bytes()).encode(),
        );
    }
    let policy = json!({"active":true,"workload_id":hex::encode([7;32]),"authority":hex::encode(authority.public_key()),
        "epoch":1,"target_peer_id":peer,"manifest_sha256":m,"wasm_sha256":w,"valid_until_unix":at+600});
    let policy_name = "local-consent-policy.json";
    let consume = |target: &str, file: &str, ticket: &str| {
        let mut c = cli(target, file);
        c.args(["--consume-local", ticket, "--consent-store"])
            .arg(root);
        c
    };
    let denied = |mut c: Command| {
        let result = c.output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    };
    let normal = || consume(&peer, "offers.json", "first.dhlc");
    denied(normal());
    for (field, value) in [
        ("active", json!(false)),
        ("epoch", json!(2)),
        ("valid_until_unix", json!(at)),
    ] {
        let mut invalid = policy.clone();
        invalid[field] = value;
        put(policy_name, invalid.to_string().as_bytes());
        denied(normal());
        std::fs::remove_file(root.join(policy_name)).unwrap();
    }
    put(policy_name, policy.to_string().as_bytes());
    denied(consume(&other, "offers.json", "first.dhlc"));
    denied(consume(&peer, "changed.json", "first.dhlc"));
    let count = || {
        std::fs::read_dir(root)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".dhlc-used")
            })
            .count()
    };
    assert_eq!(count(), 0);
    let launch = |mut c: Command| {
        c.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let a = launch(normal());
    let b = launch(consume(&peer, "offers.json", "second.dhlc"));
    let results = [a.wait_with_output().unwrap(), b.wait_with_output().unwrap()];
    assert_eq!(
        results.iter().filter(|o| o.status.success()).count(),
        1,
        "{results:?}"
    );
    assert_eq!(count(), 1);
    denied(normal());
    assert_eq!(count(), 1);
}
