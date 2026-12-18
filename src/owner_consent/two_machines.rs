//! Manual two-computer exercise. Only synthetic public values and a single
//! test ticket cross the boundary. Never point either side at real state.
mod direct;

use super::{check_report, fixed, issue, now, tests::signer, Ticket};
use crate::owner_file_access::{private_test_dir, publish_new_private};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const MANIFEST: &str = "7b75dccb4a9ae2dfe1f8b88d184c55084c4abb32c9461635cc2c4f62d9d0b474";
const MODULE: &str = "9703c5df5265fbcbc4f30ce8b208e754ec90f5b6ba1404fc8ceb78292812fd70";
const WASM: &str = "0061736D0100000001060160017F017E030201000503010001071802066D656D6F727902000B68616E646C655F6874747000000A0601040042000B";

fn exchange() -> PathBuf {
    let dir = PathBuf::from(std::env::var_os("DH_SYNTHETIC_EXCHANGE").unwrap());
    assert!(dir.is_absolute() && dir.is_dir());
    dir
}

fn publish(name: &str, data: &str) {
    let mut out = std::fs::File::create_new(exchange().join(name)).unwrap();
    out.write_all(data.as_bytes()).unwrap();
    out.sync_all().unwrap();
    println!("ready: {name}");
}

fn receive(name: &str) -> String {
    let file = exchange().join(name);
    let start = Instant::now();
    loop {
        if let Ok(meta) = file.symlink_metadata() {
            assert!(meta.is_file() && meta.len() <= 1024);
            return std::fs::read_to_string(&file).unwrap().trim().to_owned();
        }
        assert!(
            start.elapsed() < Duration::from_secs(240),
            "exchange timeout for {name}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn package(dir: &Path) {
    // M2-PINS vector. Normalize this test fixture only, never user input.
    let web = include_str!("../../examples/manifests/web.json").replace("\r\n", "\n");
    let wasm = hex::decode(WASM).unwrap();
    assert_eq!(hex::encode(Sha256::digest(web.as_bytes())), MANIFEST);
    assert_eq!(hex::encode(Sha256::digest(&wasm)), MODULE);
    publish_new_private(&dir.join("web.json"), web.as_bytes()).unwrap();
    publish_new_private(&dir.join("app.wasm"), &wasm).unwrap();
    local_limits(dir);
}

fn local_limits(dir: &Path) {
    publish_new_private(
        &dir.join("limits.json"),
        include_bytes!("../../examples/manifests/host-limits.json"),
    )
    .unwrap();
}

fn offers(dir: &Path, file: &str, peers: &[&str], at: u64, storage: u64) {
    let offer = json!({"offer_version":23,"issued_at_unix":at,"expires_at_unix":at+1800,
        "price_per_mb_storage":storage,"price_per_mb_bandwidth":0,"price_per_mb_ram":3,
        "price_per_mb_vram":2,"price_per_gpu_second":0,"workload_capabilities":[],"privacy_capabilities":[]});
    let mut snapshot = json!({"schema_version":1,"local_offer":offer,"remote_offers":{}});
    for p in peers {
        snapshot["remote_offers"][*p] = offer.clone();
    }
    publish_new_private(&dir.join(file), snapshot.to_string().as_bytes()).unwrap();
}

fn cli(dir: &Path, peer: &str, file: &str) -> Command {
    let mut c = Command::new(std::env::var_os("DH_LOCAL_TEST_CLI").unwrap());
    c.current_dir(dir).args([
        "check-manifest",
        "web.json",
        "--limits",
        "limits.json",
        "--wasm",
        "app.wasm",
        "--expect-sha256",
        MANIFEST,
        MODULE,
        "--review-host",
        peer,
        "--offers",
        file,
    ]);
    c
}

#[test]
#[ignore = "manual M2-PEER owner on a separate machine"]
fn synthetic_owner() {
    let dir = private_test_dir();
    package(dir.path());
    // Pin before releasing the authority, so the receiver cannot issue first.
    let peer = receive("peer.txt")
        .parse::<libp2p::PeerId>()
        .unwrap()
        .to_string();
    let authority = signer();
    publish("authority.hex", &hex::encode(authority.public_key()));
    // Receiver sends this only after installing its own policy.
    let target = receive("target.txt");
    let ticket = approve(dir.path(), &peer, &authority, &target);
    publish("ticket.hex", &hex::encode(ticket));
}

fn approve(
    root: &Path,
    peer: &str,
    authority: &super::WorkloadAuthoritySigner,
    target: &str,
) -> [u8; crate::local_consent::LEN] {
    let (issued, body) = target.split_once(' ').unwrap();
    let (challenge, proof) = body.split_once(' ').unwrap();
    publish_new_private(&root.join("request.json"), &hex::decode(challenge).unwrap()).unwrap();

    offers(root, "offers.json", &[peer], issued.parse().unwrap(), 4);
    let output = cli(root, peer, "offers.json")
        .args(["--challenge", "request.json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "owner review failed");
    let report = std::str::from_utf8(&output.stdout).unwrap().trim_end();
    let (id, reviewed, _) = check_report(report, now().unwrap()).unwrap();
    let v: serde_json::Value = serde_json::from_str(report).unwrap();
    assert_eq!(v["target_peer_id"], peer);
    assert_eq!(v["store_estimate"]["total"], "772");
    let at = now().unwrap();
    let mut damaged = fixed::<64>(proof).unwrap();
    damaged[0] ^= 1;
    assert_eq!(
        super::peer::verify(&v, peer, &hex::encode(damaged), at),
        Err("invalid receiver proof")
    );
    println!("PASS bad-proof");
    let wrong = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_string();
    assert_eq!(
        super::peer::verify(&v, &wrong, proof, at),
        Err("receiver differs from independent peer pin")
    );
    println!("PASS wrong-pin");
    super::peer::verify(&v, peer, proof, at).unwrap();
    println!("PASS pinned-proof");
    issue(authority, id, reviewed, report.as_bytes())
        .encode()
        .try_into()
        .unwrap()
}

#[test]
#[ignore = "manual M2-PEER verifier on a separate machine"]
fn synthetic_receiver() {
    let dir = private_test_dir();
    let root = dir.path();
    package(root);
    let receiver = libp2p::identity::Keypair::generate_ed25519();
    let peer = receiver.public().to_peer_id().to_string();
    publish("peer.txt", &peer);
    let authority = receive("authority.hex");
    let pin = fixed::<32>(&authority).unwrap();
    assert!(!exchange().join("ticket.hex").exists());
    let (target, nonce, other) = prepare(root, &receiver, pin);
    publish("target.txt", &target);
    check_ticket(
        root,
        &peer,
        &other,
        &nonce,
        hex::decode(receive("ticket.hex")).unwrap(),
    );
}

fn prepare(
    root: &Path,
    receiver: &libp2p::identity::Keypair,
    pin: [u8; 32],
) -> (String, String, String) {
    let peer = receiver.public().to_peer_id().to_string();
    let other = libp2p::PeerId::random().to_string();
    let at = now().unwrap();
    offers(root, "offers.json", &[&peer, &other], at, 4);
    offers(root, "changed.json", &[&peer], at, 5);
    let policy = json!({"active":true,"require_challenge":true,"workload_id":hex::encode([7;32]),"authority":hex::encode(pin),
        "epoch":1,"target_peer_id":peer,"manifest_sha256":MANIFEST,"wasm_sha256":MODULE,"valid_until_unix":at+600});
    publish_new_private(
        &root.join("local-consent-policy.json"),
        policy.to_string().as_bytes(),
    )
    .unwrap();
    let out = cli(root, &peer, "offers.json")
        .args(["--issue-challenge", "--consent-store"])
        .arg(root)
        .output()
        .unwrap();
    assert!(out.status.success());
    publish_new_private(&root.join("request.json"), &out.stdout).unwrap();
    let mut fake: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let nonce = fake["nonce"].as_str().unwrap().to_owned();
    fake["nonce"] = json!("ab".repeat(32));
    publish_new_private(&root.join("fake.json"), fake.to_string().as_bytes()).unwrap();
    // Only the synthetic receiver signs its own locally generated challenge.
    let challenge = serde_json::from_slice(&out.stdout).unwrap();
    let proof = receiver
        .sign(&super::peer::message(&challenge).unwrap())
        .unwrap();
    (
        format!("{at} {} {}", hex::encode(out.stdout), hex::encode(proof)),
        nonce,
        other,
    )
}

fn check_ticket(root: &Path, peer: &str, other: &str, nonce: &str, mut bytes: Vec<u8>) {
    let ticket = Ticket::decode(&bytes).unwrap();
    publish_new_private(&root.join("original.dhlc"), &bytes).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    publish_new_private(&root.join("altered.dhlc"), &bytes).unwrap();
    let marker = root.join(format!("{}-{}.dhlc-used", hex::encode([7; 32]), nonce));
    let check = |label: &str,
                 target: &str,
                 file: &str,
                 input: &str,
                 error: Option<&str>,
                 count: usize| {
        let mut cmd = cli(root, target, file);
        match label {
            "missing-challenge" => {}
            "unknown-nonce" => {
                cmd.args(["--challenge", "fake.json"]);
            }
            _ => {
                cmd.args(["--challenge", "request.json"]);
            }
        }
        let out = cmd
            .args(["--consume-local", input, "--consent-store"])
            .arg(root)
            .output()
            .unwrap();
        if let Some(reason) = error {
            assert_eq!(out.status.code(), Some(1), "{label}");
            assert!(out.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(reason),
                "{label}: wrong refusal"
            );
        } else {
            assert!(out.status.success(), "{label}: valid ticket refused");
            assert!(String::from_utf8_lossy(&out.stdout).contains("Local review consumed once"));
        }
        assert_eq!(
            std::fs::read_dir(root)
                .unwrap()
                .filter(|e| e
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".dhlc-used"))
                .count(),
            count
        );
        if count == 1 {
            assert_eq!(std::fs::read(&marker).unwrap(), ticket.grant.digest);
        }
        println!("PASS {label} markers={count}");
    };
    check(
        "missing-challenge",
        &peer,
        "offers.json",
        "original.dhlc",
        Some("challenge mode"),
        0,
    );
    check(
        "unknown-nonce",
        &peer,
        "offers.json",
        "original.dhlc",
        Some("unknown receiver challenge"),
        0,
    );
    check(
        "wrong-host",
        &other,
        "offers.json",
        "original.dhlc",
        Some("terms changed"),
        0,
    );
    check(
        "changed-price",
        &peer,
        "changed.json",
        "original.dhlc",
        Some("terms changed"),
        0,
    );
    check(
        "bad-signature",
        &peer,
        "offers.json",
        "altered.dhlc",
        Some("invalid device confirmation"),
        0,
    );
    check("valid", &peer, "offers.json", "original.dhlc", None, 1);
    check(
        "replay",
        &peer,
        "offers.json",
        "original.dhlc",
        Some("already consumed"),
        1,
    );
}
