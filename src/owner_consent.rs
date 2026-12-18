//! Interactive owner boundary for local-only review tickets.
use crate::local_consent::{fixed, now, read, Grant, Ticket, TTL};
use crate::tenant_identity::WorkloadId;
use crate::tenant_identity_recovery::WorkloadAuthoritySigner;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::Path;

mod peer;

const LOCAL_USAGE: &str = "dh-owner approve-local-review DESCRIPTOR REVIEW OUTPUT --expect-fingerprint HEX --workload-id HEX --epoch N";

fn issue(
    authority: &WorkloadAuthoritySigner,
    id: [u8; 16],
    reviewed: u64,
    report: &[u8],
) -> Ticket {
    // One operation, no persistent device secret or global enrollment certificate.
    let key = SigningKey::generate(&mut rand_crypto::rng());
    let grant = Grant {
        id,
        reviewed,
        digest: Sha256::digest(report).into(),
        device: key.verifying_key().to_bytes(),
    };
    let cert = authority.sign_local_review(&grant);
    let signature = key.sign(&grant.confirmation(&cert));
    Ticket {
        grant,
        cert,
        signature,
    }
}

fn check_report(text: &str, at: u64) -> Result<([u8; 16], u64, u64), &'static str> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "invalid local review JSON")?;
    // Require the exact render, including its escaping. Reject duplicate keys,
    // terminal controls and direction-changing Unicode in this terminal exercise.
    if !text.is_ascii()
        || text.bytes().any(|b| b.is_ascii_control() && b != b'\n')
        || serde_json::to_string_pretty(&v).map_err(|_| "invalid report")? != text
        || v["status"] != "local_review_only"
        || v["attestation"] != "not_checked"
        || v["limits_binding_to_peer"] != "unverified"
    {
        return Err("expected unmodified ASCII local review");
    }
    let id = fixed(v["review_id"].as_str().ok_or("missing review ID")?)?;
    let reviewed = v["reviewed_at_unix"]
        .as_u64()
        .ok_or("missing review time")?;
    let expiry = v["expires_at_unix"]
        .as_u64()
        .ok_or("missing offer expiry")?;
    let mut deadline = expiry.min(reviewed.checked_add(TTL).ok_or("invalid review time")?);
    if let Some(raw) = v.get("receiver_challenge") {
        let challenge: crate::local_consent::challenge::Challenge =
            serde_json::from_value(raw.clone()).map_err(|_| "invalid receiver challenge")?;
        challenge.validate(&v, at)?;
        deadline = deadline.min(challenge.expires_at_unix);
    }
    if reviewed == 0 || at < reviewed || at >= deadline {
        return Err("future or expired review");
    }
    for name in ["manifest_sha256", "wasm_sha256"] {
        fixed::<32>(v[name].as_str().ok_or("missing package digest")?)?;
    }
    if v["target_peer_id"].as_str().is_none_or(|s| s.len() > 128) {
        return Err("invalid peer length");
    }
    v["target_peer_id"]
        .as_str()
        .ok_or("missing target")?
        .parse::<libp2p::PeerId>()
        .map_err(|_| "invalid target")?;
    v["store_estimate"]["total"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or("invalid STORE estimate")?;
    let app = v["manifest"]["workload_id"]
        .as_str()
        .ok_or("missing application")?;
    if app.is_empty()
        || app.len() > 64
        || !app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !matches!(
            v["manifest"]["privacy"].as_str(),
            Some("standard" | "preferred" | "confidential")
        )
        || v["offer_version"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .is_none()
        || v["manifest"]["runtime"] != "wasm"
    {
        return Err("invalid application or offer");
    }
    for field in ["cpu_millis", "memory_mb", "disk_mb", "gpu_vram_mb"] {
        v["manifest"]["resources"][field]
            .as_u64()
            .ok_or("invalid resource request")?;
    }
    Ok((id, reviewed, deadline))
}

pub(super) fn run(
    mut args: impl Iterator<Item = OsString>,
    require_peer: bool,
) -> Result<(), &'static str> {
    let usage = if require_peer {
        "dh-owner approve-peer-review DESCRIPTOR REVIEW OUTPUT --expect-fingerprint HEX --workload-id HEX --epoch N --expect-peer PEER --peer-proof SIGNATURE_HEX"
    } else {
        LOCAL_USAGE
    };
    let descriptor = args.next().ok_or(usage)?;
    let input = args.next().ok_or(usage)?;
    let output = args.next().ok_or(usage)?;
    let mut option = |name: &str| {
        if args.next().as_deref() != Some(std::ffi::OsStr::new(name)) {
            return Err(usage);
        }
        args.next().and_then(|s| s.into_string().ok()).ok_or(usage)
    };
    let fingerprint = fixed(&option("--expect-fingerprint")?)?;
    let workload = fixed(&option("--workload-id")?)?;
    let epoch = option("--epoch")?.parse::<u32>().map_err(|_| usage)?;
    let proof = if require_peer {
        Some((option("--expect-peer")?, option("--peer-proof")?))
    } else {
        None
    };
    if args.next().is_some() || !(1..=0x7fff_ffff).contains(&epoch) {
        return Err(usage);
    }
    if !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal()
        || !std::io::stderr().is_terminal()
    {
        return Err("local confirmation requires a trusted interactive terminal");
    }
    let output = Path::new(&output);
    crate::ensure_destination_is_new(output)?;
    crate::owner_file_access::check_private_parent(output)?;
    let owner = crate::owner_vault::load_descriptor(Path::new(&descriptor), &fingerprint)?;
    let bytes = read(Path::new(&input), 512 * 1024, false)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "expected UTF-8 review")?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let (id, reviewed, deadline) = check_report(text, now()?)?;
    // Do not display arbitrary strings from the input before a secret prompt.
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "invalid review")?;
    if let Some((pin, signature)) = &proof {
        peer::verify(&v, pin, signature, now()?)?;
    }
    let m = &v["manifest"];
    let r = &m["resources"];
    println!("Check independently. Snapshot, limits and attestation are unverified.");
    println!(
        "App {} / {} / host {}",
        m["workload_id"], m["privacy"], v["target_peer_id"]
    );
    println!(
        "CPU {} millicores, memory {} MB, disk {} MB, VRAM {} MB",
        r["cpu_millis"], r["memory_mb"], r["disk_mb"], r["gpu_vram_mb"]
    );
    println!(
        "Manifest SHA256 {}\nWASM SHA256 {}",
        v["manifest_sha256"], v["wasm_sha256"]
    );
    println!(
        "Offer {} expires at Unix {}. STORE estimate {} prototype units.",
        v["offer_version"], v["expires_at_unix"], v["store_estimate"]["total"]
    );
    println!(
        "Check network and storage declarations against the pinned manifest before confirming."
    );
    println!("LOCAL TEST ONLY. No deployment or payment. Workload {} epoch {epoch}. Expires at Unix {deadline}.",hex::encode(workload));
    if let Some(c) = v.get("receiver_challenge") {
        println!("Receiver challenge {}", c["nonce"]);
        if proof.is_some() {
            println!("Challenge signature verified against the supplied PeerId. Check the pin independently.");
        } else {
            println!(
                "Receiver identity unverified. Use approve-peer-review for a pinned receiver."
            );
        }
    } else {
        println!("Legacy review without a receiver challenge.");
    }
    let expected = format!("CONFIRM {}", hex::encode(id));
    print!("Type {expected} to proceed: ");
    std::io::stdout()
        .flush()
        .map_err(|_| "cannot display prompt")?;
    let mut reply = String::new();
    std::io::stdin()
        .read_line(&mut reply)
        .map_err(|_| "confirmation failed")?;
    if reply.trim_end_matches(['\n', '\r']) != expected {
        return Err("review not confirmed");
    }
    check_report(text, now()?)?;
    let authority = {
        let (phrase, pass) = crate::recovery_input()?;
        owner.derive_workload_authority(&phrase, &pass, WorkloadId::from_bytes(workload), epoch)?
    };
    check_report(text, now()?)?;
    let ticket = issue(&authority, id, reviewed, text.as_bytes());
    let encoded = ticket.encode();
    Ticket::decode(&encoded)?.verify(
        &workload,
        epoch,
        &authority.public_key(),
        text.as_bytes(),
        now()?,
    )?;
    check_report(text, now()?)?;
    crate::owner_file_access::publish_new_private(output, &encoded)?;
    println!("Local review signed. Independently confirm the workload authority fingerprint before provisioning the receiver. Workload public key {}",hex::encode(authority.public_key()));
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod two_machines;
