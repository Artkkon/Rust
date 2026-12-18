//! Local receiver diagnostic. Only a fixed, independently provisioned
//! private directory may represent the receiver's current state.
use crate::local_consent::challenge::{terms, Challenge, WINDOW};
use crate::local_consent::{fixed, now, read, Ticket, LEN};
use rand::RngCore;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    active: bool,
    #[serde(default)]
    require_challenge: bool,
    workload_id: String,
    authority: String,
    epoch: u32,
    target_peer_id: String,
    manifest_sha256: String,
    wasm_sha256: String,
    valid_until_unix: u64,
}

pub(super) fn load(path: &Path) -> Result<Ticket, &'static str> {
    Ticket::decode(&read(path, LEN, true)?)
}

fn current(store: &Path, v: &Value) -> Result<(Policy, [u8; 32]), &'static str> {
    let path = store.join("local-consent-policy.json");
    let bytes = read(&path, 4096, true)?;
    let policy: Policy =
        serde_json::from_slice(&bytes).map_err(|_| "invalid local trust policy")?;
    let at = now()?;
    if !policy.active || at >= policy.valid_until_unix {
        return Err("inactive or expired local trust policy");
    }
    fixed::<32>(&policy.workload_id)?;
    fixed::<32>(&policy.authority)?;
    if !(1..=0x7fff_ffff).contains(&policy.epoch) {
        return Err("invalid policy epoch");
    }
    if v["target_peer_id"] != policy.target_peer_id
        || v["manifest_sha256"] != hex::encode(fixed::<32>(&policy.manifest_sha256)?)
        || v["wasm_sha256"] != hex::encode(fixed::<32>(&policy.wasm_sha256)?)
        || at >= v["expires_at_unix"].as_u64().ok_or("missing expiry")?
    {
        return Err("target, package or deadline outside local policy");
    }
    Ok((policy, Sha256::digest(bytes).into()))
}

// The local record also pins the exact policy at issuance, including epoch and authority.
fn record(pin: [u8; 32], c: &Challenge) -> Result<[u8; 32], &'static str> {
    let mut hash = Sha256::new();
    hash.update(pin);
    hash.update(serde_json::to_vec(c).map_err(|_| "invalid challenge")?);
    Ok(hash.finalize().into())
}

pub(super) fn issue(store: &Path, v: &Value) -> Result<String, &'static str> {
    let (policy, pin) = current(store, v)?;
    if !policy.require_challenge {
        return Err("enable require_challenge in local policy");
    }
    let mut nonce = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "cannot generate challenge")?;
    let at = now()?;
    let expires = at
        .saturating_add(WINDOW)
        .min(policy.valid_until_unix)
        .min(v["expires_at_unix"].as_u64().ok_or("missing expiry")?);
    if expires <= at || nonce == [0; 32] {
        return Err("cannot issue challenge");
    }
    let c = Challenge {
        nonce: hex::encode(nonce),
        issued_at_unix: at,
        expires_at_unix: expires,
        terms_sha256: terms(v)?,
    };
    let path = store.join(format!("challenge-{}.pin", c.nonce));
    crate::owner_file_access::publish_new_private(&path, &record(pin, &c)?)?;
    serde_json::to_string(&c).map_err(|_| "cannot encode challenge")
}

pub(super) fn attach(mut v: Value, path: &Path) -> Result<Value, &'static str> {
    let c: Challenge = serde_json::from_slice(&read(path, 4096, false)?)
        .map_err(|_| "invalid receiver challenge")?;
    c.validate(&v, now()?)?;
    v["receiver_challenge"] = serde_json::to_value(c).map_err(|_| "invalid challenge")?;
    Ok(v)
}

pub(super) fn once(store: &Path, ticket: &Ticket, report: &str) -> Result<(), &'static str> {
    let v: Value = serde_json::from_str(report).map_err(|_| "invalid reconstructed review")?;
    let (policy, pin) = current(store, &v)?;
    let workload = fixed(&policy.workload_id)?;
    let at = now()?;
    let mut deadline = policy
        .valid_until_unix
        .min(v["expires_at_unix"].as_u64().ok_or("missing expiry")?)
        .min(
            ticket
                .grant
                .reviewed
                .saturating_add(crate::local_consent::TTL),
        );
    let use_id = match (policy.require_challenge, v.get("receiver_challenge")) {
        (true, Some(raw)) => {
            let c: Challenge =
                serde_json::from_value(raw.clone()).map_err(|_| "invalid challenge")?;
            c.validate(&v, at)?;
            let path = store.join(format!("challenge-{}.pin", c.nonce));
            if read(&path, 32, true).map_err(|_| "unknown receiver challenge")? != record(pin, &c)?
            {
                return Err("challenge or policy changed");
            }
            deadline = deadline.min(c.expires_at_unix);
            c.nonce
        }
        (false, None) => hex::encode(ticket.grant.id),
        _ => return Err("challenge mode does not match local policy"),
    };
    ticket.verify(
        &workload,
        policy.epoch,
        &fixed(&policy.authority)?,
        report.as_bytes(),
        at,
    )?;
    // No preflight exists() check: exclusive publication is the decision.
    // Re-signing the same review with a fresh device must not reset its ID.
    let marker = store.join(format!("{}-{}.dhlc-used", hex::encode(workload), use_id));
    let decision = now()?;
    if decision < at || decision >= deadline {
        return Err("expired or inconsistent decision time");
    }
    crate::owner_file_access::publish_new_private(&marker, &ticket.grant.digest)
        .map_err(|_| "review already consumed or durable recording failed")
}
