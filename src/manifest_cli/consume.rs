//! Local receiver diagnostic. Only a fixed, independently provisioned
//! private directory may represent the receiver's current state.
use crate::local_consent::{fixed, now, read, Ticket, LEN};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    active: bool,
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

pub(super) fn once(store: &Path, ticket: &Ticket, report: &str) -> Result<(), &'static str> {
    let path = store.join("local-consent-policy.json");
    let policy: Policy = serde_json::from_slice(&read(&path, 4096, true)?)
        .map_err(|_| "invalid local trust policy")?;
    let at = now()?;
    if !policy.active || at >= policy.valid_until_unix {
        return Err("inactive or expired local trust policy");
    }
    let v: serde_json::Value =
        serde_json::from_str(report).map_err(|_| "invalid reconstructed review")?;
    if v["target_peer_id"] != policy.target_peer_id
        || v["manifest_sha256"] != hex::encode(fixed::<32>(&policy.manifest_sha256)?)
        || v["wasm_sha256"] != hex::encode(fixed::<32>(&policy.wasm_sha256)?)
        || at >= v["expires_at_unix"].as_u64().ok_or("missing expiry")?
    {
        return Err("target, package or deadline outside local policy");
    }
    let workload = fixed(&policy.workload_id)?;
    ticket.verify(
        &workload,
        policy.epoch,
        &fixed(&policy.authority)?,
        report.as_bytes(),
        at,
    )?;
    // No preflight exists() check: exclusive publication is the decision.
    // Re-signing the same review with a fresh device must not reset its ID.
    let marker = store.join(format!(
        "{}-{}.dhlc-used",
        hex::encode(workload),
        hex::encode(ticket.grant.id)
    ));
    crate::owner_file_access::publish_new_private(&marker, &ticket.grant.digest)
        .map_err(|_| "review already consumed or durable recording failed")
}
