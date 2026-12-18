//! Read a detached offer snapshot without opening or updating a node store.
use super::{read_bounded, WorkloadManifest};
use crate::economy::HostOffer;
use crate::host_offer_store::{MAX_REMOTE_PUBLISHERS, MAX_STORE_BYTES, SCHEMA_VERSION};
use libp2p::PeerId;
use serde::de::{Error, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema_version: u32,
    #[serde(rename = "local_offer")]
    _local_offer: IgnoredAny,
    #[serde(deserialize_with = "unique_offers")]
    remote_offers: BTreeMap<String, HostOffer>,
}

// A regular map silently keeps the last price for a repeated publisher.
fn unique_offers<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, HostOffer>, D::Error> {
    struct Offers;
    impl<'de> Visitor<'de> for Offers {
        type Value = BTreeMap<String, HostOffer>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("remote offers keyed by publisher")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut offers = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                if offers.len() >= MAX_REMOTE_PUBLISHERS || key.is_empty() || key.len() > 128 {
                    return Err(A::Error::custom("invalid publisher catalogue"));
                }
                if offers.insert(key, map.next_value()?).is_some() {
                    return Err(A::Error::custom("duplicate publisher"));
                }
            }
            Ok(offers)
        }
    }
    d.deserialize_map(Offers)
}

pub(super) fn render(
    peer: &OsStr,
    snapshot: &Path,
    manifest: &WorkloadManifest,
    wasm_bytes: usize,
    manifest_hash: [u8; 32],
    wasm_hash: [u8; 32],
    original: Option<([u8; 16], u64)>,
) -> Result<String, String> {
    let peer = peer
        .to_str()
        .filter(|s| s.len() <= 128)
        .and_then(|s| s.parse::<PeerId>().ok())
        .ok_or("Invalid host PeerId")?;
    let data = read_bounded(snapshot, MAX_STORE_BYTES, "8 MiB")?;
    let catalogue: Snapshot =
        serde_json::from_slice(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&data))
            .map_err(|_| "Invalid or ambiguous offer snapshot")?;
    if catalogue.schema_version != SCHEMA_VERSION {
        return Err("Unsupported offer snapshot version".into());
    }
    let offer = catalogue
        .remote_offers
        .get(&peer.to_string())
        .ok_or("Selected host has no remote offer in this snapshot")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid system clock")?
        .as_secs();
    offer.validate_at(now)?;
    let (review_id, reviewed) = original.unwrap_or_else(|| (rand::random(), now));
    offer.validate_at(reviewed)?;
    let r = &manifest.resources;
    let terms = offer.store_terms(wasm_bytes, r.memory_mb, r.gpu_vram_mb);
    let total = terms
        .iter()
        .try_fold(0u64, |sum, (quantity, rate)| {
            sum.checked_add(quantity.checked_mul(*rate)?)
        })
        .ok_or("STORE estimate exceeds u64")?;
    let component = |(quantity, rate): (u64, u64)| {
        json!({
            "quantity_mb": quantity, "unit_price": rate.to_string(),
            "subtotal": (quantity * rate).to_string()
        })
    };
    let report = json!({
        "status": "local_review_only",
        "notice": "Unverified snapshot. No host admission, reservation, payment, authorization or execution.",
        "review_id": hex::encode(review_id),
        "reviewed_at_unix": reviewed,
        "manifest_sha256": hex::encode(manifest_hash),
        "wasm_sha256": hex::encode(wasm_hash),
        "manifest": manifest,
        "target_peer_id": peer.to_string(),
        "offer_version": offer.offer_version.to_string(),
        "issued_at_unix": offer.issued_at_unix,
        "expires_at_unix": offer.expires_at_unix,
        "attestation": "not_checked",
        "limits_binding_to_peer": "unverified",
        "store_estimate": {
            "basis": "Raw WASM size and requested memory, in prototype price units. Not a rental quote.",
            "wasm_bytes": wasm_bytes,
            "storage": component(terms[0]),
            "ram": component(terms[1]),
            "vram": component(terms[2]),
            "total": total.to_string()
        }
    });
    serde_json::to_string_pretty(&report).map_err(|_| "Cannot format review".into())
}
