//! Owner-local rotation inventory. Completeness is relative to an
//! independently trusted, frozen source inventory, not inferred from disk.
//! No activation, snapshot acquisition, or replica commitments are performed.
use crate::owner_data::{self, DataContext, DataKind, MAX_RECORD};
use crate::tenant_identity_recovery::WorkloadAuthoritySigner;
use crate::workload_keys::WorkloadKeyMaterial;
use ed25519_dalek::Signature;
use serde::Deserialize;
use std::io::Read;
use std::path::Path;

pub(super) const MAX_INVENTORY: usize = 256 * 1024;
const MAX_ENTRIES: usize = 1024;
const MAGIC: &[u8; 6] = b"DHRI\x00\x01";
// Header: magic, workload, epoch, current checkpoint, package, source inventory,
// old envelope, next envelope, manifest, profile, count.
const HEADER_LEN: usize = 6 + 32 + 8 + 6 * 32 + 1 + 4;
const ENTRY_LEN: usize = 32 + 1 + 8 + 32 + 32;
pub(super) const MAX_REPORT: usize = HEADER_LEN + MAX_ENTRIES * ENTRY_LEN + 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceInventory {
    version: u32,
    records: Vec<SourceEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceEntry {
    record_id: String,
    kind: String,
    sequence: u64,
    source_hash: String,
}

struct Entry {
    id: [u8; 32],
    kind: DataKind,
    sequence: u64,
    hash: [u8; 32],
}

fn hex32(value: &str) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| "invalid inventory hex field")?;
    if bytes == [0; 32] {
        return Err("zero inventory identifier or hash");
    }
    Ok(bytes)
}

fn parse_inventory(bytes: &[u8], expected: &[u8; 32]) -> Result<Vec<Entry>, &'static str> {
    if bytes.len() > MAX_INVENTORY || blake3::hash(bytes).as_bytes() != expected {
        return Err("source inventory does not match trusted hash");
    }
    let parsed: SourceInventory =
        serde_json::from_slice(bytes).map_err(|_| "invalid source inventory JSON")?;
    if parsed.version != 1 || parsed.records.is_empty() || parsed.records.len() > MAX_ENTRIES {
        return Err("unsupported inventory version or record count");
    }
    let mut entries = Vec::with_capacity(parsed.records.len());
    for r in parsed.records {
        let kind = match r.kind.as_str() {
            "payload" => DataKind::Payload,
            "state" if r.sequence > 0 => DataKind::State,
            _ => return Err("invalid inventory kind or state sequence"),
        };
        entries.push(Entry {
            id: hex32(&r.record_id)?,
            kind,
            sequence: r.sequence,
            hash: hex32(&r.source_hash)?,
        });
    }
    entries.sort_unstable_by_key(|r| r.id);
    if entries.windows(2).any(|p| p[0].id == p[1].id) {
        return Err("duplicate inventory record identifier");
    }
    Ok(entries)
}

pub(super) fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read rotation inventory file")?;
    if bytes.len() > max {
        return Err("rotation inventory file exceeds size limit");
    }
    Ok(bytes)
}

pub(super) struct InventoryPins {
    pub checkpoint: [u8; 32],
    pub package: [u8; 32],
    pub source_inventory: [u8; 32],
    pub next_envelope: [u8; 32],
}

/// Rebuild the canonical unsigned report from authenticated source and
/// destination records. Only one record pair is decrypted at a time.
/// The source inventory defines the complete expected set; directory extras
/// are neither accepted into the report nor considered active data.
pub(super) fn collect(
    old: &WorkloadKeyMaterial,
    next: &WorkloadKeyMaterial,
    base: DataContext,
    pins: &InventoryPins,
    inventory: &[u8],
    source_dir: &Path,
    staged_dir: &Path,
) -> Result<Vec<u8>, &'static str> {
    if old.workload_id() != base.workload_id
        || next.workload_id() != base.workload_id
        || old.key_epoch() != base.epoch
        || base.epoch.checked_add(1) != Some(next.key_epoch())
        || old.as_bytes() == next.as_bytes()
        || base.envelope_hash == pins.next_envelope
    {
        return Err("invalid inventory rotation context");
    }
    let entries = parse_inventory(inventory, &pins.source_inventory)?;
    let mut report = Vec::with_capacity(HEADER_LEN + ENTRY_LEN * entries.len());
    report.extend_from_slice(MAGIC);
    report.extend_from_slice(base.workload_id.as_bytes());
    report.extend_from_slice(&base.epoch.to_be_bytes());
    for hash in [
        &pins.checkpoint,
        &pins.package,
        &pins.source_inventory,
        &base.envelope_hash,
        &pins.next_envelope,
        &base.manifest_hash,
    ] {
        report.extend_from_slice(hash);
    }
    report.push(match base.profile {
        crate::privacy_profile::PrivacyProfile::Standard => 0,
        crate::privacy_profile::PrivacyProfile::Preferred => 1,
        crate::privacy_profile::PrivacyProfile::Confidential => 2,
    });
    report.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        let name = format!("{}.dhdr", hex::encode(entry.id));
        let source = read_limited(&source_dir.join(&name), MAX_RECORD)?;
        if blake3::hash(&source).as_bytes() != &entry.hash {
            return Err("source record hash does not match inventory");
        }
        let staged = read_limited(&staged_dir.join(&name), MAX_RECORD)?;
        let current = DataContext {
            record_id: entry.id,
            kind: entry.kind,
            sequence: entry.sequence,
            ..base
        };
        let updated = DataContext {
            epoch: next.key_epoch(),
            envelope_hash: pins.next_envelope,
            ..current
        };
        let before = owner_data::open(old, current, &source)?;
        let after = owner_data::open(next, updated, &staged)?;
        if before.as_slice() != after.as_slice() {
            return Err("staged plaintext differs from trusted source");
        }
        report.extend_from_slice(&entry.id);
        report.push(match entry.kind {
            DataKind::Payload => 1,
            DataKind::State => 2,
        });
        report.extend_from_slice(&entry.sequence.to_be_bytes());
        report.extend_from_slice(&entry.hash);
        report.extend_from_slice(blake3::hash(&staged).as_bytes());
    }
    Ok(report)
}

pub(super) fn sign(mut report: Vec<u8>, signer: &WorkloadAuthoritySigner) -> Vec<u8> {
    let signature = signer.sign_rotation_inventory(&report);
    report.extend_from_slice(&signature.to_bytes());
    report
}

pub(super) fn verify(
    signed: &[u8],
    expected_report: &[u8],
    signer: &WorkloadAuthoritySigner,
) -> Result<(), &'static str> {
    if signed.len() > MAX_REPORT
        || signed.len() != expected_report.len() + 64
        || &signed[..expected_report.len()] != expected_report
    {
        return Err("signed inventory does not match verified data records");
    }
    let signature = Signature::from_bytes(
        signed[expected_report.len()..]
            .try_into()
            .map_err(|_| "invalid inventory signature length")?,
    );
    signer.verify_rotation_inventory(expected_report, &signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy_profile::PrivacyProfile;
    use crate::tenant_identity::WorkloadId;

    #[test]
    fn rejects_missing_duplicate_unknown_and_unpinned_entries() {
        let item = serde_json::json!({"record_id":hex::encode([1;32]),"kind":"state","sequence":1,"source_hash":hex::encode([2;32])});
        let encode = |items: Vec<serde_json::Value>| {
            serde_json::to_vec(&serde_json::json!({"version":1,"records":items})).unwrap()
        };
        let valid = encode(vec![item.clone()]);
        let pin = *blake3::hash(&valid).as_bytes();
        assert_eq!(parse_inventory(&valid, &pin).unwrap().len(), 1);
        assert!(parse_inventory(&valid, &[0; 32]).is_err());
        for invalid in [encode(vec![]), encode(vec![item.clone(), item.clone()])] {
            assert!(parse_inventory(&invalid, blake3::hash(&invalid).as_bytes()).is_err());
        }
        let mut unknown = item;
        unknown["unexpected"] = serde_json::json!(true);
        let invalid = encode(vec![unknown]);
        assert!(parse_inventory(&invalid, blake3::hash(&invalid).as_bytes()).is_err());
    }

    #[test]
    fn full_report_requires_every_record_and_equal_plaintext() {
        let source_dir = crate::owner_file_access::private_test_dir();
        let staged_dir = crate::owner_file_access::private_test_dir();
        let id = WorkloadId::from_bytes([1; 32]);
        let mut next = WorkloadKeyMaterial::generate(id).unwrap();
        let old = next.rotate().unwrap();
        let base = DataContext {
            workload_id: id,
            epoch: 1,
            profile: PrivacyProfile::Confidential,
            manifest_hash: [2; 32],
            kind: DataKind::Payload,
            sequence: 0,
            record_id: [3; 32],
            envelope_hash: [4; 32],
        };
        let mut entries = Vec::new();
        let mut staged_records = Vec::new();
        for n in [3u8, 4] {
            let context = DataContext {
                record_id: [n; 32],
                ..base
            };
            let source = owner_data::seal(&old, context, &[n]).unwrap();
            let hash = *blake3::hash(&source).as_bytes();
            let name = format!("{}.dhdr", hex::encode([n; 32]));
            crate::owner_file_access::publish_new_private(&source_dir.path().join(&name), &source)
                .unwrap();
            let staged = owner_data::stage(&old, &next, context, [5; 32], &hash, &source).unwrap();
            entries.push(serde_json::json!({"record_id":hex::encode([n;32]),"kind":"payload","sequence":0,"source_hash":hex::encode(hash)}));
            staged_records.push((name, staged));
        }
        let inventory =
            serde_json::to_vec(&serde_json::json!({"version":1,"records":entries})).unwrap();
        let pins = InventoryPins {
            checkpoint: [6; 32],
            package: [7; 32],
            source_inventory: *blake3::hash(&inventory).as_bytes(),
            next_envelope: [5; 32],
        };
        let collect = || {
            collect(
                &old,
                &next,
                base,
                &pins,
                &inventory,
                source_dir.path(),
                staged_dir.path(),
            )
        };
        assert!(collect().is_err());
        for (name, staged) in &staged_records {
            crate::owner_file_access::publish_new_private(&staged_dir.path().join(name), staged)
                .unwrap();
        }
        let report = collect().unwrap();
        assert_eq!(report.len(), HEADER_LEN + 2 * ENTRY_LEN);
        let phrase = crate::tenant_recovery::RecoveryPhrase::generate().unwrap();
        let pass = crate::tenant_recovery::RecoveryPassphrase::empty();
        let owner =
            crate::tenant_identity_recovery::TenantRecoveryBundleV2::create(&phrase, &pass, 0)
                .unwrap();
        let signer = owner
            .derive_workload_authority(&phrase, &pass, id, 1)
            .unwrap();
        let signed = sign(report.clone(), &signer);
        verify(&signed, &report, &signer).unwrap();
        let mut altered = signed.clone();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert!(verify(&altered, &report, &signer).is_err());
        let next_signer = owner
            .derive_workload_authority(&phrase, &pass, id, 2)
            .unwrap();
        assert!(verify(&signed, &report, &next_signer).is_err());
        let different = owner_data::seal(
            &next,
            DataContext {
                epoch: 2,
                envelope_hash: [5; 32],
                ..base
            },
            b"different",
        )
        .unwrap();
        std::fs::write(staged_dir.path().join(&staged_records[0].0), different).unwrap();
        assert!(collect().is_err());
    }
}
