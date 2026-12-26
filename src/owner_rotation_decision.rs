//! Owner-local immutable rotation decision. This is NOT a replica
//! commitment, fencing certificate, or permission to activate execution.
//! Both scoped authorities sign one exact selection; the current epoch
//! remains unchanged in the registry and freshness journal.
use crate::owner_key_registry::{KeyCheckpoint, CHECKPOINT_LEN};
use crate::tenant_identity_recovery::WorkloadAuthoritySigner;
use ed25519_dalek::Signature;
use std::io::Read;
use std::path::Path;

const MAGIC: &[u8; 6] = b"DHRD\x00\x01";
const BODY: usize = 6 + 32 + CHECKPOINT_LEN + 3 * 32;
const LEN: usize = BODY + 2 * 64;

pub(super) fn select(
    current: &KeyCheckpoint,
    next: &KeyCheckpoint,
    package_hash: &[u8; 32],
    inventory_hash: &[u8; 32],
    report_hash: &[u8; 32],
    old: &WorkloadAuthoritySigner,
    new: &WorkloadAuthoritySigner,
) -> Result<Vec<u8>, &'static str> {
    if current.successor(*next.envelope_hash())? != *next
        || old.key_epoch() != current.epoch()
        || new.key_epoch() != next.epoch()
        || old.public_key() == new.public_key()
        || [package_hash, inventory_hash, report_hash]
            .iter()
            .any(|h| **h == [0; 32])
    {
        return Err("invalid rotation decision context");
    }
    let mut bytes = Vec::with_capacity(LEN);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&current.hash());
    bytes.extend_from_slice(&next.to_bytes());
    bytes.extend_from_slice(package_hash);
    bytes.extend_from_slice(inventory_hash);
    bytes.extend_from_slice(report_hash);
    let old_sig = old.sign_rotation_decision(&bytes);
    let new_sig = new.sign_rotation_decision(&bytes);
    bytes.extend_from_slice(&old_sig.to_bytes());
    bytes.extend_from_slice(&new_sig.to_bytes());
    verify(&bytes, &bytes, old, new)?;
    Ok(bytes)
}

fn verify(
    bytes: &[u8],
    expected: &[u8],
    old: &WorkloadAuthoritySigner,
    new: &WorkloadAuthoritySigner,
) -> Result<(), &'static str> {
    if bytes.len() != LEN
        || expected.len() != LEN
        || !bytes.starts_with(MAGIC)
        || bytes[..BODY] != expected[..BODY]
    {
        return Err("rotation decision differs from verified package or inventory");
    }
    let old_sig = Signature::from_bytes(
        bytes[BODY..BODY + 64]
            .try_into()
            .map_err(|_| "invalid decision signature")?,
    );
    let new_sig = Signature::from_bytes(
        bytes[BODY + 64..]
            .try_into()
            .map_err(|_| "invalid decision signature")?,
    );
    old.verify_rotation_decision(&bytes[..BODY], &old_sig)?;
    new.verify_rotation_decision(&bytes[..BODY], &new_sig)
}

pub(super) fn persist(
    registry: &Path,
    current: &KeyCheckpoint,
    expected: &[u8],
    old: &WorkloadAuthoritySigner,
    new: &WorkloadAuthoritySigner,
    create: bool,
) -> Result<(), &'static str> {
    verify(expected, expected, old, new)?;
    let path = current.decision_path(registry);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            // Exclusive publication is the selection point. A concurrent
            // different decision cannot replace the winning record.
            crate::owner_file_access::publish_new_private(&path, expected)?;
        }
        Err(_) => return Err("rotation decision missing or inaccessible"),
    }
    let mut saved = Vec::with_capacity(LEN + 1);
    crate::owner_file_access::open_regular(&path, true)?
        .take((LEN + 1) as u64)
        .read_to_end(&mut saved)
        .map_err(|_| "cannot read rotation decision")?;
    verify(&saved, expected, old, new)?;
    if saved != expected {
        return Err("rotation decision differs from canonical signed selection");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_identity::WorkloadId;
    use crate::tenant_identity_recovery::TenantRecoveryBundleV2;
    use crate::tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};

    #[test]
    fn decision_is_immutable_and_requires_both_scoped_signatures() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let descriptor = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        let workload = WorkloadId::from_bytes([7; 32]);
        let old = descriptor
            .derive_workload_authority(&phrase, &passphrase, workload, 1)
            .unwrap();
        let new = descriptor
            .derive_workload_authority(&phrase, &passphrase, workload, 2)
            .unwrap();
        let current = KeyCheckpoint::initial(*descriptor.fingerprint(), workload, [1; 32]).unwrap();
        let next = current.successor([2; 32]).unwrap();
        let first = select(&current, &next, &[3; 32], &[4; 32], &[5; 32], &old, &new).unwrap();
        let dir = crate::owner_file_access::private_test_dir();
        assert!(persist(dir.path(), &current, &first, &old, &new, false).is_err());
        persist(dir.path(), &current, &first, &old, &new, true).unwrap();
        persist(dir.path(), &current, &first, &old, &new, true).unwrap();
        persist(dir.path(), &current, &first, &old, &new, false).unwrap();
        let conflict = select(&current, &next, &[3; 32], &[4; 32], &[6; 32], &old, &new).unwrap();
        assert!(persist(dir.path(), &current, &conflict, &old, &new, true).is_err());
        assert_eq!(
            std::fs::read(current.decision_path(dir.path())).unwrap(),
            first
        );
        for offset in [0, 6, BODY - 1, BODY, BODY + 64, LEN - 1] {
            let mut changed = first.clone();
            changed[offset] ^= 1;
            assert!(verify(&changed, &first, &old, &new).is_err());
        }
        assert!(select(&current, &next, &[3; 32], &[4; 32], &[5; 32], &old, &old).is_err());
        assert!(verify(&first, &first, &new, &old).is_err());
        assert!(verify(&first[..LEN - 1], &first, &old, &new).is_err());
    }
}
