//! Experimental bounded owner-local data records, separate from SealedWorkload.
//! No network integration, legacy migration, or activation is authorized here.
use crate::privacy_profile::PrivacyProfile;
use crate::tenant_identity::WorkloadId;
use crate::workload_keys::WorkloadKeyMaterial;
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 6] = b"DHDR\x00\x01";
const CONTEXT_LEN: usize = 6 + 32 + 8 + 1 + 32 + 1 + 8 + 32 + 32;
const HEADER_LEN: usize = CONTEXT_LEN + 32 + 12 + 4;
pub(super) const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
pub(super) const MAX_RECORD: usize = HEADER_LEN + MAX_PLAINTEXT + 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DataKind { Payload, State }

#[derive(Clone, Copy)]
pub(super) struct DataContext {
    pub workload_id: WorkloadId,
    pub epoch: u64,
    pub profile: PrivacyProfile,
    pub manifest_hash: [u8; 32],
    pub kind: DataKind,
    pub sequence: u64,
    pub record_id: [u8; 32],
    pub envelope_hash: [u8; 32],
}

impl DataContext {
    fn encode(&self, key: &WorkloadKeyMaterial) -> Result<Vec<u8>, &'static str> {
        if key.workload_id() != self.workload_id || key.key_epoch() != self.epoch
            || !(1..(1u64 << 31)).contains(&self.epoch)
            || self.record_id == [0; 32] || self.envelope_hash == [0; 32]
            || (self.kind == DataKind::State && self.sequence == 0) {
            return Err("invalid owner data context");
        }
        let mut bytes = Vec::with_capacity(CONTEXT_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.workload_id.as_bytes());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.push(match self.profile {
            PrivacyProfile::Standard => 0, PrivacyProfile::Preferred => 1,
            PrivacyProfile::Confidential => 2,
        });
        bytes.extend_from_slice(&self.manifest_hash);
        bytes.push(match self.kind { DataKind::Payload => 1, DataKind::State => 2 });
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.record_id);
        bytes.extend_from_slice(&self.envelope_hash);
        Ok(bytes)
    }
}

// RFC 5869 HKDF-SHA256, one 32-byte expand block. A fresh 256-bit salt
// creates an independent record key; kind, workload, epoch, record identity
// and envelope pin are in the versioned info. Nonces are also random.
// No raw DEK is used as the AEAD key.
fn record_key(
    dek: &[u8; 32], salt: &[u8], context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut extract = <Hmac<Sha256> as Mac>::new_from_slice(salt)
        .map_err(|_| "HKDF extract initialization failed")?;
    extract.update(dek);
    let mut prk = extract.finalize().into_bytes();
    let expand = <Hmac<Sha256> as Mac>::new_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    let mut expand = expand.map_err(|_| "HKDF expand initialization failed")?;
    expand.update(b"DecentralHost/OwnerData/record-key/v1\0");
    expand.update(context);
    expand.update(&[1]);
    let mut block = expand.finalize().into_bytes();
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&block);
    block.as_mut_slice().zeroize();
    Ok(key)
}

pub(super) fn seal(
    key: &WorkloadKeyMaterial, context: DataContext, plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if plaintext.len() > MAX_PLAINTEXT { return Err("owner data record too large"); }
    let mut header = context.encode(key)?;
    let mut salt = [0; 32];
    let mut nonce = [0; 12];
    OsRng.try_fill_bytes(&mut salt).map_err(|_| "record salt generation failed")?;
    OsRng.try_fill_bytes(&mut nonce).map_err(|_| "record nonce generation failed")?;
    let derived = record_key(key.as_bytes(), &salt, &header)?;
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    let cipher = ChaCha20Poly1305::new_from_slice(&derived[..])
        .map_err(|_| "record cipher initialization failed")?;
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &header })
        .map_err(|_| "owner data encryption failed")?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

pub(super) fn open(
    key: &WorkloadKeyMaterial, context: DataContext, bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if !(HEADER_LEN + 16..=MAX_RECORD).contains(&bytes.len()) {
        return Err("invalid owner data record length");
    }
    let expected = context.encode(key)?;
    if bytes[..CONTEXT_LEN] != expected[..] {
        return Err("owner data context mismatch");
    }
    let len = u32::from_be_bytes(bytes[HEADER_LEN - 4..HEADER_LEN].try_into()
        .map_err(|_| "invalid owner data size")?) as usize;
    if len > MAX_PLAINTEXT || bytes.len() != HEADER_LEN + len + 16 {
        return Err("invalid owner data record size");
    }
    let salt = &bytes[CONTEXT_LEN..CONTEXT_LEN + 32];
    let nonce = &bytes[CONTEXT_LEN + 32..CONTEXT_LEN + 44];
    let derived = record_key(key.as_bytes(), salt, &expected)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&derived[..])
        .map_err(|_| "record cipher initialization failed")?;
    let plain = cipher.decrypt(Nonce::from_slice(nonce), Payload {
        msg: &bytes[HEADER_LEN..], aad: &bytes[..HEADER_LEN],
    }).map_err(|_| "owner data authentication failed")?;
    Ok(Zeroizing::new(plain))
}

/// Re-encrypt a single independently pinned record. The current record and
/// current key are borrowed, never altered. Logical record identity and
/// sequence stay unchanged; the new epoch and envelope pin are bound in AAD.
pub(super) fn stage(
    old: &WorkloadKeyMaterial, next: &WorkloadKeyMaterial, current: DataContext,
    next_envelope_hash: [u8; 32], expected_source_hash: &[u8; 32], bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if bytes.len() > MAX_RECORD || blake3::hash(bytes).as_bytes() != expected_source_hash {
        return Err("owner data does not match trusted source hash");
    }
    if current.epoch.checked_add(1) != Some(next.key_epoch())
        || old.as_bytes() == next.as_bytes() || current.envelope_hash == next_envelope_hash {
        return Err("invalid owner data rotation transition");
    }
    let plain = open(old, current, bytes)?;
    let updated = DataContext { epoch: next.key_epoch(), envelope_hash: next_envelope_hash, ..current };
    let output = seal(next, updated, &plain)?;
    let checked = open(next, updated, &output)?;
    if checked.as_slice() != plain.as_slice() { return Err("staged data self-check failed"); }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> (WorkloadKeyMaterial, DataContext) {
        let id = WorkloadId::from_bytes([1; 32]);
        let key = WorkloadKeyMaterial::generate(id).unwrap();
        let context = DataContext {
            workload_id: id, epoch: 1, profile: PrivacyProfile::Confidential,
            manifest_hash: [2; 32], kind: DataKind::State, sequence: 17,
            record_id: [3; 32], envelope_hash: [4; 32],
        };
        (key, context)
    }

    #[test]
    fn rejects_context_changes_and_ciphertext_tampering() {
        let (key, c) = context();
        let bytes = seal(&key, c, b"private state").unwrap();
        assert_eq!(open(&key, c, &bytes).unwrap().as_slice(), b"private state");
        for changed in [
            DataContext { kind: DataKind::Payload, ..c },
            DataContext { sequence: 18, ..c },
            DataContext { record_id: [9; 32], ..c },
            DataContext { manifest_hash: [9; 32], ..c },
            DataContext { profile: PrivacyProfile::Standard, ..c },
            DataContext { envelope_hash: [9; 32], ..c },
            DataContext { epoch: 2, ..c },
            DataContext { workload_id: WorkloadId::from_bytes([9; 32]), ..c },
        ] { assert!(open(&key, changed, &bytes).is_err()); }
        for offset in [CONTEXT_LEN, CONTEXT_LEN + 32, HEADER_LEN - 1, HEADER_LEN, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[offset] ^= 1;
            assert!(open(&key, c, &altered).is_err());
        }
        assert!(open(&key, c, &bytes[..bytes.len()-1]).is_err());
        assert!(seal(&key, c, &vec![0; MAX_PLAINTEXT + 1]).is_err());
        let mut extended = bytes.clone();
        extended.push(0);
        assert!(open(&key, c, &extended).is_err());
    }

    #[test]
    fn staging_preserves_original_and_rejects_stale_or_alternate_source() {
        let (mut next, c) = context();
        let old = next.rotate().unwrap();
        let bytes = seal(&old, c, b"private state").unwrap();
        let alternative = seal(&old, c, b"private state").unwrap();
        assert_ne!(bytes, alternative);
        let pin = *blake3::hash(&bytes).as_bytes();
        let out = stage(&old, &next, c, [5;32], &pin, &bytes).unwrap();
        let updated = DataContext { epoch: 2, envelope_hash: [5;32], ..c };
        assert_eq!(open(&next, updated, &out).unwrap().as_slice(), b"private state");
        assert_eq!(open(&old, c, &bytes).unwrap().as_slice(), b"private state");
        assert!(open(&old, c, &out).is_err());
        assert!(open(&next, updated, &bytes).is_err());
        assert!(stage(&old, &next, c, [5;32], &pin, &alternative).is_err());
        assert!(stage(&old, &old, c, [5;32], &pin, &bytes).is_err());
        assert!(stage(&old, &next, c, c.envelope_hash, &pin, &bytes).is_err());
    }
}
