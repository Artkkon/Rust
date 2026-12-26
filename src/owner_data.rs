//! Experimental bounded owner-local data records, separate from SealedWorkload.
//! No network integration, legacy migration, or activation is authorized here.
use crate::privacy_profile::PrivacyProfile;
use crate::tenant_identity::WorkloadId;
use crate::workload_keys::WorkloadKeyMaterial;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::dhdr_format::{CONTEXT_LEN, HEADER_LEN, MAGIC};
pub(super) use crate::dhdr_format::{MAX_PLAINTEXT, MAX_RECORD};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DataKind {
    Payload,
    State,
}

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
        if key.workload_id() != self.workload_id
            || key.key_epoch() != self.epoch
            || !(1..(1u64 << 31)).contains(&self.epoch)
            || self.record_id == [0; 32]
            || self.envelope_hash == [0; 32]
            || (self.kind == DataKind::State && self.sequence == 0)
        {
            return Err("invalid owner data context");
        }
        let mut bytes = Vec::with_capacity(CONTEXT_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.workload_id.as_bytes());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.push(match self.profile {
            PrivacyProfile::Standard => 0,
            PrivacyProfile::Preferred => 1,
            PrivacyProfile::Confidential => 2,
        });
        bytes.extend_from_slice(&self.manifest_hash);
        bytes.push(match self.kind {
            DataKind::Payload => 1,
            DataKind::State => 2,
        });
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
    dek: &[u8; 32],
    salt: &[u8],
    context: &[u8],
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
    key: &WorkloadKeyMaterial,
    context: DataContext,
    plaintext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err("owner data record too large");
    }
    let mut header = context.encode(key)?;
    let mut salt = [0; 32];
    let mut nonce = [0; 12];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| "record salt generation failed")?;
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "record nonce generation failed")?;
    let derived = record_key(key.as_bytes(), &salt, &header)?;
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    let cipher = ChaCha20Poly1305::new_from_slice(&derived[..])
        .map_err(|_| "record cipher initialization failed")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| "owner data encryption failed")?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

pub(super) fn open(
    key: &WorkloadKeyMaterial,
    context: DataContext,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if !(HEADER_LEN + 16..=MAX_RECORD).contains(&bytes.len()) {
        return Err("invalid owner data record length");
    }
    let expected = context.encode(key)?;
    if bytes[..CONTEXT_LEN] != expected[..] {
        return Err("owner data context mismatch");
    }
    let len = u32::from_be_bytes(
        bytes[HEADER_LEN - 4..HEADER_LEN]
            .try_into()
            .map_err(|_| "invalid owner data size")?,
    ) as usize;
    if len > MAX_PLAINTEXT || bytes.len() != HEADER_LEN + len + 16 {
        return Err("invalid owner data record size");
    }
    let salt = &bytes[CONTEXT_LEN..CONTEXT_LEN + 32];
    let nonce = &bytes[CONTEXT_LEN + 32..CONTEXT_LEN + 44];
    let derived = record_key(key.as_bytes(), salt, &expected)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&derived[..])
        .map_err(|_| "record cipher initialization failed")?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &bytes[HEADER_LEN..],
                aad: &bytes[..HEADER_LEN],
            },
        )
        .map_err(|_| "owner data authentication failed")?;
    Ok(Zeroizing::new(plain))
}

// Read at most limit + 1 bytes from a checked private regular file. The
// fixed-size zeroizing buffer avoids growth/reallocation of plaintext.
pub(super) fn read_private_bounded(
    path: &std::path::Path,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use std::io::Read;
    let mut file = crate::owner_file_access::open_regular(path, true)?;
    let mut bytes = Zeroizing::new(vec![0u8; limit + 1]);
    let mut used = 0;
    while used < bytes.len() {
        match file.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(count) => used += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("cannot read private owner payload file"),
        }
    }
    if used > limit {
        return Err("owner payload file exceeds size limit");
    }
    bytes.truncate(used);
    Ok(bytes)
}

/// Experimental owner-local payload I/O. None means seal; Some requires an
/// independently trusted exact ciphertext hash before AEAD opening. Both
/// paths publish only to a new private file. This is not a network protocol,
/// a workload activation, a key release, or a freshness transaction.
pub(super) fn transform_payload_file(
    key: &WorkloadKeyMaterial,
    context: DataContext,
    source: &std::path::Path,
    output: &std::path::Path,
    expected_record_hash: Option<&[u8; 32]>,
) -> Result<[u8; 32], &'static str> {
    if context.kind != DataKind::Payload || context.sequence != 0 {
        return Err("owner payload command requires payload kind and sequence zero");
    }
    // Check context and the destination before reading secret material.
    context.encode(key)?;
    let _parent = crate::owner_file_access::check_private_parent(output)?;
    match std::fs::symlink_metadata(output) {
        Ok(_) => return Err("owner payload destination already exists"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err("cannot inspect owner payload destination"),
    }
    // Preflight is not the no-clobber guarantee; publication below is.
    match expected_record_hash {
        None => {
            let plaintext = read_private_bounded(source, MAX_PLAINTEXT)?;
            let record = seal(key, context, plaintext.as_slice())?;
            crate::dhdr_format::validate_payload(&record)?;
            let verified = open(key, context, &record)?;
            if verified.as_slice() != plaintext.as_slice() {
                return Err("owner payload self-check failed");
            }
            drop(verified);
            drop(plaintext);
            let hash = *blake3::hash(&record).as_bytes();
            crate::owner_file_access::publish_new_private(output, &record)?;
            Ok(hash)
        }
        Some(expected) => {
            let record = read_private_bounded(source, MAX_RECORD)?;
            let hash = *blake3::hash(record.as_slice()).as_bytes();
            if &hash != expected {
                return Err("owner payload does not match the trusted record hash");
            }
            crate::dhdr_format::validate_payload(record.as_slice())?;
            let plaintext = open(key, context, record.as_slice())?;
            // Authentication is complete before writing any plaintext.
            // The private publication helper can retain an orphan on failure;
            // in this branch such a temporary file contains PLAINTEXT.
            crate::owner_file_access::publish_new_private(output, plaintext.as_slice())?;
            Ok(hash)
        }
    }
}

/// Re-encrypt a single independently pinned record. The current record and
/// current key are borrowed, never altered. Logical record identity and
/// sequence stay unchanged; the new epoch and envelope pin are bound in AAD.
pub(super) fn stage(
    old: &WorkloadKeyMaterial,
    next: &WorkloadKeyMaterial,
    current: DataContext,
    next_envelope_hash: [u8; 32],
    expected_source_hash: &[u8; 32],
    bytes: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if bytes.len() > MAX_RECORD || blake3::hash(bytes).as_bytes() != expected_source_hash {
        return Err("owner data does not match trusted source hash");
    }
    if current.epoch.checked_add(1) != Some(next.key_epoch())
        || old.as_bytes() == next.as_bytes()
        || current.envelope_hash == next_envelope_hash
    {
        return Err("invalid owner data rotation transition");
    }
    let plain = open(old, current, bytes)?;
    let updated = DataContext {
        epoch: next.key_epoch(),
        envelope_hash: next_envelope_hash,
        ..current
    };
    let output = seal(next, updated, &plain)?;
    let checked = open(next, updated, &output)?;
    if checked.as_slice() != plain.as_slice() {
        return Err("staged data self-check failed");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> (WorkloadKeyMaterial, DataContext) {
        let id = WorkloadId::from_bytes([1; 32]);
        let key = WorkloadKeyMaterial::generate(id).unwrap();
        let context = DataContext {
            workload_id: id,
            epoch: 1,
            profile: PrivacyProfile::Confidential,
            manifest_hash: [2; 32],
            kind: DataKind::State,
            sequence: 17,
            record_id: [3; 32],
            envelope_hash: [4; 32],
        };
        (key, context)
    }

    #[test]
    fn rejects_context_changes_and_ciphertext_tampering() {
        let (key, c) = context();
        let bytes = seal(&key, c, b"private state").unwrap();
        assert_eq!(open(&key, c, &bytes).unwrap().as_slice(), b"private state");
        for changed in [
            DataContext {
                kind: DataKind::Payload,
                ..c
            },
            DataContext { sequence: 18, ..c },
            DataContext {
                record_id: [9; 32],
                ..c
            },
            DataContext {
                manifest_hash: [9; 32],
                ..c
            },
            DataContext {
                profile: PrivacyProfile::Standard,
                ..c
            },
            DataContext {
                envelope_hash: [9; 32],
                ..c
            },
            DataContext { epoch: 2, ..c },
            DataContext {
                workload_id: WorkloadId::from_bytes([9; 32]),
                ..c
            },
        ] {
            assert!(open(&key, changed, &bytes).is_err());
        }
        for offset in [
            CONTEXT_LEN,
            CONTEXT_LEN + 32,
            HEADER_LEN - 1,
            HEADER_LEN,
            bytes.len() - 1,
        ] {
            let mut altered = bytes.clone();
            altered[offset] ^= 1;
            assert!(open(&key, c, &altered).is_err());
        }
        assert!(open(&key, c, &bytes[..bytes.len() - 1]).is_err());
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
        let out = stage(&old, &next, c, [5; 32], &pin, &bytes).unwrap();
        let updated = DataContext {
            epoch: 2,
            envelope_hash: [5; 32],
            ..c
        };
        assert_eq!(
            open(&next, updated, &out).unwrap().as_slice(),
            b"private state"
        );
        assert_eq!(open(&old, c, &bytes).unwrap().as_slice(), b"private state");
        assert!(open(&old, c, &out).is_err());
        assert!(open(&next, updated, &bytes).is_err());
        assert!(stage(&old, &next, c, [5; 32], &pin, &alternative).is_err());
        assert!(stage(&old, &old, c, [5; 32], &pin, &bytes).is_err());
        assert!(stage(&old, &next, c, c.envelope_hash, &pin, &bytes).is_err());
    }

    #[test]
    fn owner_payload_file_round_trip_and_no_overwrite() {
        let dir = crate::owner_file_access::private_test_dir();
        let source = dir.path().join("source.wasm");
        let sealed = dir.path().join("payload.dhdr");
        let restored = dir.path().join("restored.wasm");
        let (key, c) = context();
        let c = DataContext {
            kind: DataKind::Payload,
            sequence: 0,
            ..c
        };
        let wasm = b"\0asm\x01\0\0\0";
        crate::owner_file_access::publish_new_private(&source, wasm).unwrap();
        let pin = transform_payload_file(&key, c, &source, &sealed, None).unwrap();
        let saved = std::fs::read(&sealed).unwrap();
        assert_eq!(pin, *blake3::hash(&saved).as_bytes());
        assert_ne!(saved.as_slice(), wasm);
        assert!(transform_payload_file(&key, c, &source, &sealed, None).is_err());
        assert!(transform_payload_file(&key, c, &sealed, &source, Some(&pin)).is_err());
        assert_eq!(std::fs::read(&sealed).unwrap(), saved);
        assert_eq!(std::fs::read(&source).unwrap(), wasm);
        assert_eq!(
            transform_payload_file(&key, c, &sealed, &restored, Some(&pin)).unwrap(),
            pin
        );
        assert_eq!(std::fs::read(&restored).unwrap(), wasm);
    }

    #[test]
    fn owner_payload_rejects_bad_pin_tampering_and_wrong_context_without_output() {
        let dir = crate::owner_file_access::private_test_dir();
        let source = dir.path().join("source.wasm");
        let sealed = dir.path().join("payload.dhdr");
        let changed = dir.path().join("changed.dhdr");
        let restored = dir.path().join("restored.wasm");
        let (key, c) = context();
        let c = DataContext {
            kind: DataKind::Payload,
            sequence: 0,
            ..c
        };
        crate::owner_file_access::publish_new_private(&source, b"test payload").unwrap();
        let pin = transform_payload_file(&key, c, &source, &sealed, None).unwrap();
        let mut wrong_pin = pin;
        wrong_pin[0] ^= 1;
        assert!(transform_payload_file(&key, c, &sealed, &restored, Some(&wrong_pin)).is_err());
        let wrong_context = DataContext {
            record_id: [9; 32],
            ..c
        };
        assert!(
            transform_payload_file(&key, wrong_context, &sealed, &restored, Some(&pin)).is_err()
        );
        let wrong_key = WorkloadKeyMaterial::generate(c.workload_id).unwrap();
        assert!(transform_payload_file(&wrong_key, c, &sealed, &restored, Some(&pin)).is_err());
        let mut bytes = std::fs::read(&sealed).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        crate::owner_file_access::publish_new_private(&changed, &bytes).unwrap();
        let changed_hash = *blake3::hash(&bytes).as_bytes();
        assert!(transform_payload_file(&key, c, &changed, &restored, Some(&changed_hash)).is_err());
        assert!(!restored.exists());
    }

    #[test]
    fn private_payload_read_is_bounded_even_at_the_exact_limit() {
        let dir = crate::owner_file_access::private_test_dir();
        let exact = dir.path().join("exact.bin");
        let large = dir.path().join("large.bin");
        crate::owner_file_access::publish_new_private(&exact, b"12345678").unwrap();
        crate::owner_file_access::publish_new_private(&large, b"123456789").unwrap();
        assert_eq!(
            read_private_bounded(&exact, 8).unwrap().as_slice(),
            b"12345678"
        );
        assert!(read_private_bounded(&large, 8).is_err());
    }
}
