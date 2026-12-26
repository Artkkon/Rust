//! Experimental local fenced ciphertext log. One immutable publication
//! linearizes a write or a fence at a given position. The caller must supply
//! an independently trusted current head and the scoped authority key.
//! This is NOT a distributed consensus protocol or a database adapter.
#![allow(dead_code)] // wired only into unit tests until the fenced transaction path exists
use ed25519_dalek::{Signature, VerifyingKey};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 6] = b"DHFW\x00\x01";
const HEADER: usize = 6 + 1 + 32 + 8 + 32 + 8 + 8 + 32 + 32 + 4;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const MAX_EVENTS: u64 = 4096;
const MAX_DIRECTORY_ENTRIES: usize = 8192;
const DOMAIN: &[u8] = b"DecentralHost/FencedWriter/event/v1\x00";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Head {
    workload: [u8; 32],
    authority: [u8; 32],
    writer: [u8; 32],
    epoch: u64,
    sequence: u64,
    position: u64,
    hash: [u8; 32],
}

fn valid_key(key: &[u8; 32]) -> Result<VerifyingKey, &'static str> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "invalid fencing public key")?;
    if key.is_weak() {
        return Err("weak fencing public key");
    }
    Ok(key)
}

impl Head {
    pub(super) fn initial(
        workload: [u8; 32],
        authority: [u8; 32],
        writer: [u8; 32],
    ) -> Result<Self, &'static str> {
        valid_key(&authority)?;
        valid_key(&writer)?;
        if workload == [0; 32] || authority == writer {
            return Err("invalid initial fencing scope");
        }
        let mut h = blake3::Hasher::new();
        h.update(b"DecentralHost/FencedWriter/genesis/v1\x00");
        h.update(&workload);
        h.update(&authority);
        h.update(&writer);
        Ok(Self {
            workload,
            authority,
            writer,
            epoch: 1,
            sequence: 0,
            position: 0,
            hash: *h.finalize().as_bytes(),
        })
    }

    pub(super) fn hash(&self) -> [u8; 32] {
        self.hash
    }

    fn next(&self, encoded: &[u8]) -> Result<Self, &'static str> {
        if encoded.len() < HEADER + 64
            || encoded.len() > HEADER + MAX_PAYLOAD + 64
            || !encoded.starts_with(MAGIC)
        {
            return Err("invalid fencing event length or format");
        }
        let field = "invalid fencing event field";
        let kind = encoded[6];
        let workload: [u8; 32] = encoded[7..39].try_into().map_err(|_| field)?;
        let position = u64::from_be_bytes(encoded[39..47].try_into().map_err(|_| field)?);
        let previous: [u8; 32] = encoded[47..79].try_into().map_err(|_| field)?;
        let epoch = u64::from_be_bytes(encoded[79..87].try_into().map_err(|_| field)?);
        let sequence = u64::from_be_bytes(encoded[87..95].try_into().map_err(|_| field)?);
        let writer: [u8; 32] = encoded[95..127].try_into().map_err(|_| field)?;
        let evidence: [u8; 32] = encoded[127..159].try_into().map_err(|_| field)?;
        let size = u32::from_be_bytes(encoded[159..163].try_into().map_err(|_| field)?) as usize;
        if size > MAX_PAYLOAD
            || encoded.len() != HEADER + size + 64
            || workload != self.workload
            || previous != self.hash
            || self.position.checked_add(1) != Some(position)
            || position > MAX_EVENTS
        {
            return Err("fencing event does not extend the trusted head");
        }
        let signer = match kind {
            // A write must use the current writer and epoch and next sequence.
            1 if epoch == self.epoch
                && self.sequence.checked_add(1) == Some(sequence)
                && writer == self.writer
                && evidence == [0; 32]
                && size > 0 =>
            {
                self.writer
            }
            // Fence-only event: freeze the exact current sequence, rotate
            // epoch even when retaining the same writer. Evidence is an
            // opaque external commitment, NOT verified by this primitive.
            2 if self.epoch.checked_add(1) == Some(epoch)
                && sequence == self.sequence
                && size == 0
                && evidence != [0; 32]
                && writer != self.authority =>
            {
                valid_key(&writer)?;
                self.authority
            }
            _ => return Err("stale writer, invalid sequence or invalid fence transition"),
        };
        let body = &encoded[..HEADER + size];
        let signature =
            Signature::from_bytes(encoded[HEADER + size..].try_into().map_err(|_| field)?);
        valid_key(&signer)?
            .verify_strict(&transcript(body), &signature)
            .map_err(|_| "invalid fencing event signature")?;
        Ok(Self {
            workload,
            authority: self.authority,
            writer,
            epoch,
            sequence,
            position,
            hash: *blake3::hash(encoded).as_bytes(),
        })
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + body.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(body);
    bytes
}

fn path(root: &Path, position: u64) -> PathBuf {
    root.join(format!("{position:016x}.dhfw"))
}

fn read_event(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((HEADER + MAX_PAYLOAD + 65) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read fencing event")?;
    if bytes.len() > HEADER + MAX_PAYLOAD + 64 {
        return Err("fencing event exceeds limit");
    }
    Ok(bytes)
}

/// Dedicated private directory for exactly one workload. No silent creation,
/// truncation or selection of a different current head. Bound replay work.
fn load(root: &Path, genesis: Head, expected: &[u8; 32]) -> Result<Head, &'static str> {
    let _guard = crate::owner_file_access::check_private_parent(&root.join("fence-probe"))?;
    let mut positions = Vec::new();
    for (index, item) in std::fs::read_dir(root)
        .map_err(|_| "cannot enumerate fenced log")?
        .enumerate()
    {
        if index >= MAX_DIRECTORY_ENTRIES {
            return Err("fenced directory exceeds entry limit");
        }
        let item = item.map_err(|_| "cannot inspect fenced log")?;
        let name = item.file_name();
        let name = name.to_str().ok_or("invalid fenced filename")?;
        let Some(digits) = name.strip_suffix(".dhfw") else {
            continue;
        };
        let pos = u64::from_str_radix(digits, 16).map_err(|_| "invalid fenced position")?;
        if pos == 0 || pos > MAX_EVENTS || digits != format!("{pos:016x}") {
            return Err("noncanonical fenced position");
        }
        positions.push(pos);
    }
    positions.sort_unstable();
    let mut head = genesis;
    for position in positions {
        if head.position.checked_add(1) != Some(position) {
            return Err("gap in fenced log");
        }
        head = head.next(&read_event(&path(root, position))?)?;
    }
    if &head.hash != expected {
        return Err("fenced head differs from independently trusted pin");
    }
    Ok(head)
}

/// Validate and publish ciphertext or a writer fence in one event. Both
/// operations compete for the same next filename, so a stale writer racing
/// a fence cannot append after it. A publication error requires reopening
/// with an independently reconciled pin; no in-memory state is advanced.
pub(super) fn apply(
    root: &Path,
    genesis: Head,
    expected: &[u8; 32],
    event: &[u8],
) -> Result<Head, &'static str> {
    let head = load(root, genesis, expected)?;
    let next = head.next(event)?;
    let destination = path(root, next.position);
    crate::owner_file_access::publish_new_private(&destination, event)?;
    let saved = read_event(&destination)?;
    if saved != event {
        return Err("published fencing event differs from expected bytes");
    }
    load(root, genesis, &next.hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn event(
        head: Head,
        kind: u8,
        epoch: u64,
        sequence: u64,
        writer: [u8; 32],
        evidence: [u8; 32],
        payload: &[u8],
        signer: &SigningKey,
    ) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(kind);
        bytes.extend_from_slice(&head.workload);
        bytes.extend_from_slice(&(head.position + 1).to_be_bytes());
        bytes.extend_from_slice(&head.hash);
        bytes.extend_from_slice(&epoch.to_be_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&writer);
        bytes.extend_from_slice(&evidence);
        bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(payload);
        let signature = signer.sign(&transcript(&bytes));
        bytes.extend_from_slice(&signature.to_bytes());
        bytes
    }

    #[test]
    fn fence_persists_and_rejects_old_writer_and_old_epoch() {
        let dir = crate::owner_file_access::private_test_dir();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let old = SigningKey::generate(&mut rand_crypto::rng());
        let new = SigningKey::generate(&mut rand_crypto::rng());
        let g = Head::initial(
            [1; 32],
            owner.verifying_key().to_bytes(),
            old.verifying_key().to_bytes(),
        )
        .unwrap();
        let write = event(g, 1, 1, 1, g.writer, [0; 32], b"ciphertext", &old);
        let a = apply(dir.path(), g, &g.hash, &write).unwrap();
        let fence = event(
            a,
            2,
            2,
            1,
            new.verifying_key().to_bytes(),
            [4; 32],
            b"",
            &owner,
        );
        let b = apply(dir.path(), g, &a.hash, &fence).unwrap();
        assert_eq!(load(dir.path(), g, &b.hash).unwrap(), b);
        assert!(load(dir.path(), g, &a.hash).is_err());
        let stale = event(b, 1, 1, 2, g.writer, [0; 32], b"old", &old);
        assert!(apply(dir.path(), g, &b.hash, &stale).is_err());
        let impersonation = event(b, 1, 2, 2, b.writer, [0; 32], b"old", &old);
        assert!(apply(dir.path(), g, &b.hash, &impersonation).is_err());
        let valid = event(b, 1, 2, 2, b.writer, [0; 32], b"new", &new);
        let c = apply(dir.path(), g, &b.hash, &valid).unwrap();
        assert_eq!(c.sequence, 2);
        assert!(apply(dir.path(), g, &b.hash, &valid).is_err());
        std::fs::remove_file(path(dir.path(), 2)).unwrap();
        assert!(load(dir.path(), g, &c.hash).is_err());
    }

    #[test]
    fn write_and_fence_cannot_both_win_the_same_position() {
        let dir = crate::owner_file_access::private_test_dir();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let writer = SigningKey::generate(&mut rand_crypto::rng());
        let g = Head::initial(
            [1; 32],
            owner.verifying_key().to_bytes(),
            writer.verifying_key().to_bytes(),
        )
        .unwrap();
        let write = event(g, 1, 1, 1, g.writer, [0; 32], b"ciphertext", &writer);
        let fence = event(g, 2, 2, 0, g.writer, [2; 32], b"", &owner);
        let root = dir.path();
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| apply(root, g, &g.hash, &write));
            let b = s.spawn(|| apply(root, g, &g.hash, &fence));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        let winner = a.or(b).unwrap();
        assert_eq!(load(root, g, &winner.hash).unwrap(), winner);
    }

    #[test]
    fn rejects_unsigned_fence_wrong_context_and_tampered_ciphertext() {
        let dir = crate::owner_file_access::private_test_dir();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let writer = SigningKey::generate(&mut rand_crypto::rng());
        let g = Head::initial(
            [1; 32],
            owner.verifying_key().to_bytes(),
            writer.verifying_key().to_bytes(),
        )
        .unwrap();
        let bad = event(g, 2, 2, 0, g.writer, [2; 32], b"", &writer);
        assert!(apply(dir.path(), g, &g.hash, &bad).is_err());
        let bad = event(g, 2, 3, 0, g.writer, [2; 32], b"", &owner);
        assert!(apply(dir.path(), g, &g.hash, &bad).is_err());
        let mut bad = event(g, 1, 1, 1, g.writer, [0; 32], b"ciphertext", &writer);
        bad[HEADER] ^= 1;
        assert!(apply(dir.path(), g, &g.hash, &bad).is_err());
        assert!(!path(dir.path(), 1).exists());
        assert!(load(dir.path(), g, &[0; 32]).is_err());
    }
}
