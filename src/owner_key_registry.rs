//! Owner-local immutable key checkpoints, not a distributed freshness authority.
//! Only a separately trusted current checkpoint hash and epoch select a record.
//! This module does not activate execution keys, re-encrypt data or revoke keys.

use crate::tenant_identity::WorkloadId;
use std::io::Read;
use std::path::{Path, PathBuf};

const HEADER: &[u8; 6] = b"DHKR\x00\x01";
pub(super) const CHECKPOINT_LEN: usize = 6 + 16 + 32 + 4 + 32 + 32;
const LEN: usize = CHECKPOINT_LEN;
const MAX_EPOCH: u32 = 0x7fff_ffff;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyCheckpoint {
    fingerprint: [u8; 16],
    workload_id: WorkloadId,
    epoch: u32,
    envelope_hash: [u8; 32],
    previous_hash: [u8; 32],
}

impl KeyCheckpoint {
    pub(super) fn initial(
        fingerprint: [u8; 16],
        workload_id: WorkloadId,
        envelope_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        Self::checked(fingerprint, workload_id, 1, envelope_hash, [0; 32])
    }

    fn checked(
        fingerprint: [u8; 16],
        workload_id: WorkloadId,
        epoch: u32,
        envelope_hash: [u8; 32],
        previous_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        if !(1..=MAX_EPOCH).contains(&epoch) || envelope_hash == [0; 32]
            || (epoch == 1) != (previous_hash == [0; 32])
        {
            return Err("invalid key checkpoint epoch or hash");
        }
        Ok(Self { fingerprint, workload_id, epoch, envelope_hash, previous_hash })
    }

    // Constructs a proposed successor, never an activation.
    pub(super) fn successor(&self, envelope_hash: [u8; 32]) -> Result<Self, &'static str> {
        if envelope_hash == self.envelope_hash {
            return Err("successor must reference a new envelope");
        }
        let epoch = self.epoch.checked_add(1).ok_or("key checkpoint epoch exhausted")?;
        Self::checked(self.fingerprint, self.workload_id, epoch, envelope_hash, self.hash())
    }

    pub(super) fn to_bytes(&self) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        bytes[..6].copy_from_slice(HEADER);
        bytes[6..22].copy_from_slice(&self.fingerprint);
        bytes[22..54].copy_from_slice(self.workload_id.as_bytes());
        bytes[54..58].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[58..90].copy_from_slice(&self.envelope_hash);
        bytes[90..122].copy_from_slice(&self.previous_hash);
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != LEN || &bytes[..6] != HEADER {
            return Err("invalid key checkpoint format or length");
        }
        let field = "invalid key checkpoint field";
        Self::checked(
            bytes[6..22].try_into().map_err(|_| field)?,
            WorkloadId::from_bytes(bytes[22..54].try_into().map_err(|_| field)?),
            u32::from_be_bytes(bytes[54..58].try_into().map_err(|_| field)?),
            bytes[58..90].try_into().map_err(|_| field)?,
            bytes[90..122].try_into().map_err(|_| field)?,
        )
    }

    pub(super) fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.to_bytes()).as_bytes()
    }

    pub(super) fn epoch(&self) -> u32 {
        self.epoch
    }

    pub(super) fn envelope_hash(&self) -> &[u8; 32] {
        &self.envelope_hash
    }

    fn path(root: &Path, fingerprint: &[u8; 16], workload_id: WorkloadId, epoch: u32) -> PathBuf {
        root.join(format!("{}-{}-{:08x}.dhkr",
            hex::encode(fingerprint), hex::encode(workload_id.as_bytes()), epoch))
    }

    /// The caller must have authenticated the pinned envelope before this
    /// operation. Exclusive publication prevents replacing an initial record
    /// in this registry directory, including concurrent registrations.
    pub(super) fn publish_initial(&self, root: &Path) -> Result<(), &'static str> {
        if self.epoch != 1 {
            return Err("only initial key registration is enabled");
        }
        crate::owner_file_access::publish_new_private(
            &Self::path(root, &self.fingerprint, self.workload_id, self.epoch),
            &self.to_bytes(),
        )
    }

    pub(super) fn load_pinned(
        root: &Path,
        fingerprint: &[u8; 16],
        workload_id: WorkloadId,
        epoch: u32,
        expected_hash: &[u8; 32],
    ) -> Result<Self, &'static str> {
        if !(1..=MAX_EPOCH).contains(&epoch) {
            return Err("invalid expected checkpoint epoch");
        }
        let path = Self::path(root, fingerprint, workload_id, epoch);
        let file = crate::owner_file_access::open_regular(&path, true)?;
        let mut bytes = Vec::with_capacity(LEN + 1);
        file.take((LEN + 1) as u64).read_to_end(&mut bytes)
            .map_err(|_| "cannot read key checkpoint")?;
        if bytes.len() != LEN || blake3::hash(&bytes).as_bytes() != expected_hash {
            return Err("key checkpoint does not match the independently trusted hash");
        }
        let checkpoint = Self::from_bytes(&bytes)?;
        if &checkpoint.fingerprint != fingerprint
            || checkpoint.workload_id != workload_id || checkpoint.epoch != epoch {
            return Err("key checkpoint context mismatch");
        }
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> KeyCheckpoint {
        KeyCheckpoint::initial([1; 16], WorkloadId::from_bytes([2; 32]), [3; 32]).unwrap()
    }

    #[test]
    fn initial_record_is_immutable_and_lookup_requires_independent_pin() {
        let dir = crate::owner_file_access::private_test_dir();
        let checkpoint = initial();
        checkpoint.publish_initial(dir.path()).unwrap();
        let loaded = KeyCheckpoint::load_pinned(
            dir.path(), &checkpoint.fingerprint, checkpoint.workload_id, 1, &checkpoint.hash(),
        ).unwrap();
        assert_eq!(loaded.envelope_hash(), &[3; 32]);
        let alternative = KeyCheckpoint::initial(
            checkpoint.fingerprint, checkpoint.workload_id, [4; 32],
        ).unwrap();
        assert!(alternative.publish_initial(dir.path()).is_err());
        assert!(KeyCheckpoint::load_pinned(
            dir.path(), &checkpoint.fingerprint, checkpoint.workload_id, 1, &alternative.hash(),
        ).is_err());
        let path = KeyCheckpoint::path(dir.path(), &checkpoint.fingerprint, checkpoint.workload_id, 1);
        std::fs::write(&path, alternative.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(), &checkpoint.fingerprint, checkpoint.workload_id, 1, &checkpoint.hash(),
        ).is_err());
    }

    #[test]
    fn valid_successor_links_previous_record_but_cannot_be_activated() {
        let dir = crate::owner_file_access::private_test_dir();
        let previous = initial();
        let next = previous.successor([5; 32]).unwrap();
        assert_eq!(next.epoch, 2);
        assert_eq!(next.previous_hash, previous.hash());
        assert_eq!(next.workload_id.as_bytes(), previous.workload_id.as_bytes());
        assert!(previous.successor(previous.envelope_hash).is_err());
        assert!(next.publish_initial(dir.path()).is_err());
        let last = KeyCheckpoint::checked(
            previous.fingerprint, previous.workload_id, MAX_EPOCH, [6; 32], [7; 32],
        ).unwrap();
        assert!(last.successor([8; 32]).is_err());
    }

    #[test]
    fn rejects_cross_scope_and_wrong_epoch_even_with_matching_hash() {
        let dir = crate::owner_file_access::private_test_dir();
        let checkpoint = initial();
        let wrong_id = WorkloadId::from_bytes([9; 32]);
        let path = KeyCheckpoint::path(dir.path(), &checkpoint.fingerprint, wrong_id, 2);
        crate::owner_file_access::publish_new_private(&path, &checkpoint.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(), &checkpoint.fingerprint, wrong_id, 2, &checkpoint.hash(),
        ).is_err());
        let path = KeyCheckpoint::path(dir.path(), &[9; 16], checkpoint.workload_id, 1);
        crate::owner_file_access::publish_new_private(&path, &checkpoint.to_bytes()).unwrap();
        assert!(KeyCheckpoint::load_pinned(
            dir.path(), &[9; 16], checkpoint.workload_id, 1, &checkpoint.hash(),
        ).is_err());
    }

    #[test]
    fn checkpoint_parser_rejects_trailing_bytes_and_invalid_chain_fields() {
        let bytes = initial().to_bytes();
        assert!(KeyCheckpoint::from_bytes(&bytes[..LEN-1]).is_err());
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(KeyCheckpoint::from_bytes(&extra).is_err());
        for (offset, value) in [(5, 2), (57, 0), (90, 1), (57, 2)] {
            let mut bad = bytes;
            bad[offset] = value;
            assert!(KeyCheckpoint::from_bytes(&bad).is_err());
        }
    }

    #[test]
    fn two_concurrent_registrations_cannot_replace_the_winner() {
        let dir = crate::owner_file_access::private_test_dir();
        let first = initial();
        let second = KeyCheckpoint::initial(
            first.fingerprint, first.workload_id, [8; 32],
        ).unwrap();
        let root = dir.path();
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| first.publish_initial(root));
            let b = s.spawn(|| second.publish_initial(root));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        let winner = if a.is_ok() { first } else { second };
        assert!(KeyCheckpoint::load_pinned(
            root, &winner.fingerprint, winner.workload_id, 1, &winner.hash(),
        ).is_ok());
    }
}
