//! Versioned lab-only commitment. Inputs come from Machine after validation.
use super::{Id, Labels, Machine, Pins, Status};
use sha2::{Digest, Sha256};

pub(super) const HEADER: usize = 5 + 32 + 8 + 1;
pub(super) const RECORD: usize = 32 + 3 * 4 + 5 * 32 + 32 + 1 + 32;

pub(super) fn fixture_hash(validators: &[Id; 5], entries: &[(Pins<'_>, Labels)]) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"DecentralHost/ABCI/lab/fixture/v1\0");
    // All lengths and ordering have already been checked in Machine::new.
    let first = &entries[0].0;
    digest.update([first.chain.len() as u8]);
    digest.update(first.chain);
    digest.update(first.group);
    let mut sorted = *validators;
    sorted.sort_unstable();
    for key in sorted {
        digest.update(key);
    }
    digest.update([entries.len() as u8]);
    for (pins, labels) in entries {
        digest.update(pins.slot);
        for label in labels {
            digest.update(label);
        }
        for key in [pins.owner, pins.current, pins.next, pins.cancel] {
            digest.update(key);
        }
    }
    digest.finalize().into()
}

impl Machine<'_> {
    /// Big-endian, fixed-width slot records in BTreeMap handle order.
    pub fn canonical_state(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + RECORD * self.slots.len());
        bytes.extend_from_slice(b"DHAS\x01");
        bytes.extend(self.fixture_hash);
        bytes.extend(self.height.to_be_bytes());
        bytes.push(self.slots.len() as u8);
        for (handle, slot) in &self.slots {
            bytes.extend(handle);
            for epoch in [slot.key_epoch, slot.replica_epoch, slot.authorization_epoch] {
                bytes.extend(epoch.to_be_bytes());
            }
            for label in &slot.labels {
                bytes.extend(label);
            }
            bytes.extend(slot.authority);
            let (kind, operation) = match slot.status {
                Status::Open => (0, [0; 32]),
                Status::Replaced(id) => (1, id),
                Status::Cancelled(id) => (2, id),
            };
            bytes.push(kind);
            bytes.extend(operation);
        }
        bytes
    }

    pub fn app_hash(&self) -> Id {
        Sha256::new()
            .chain_update(b"DecentralHost/ABCI/lab/app-hash/v1\0")
            .chain_update(self.canonical_state())
            .finalize()
            .into()
    }
}
