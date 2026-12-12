// In-memory DHAX experiment. No consensus, durable commit or activation.
use super::{
    roles::{strict_key, Pins, Roles},
    wire::{self, Action},
};
use std::collections::{BTreeMap, BTreeSet};

#[path = "commitment.rs"]
mod commitment;

pub(crate) const MAX_TXS: usize = 64;
const MAX_PAYLOAD: usize = 48 * 1024;

type Id = [u8; 32];
type Labels = [Id; 5];

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Fixture,
    Height,
    Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Open,
    Replaced(Id),
    Cancelled(Id),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub key_epoch: u32,
    pub replica_epoch: u32,
    pub authorization_epoch: u32,
    pub labels: Labels,
    pub authority: Id,
    pub status: Status,
}

pub struct Machine<'a> {
    fixture_hash: Id,
    height: u64,
    slots: BTreeMap<Id, Slot>,
    roles: BTreeMap<Id, Roles<'a>>,
}

impl<'a> Machine<'a> {
    /// Caller supplies the independently trusted single-group lab fixture.
    pub fn new(validators: &[Id; 5], entries: &[(Pins<'a>, Labels)]) -> Result<Self, Error> {
        if !(1..=64).contains(&entries.len())
            || entries.windows(2).any(|p| p[0].0.slot >= p[1].0.slot)
        {
            return Err(Error::Fixture);
        }
        let first = &entries[0].0;
        if !(1..=32).contains(&first.chain.len())
            || !first
                .chain
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(Error::Fixture);
        }
        let mut keys = BTreeSet::new();
        for v in validators {
            strict_key(v).map_err(|_| Error::Fixture)?;
            if !keys.insert(*v) {
                return Err(Error::Fixture);
            }
        }
        let mut roles = BTreeMap::new();
        let mut slots = BTreeMap::new();
        for (p, labels) in entries {
            if p.chain != first.chain
                || p.group != first.group
                || p.slot == [0; 32]
                || labels[0] == [0; 32]
                || labels.windows(2).any(|pair| pair[0] >= pair[1])
                || [p.owner, p.current, p.next, p.cancel]
                    .iter()
                    .any(|k| !keys.insert(*k))
            {
                return Err(Error::Fixture);
            }
            roles.insert(p.slot, Roles::new(p.clone()).map_err(|_| Error::Fixture)?);
            slots.insert(
                p.slot,
                Slot {
                    key_epoch: 1,
                    replica_epoch: 1,
                    authorization_epoch: 1,
                    labels: *labels,
                    authority: p.current,
                    status: Status::Open,
                },
            );
        }
        Ok(Self {
            fixture_hash: commitment::fixture_hash(validators, entries),
            height: 0,
            slots,
            roles,
        })
    }

    pub fn slot(&self, id: &Id) -> Option<Slot> {
        self.slots.get(id).copied()
    }
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Evaluate only a bounded prefix against private scratch state.
    pub fn select<'t>(
        &self,
        height: i64,
        max_tx_bytes: i64,
        candidates: &[&'t [u8]],
    ) -> Result<Vec<&'t [u8]>, Error> {
        let h = u64::try_from(height).map_err(|_| Error::Height)?;
        if self.height.checked_add(1) != Some(h) {
            return Err(Error::Height);
        }
        let mut budget = u64::try_from(max_tx_bytes).map_err(|_| Error::Envelope)?;
        let mut remaining = MAX_PAYLOAD;
        let machine = self;
        let mut working = machine.slots.clone();
        let mut selected = Vec::new();
        for &tx in candidates.iter().take(MAX_TXS) {
            if tx.len() > wire::MAX_BYTES || tx.len() > remaining {
                continue;
            }
            // CometBFT Data.txs field 1: one tag and a length varint.
            // At most 743 bytes per transaction, hence at most two length bytes.
            let cost = tx.len() as u64 + if tx.len() < 128 { 2 } else { 3 };
            if cost > budget {
                continue;
            }
            if apply(&machine.roles, &mut working, h, tx).is_some() {
                budget -= cost;
                remaining -= tx.len();
                selected.push(tx);
            }
        }
        Ok(selected)
    }

    fn stage(&self, h: u64, txs: &[&[u8]]) -> Result<(BTreeMap<Id, Slot>, Vec<u32>), Error> {
        if h > i64::MAX as u64 || self.height.checked_add(1) != Some(h) {
            return Err(Error::Height);
        }
        if txs.len() > MAX_TXS {
            return Err(Error::Envelope);
        }
        let mut total = 0usize;
        for bytes in txs {
            total = total.checked_add(bytes.len()).ok_or(Error::Envelope)?;
            if bytes.len() > wire::MAX_BYTES || total > MAX_PAYLOAD {
                return Err(Error::Envelope);
            }
        }
        let mut working = self.slots.clone();
        let mut codes = Vec::with_capacity(txs.len());
        for bytes in txs {
            let accepted = apply(&self.roles, &mut working, h, bytes).is_some();
            codes.push(if accepted { 0 } else { 1 });
        }
        Ok((working, codes))
    }

    pub fn accepts_proposal(&self, h: u64, txs: &[&[u8]]) -> bool {
        self.stage(h, txs)
            .is_ok_and(|(_, codes)| codes.iter().all(|c| *c == 0))
    }

    /// Advance the in-memory model only. Always re-execute, even after a successful preview.
    pub fn execute(&mut self, h: u64, txs: &[&[u8]]) -> Result<Vec<u32>, Error> {
        let (slots, codes) = self.stage(h, txs)?;
        self.slots = slots;
        self.height = h;
        Ok(codes)
    }
}

fn apply(
    roles: &BTreeMap<Id, Roles<'_>>,
    slots: &mut BTreeMap<Id, Slot>,
    h: u64,
    bytes: &[u8],
) -> Option<()> {
    let tx = wire::decode(bytes).ok()?;
    let slot = slots.get_mut(&tx.slot)?;
    if slot.status != Status::Open
        || tx.key_epoch != slot.key_epoch
        || tx.replica_epoch != slot.replica_epoch
        || tx.authorization_epoch != slot.authorization_epoch
        || tx.previous.labels != slot.labels
        || tx.previous.authority != slot.authority
        || !(tx.first..=tx.last).contains(&h)
    {
        return None;
    }
    // Re-decode the same immutable bytes inside the independent role verifier.
    roles.get(&tx.slot)?.verify_signatures(bytes).ok()?;
    *slot = match tx.action {
        Action::Replace {
            next_epoch, next, ..
        } => Slot {
            replica_epoch: next_epoch,
            labels: next.labels,
            authority: next.authority,
            status: Status::Replaced(tx.operation),
            ..*slot
        },
        Action::Cancel { .. } => Slot {
            authorization_epoch: slot.authorization_epoch.checked_add(1)?,
            status: Status::Cancelled(tx.operation),
            ..*slot
        },
    };
    Some(())
}
