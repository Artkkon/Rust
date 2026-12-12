//! In-process proposal policy. All scratch state is private to one call.
use super::super::super::{apply, wire, MAX_PAYLOAD, MAX_TXS};
use super::{Error, Phase, Session};

impl Session<'_> {
    /// NEW and RECHECK use identical rules and never reserve a slot.
    pub fn check_tx(&self, tx: &[u8]) -> Result<u32, Error> {
        let machine = &self.store.machine;
        let slots = match &self.phase {
            Phase::Ready => &machine.slots,
            Phase::Pending { durable_slots, .. } => durable_slots,
            Phase::Halted => return Err(Error::Halted),
            Phase::NeedInit => return Err(Error::Order),
        };
        let height = self
            .durable
            .height
            .checked_add(1)
            .filter(|h| *h <= i64::MAX as u64)
            .ok_or(Error::Block)?;
        if tx.len() > wire::MAX_BYTES {
            return Ok(1);
        }
        let mut working = slots.clone();
        Ok(
            if apply(&machine.roles, &mut working, height, tx).is_some() {
                0
            } else {
                1
            },
        )
    }

    fn proposal_height(&self, height: i64) -> Result<u64, Error> {
        match self.phase {
            Phase::Ready => {}
            Phase::Halted => return Err(Error::Halted),
            _ => return Err(Error::Order),
        }
        let h = u64::try_from(height).map_err(|_| Error::Block)?;
        if self.durable.height.checked_add(1) != Some(h) {
            return Err(Error::Block);
        }
        Ok(h)
    }

    /// Examine only a bounded prefix. Do not copy or manufacture transactions.
    pub fn prepare_proposal<'t>(
        &self,
        height: i64,
        max_tx_bytes: i64,
        candidates: &[&'t [u8]],
    ) -> Result<Vec<&'t [u8]>, Error> {
        let h = self.proposal_height(height)?;
        let mut budget = u64::try_from(max_tx_bytes).map_err(|_| Error::Block)?;
        let mut remaining = MAX_PAYLOAD;
        let machine = &self.store.machine;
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

    /// The engine validates its own block budget. ProcessProposal carries no max_tx_bytes.
    pub fn process_proposal(&self, height: i64, txs: &[&[u8]]) -> Result<bool, Error> {
        let h = match self.proposal_height(height) {
            Ok(h) => h,
            Err(Error::Block) => return Ok(false),
            Err(other) => return Err(other),
        };
        Ok(self.store.machine.accepts_proposal(h, txs))
    }
}
