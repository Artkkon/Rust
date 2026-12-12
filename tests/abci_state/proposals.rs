//! In-process proposal policy. All scratch state is private to one call.
use super::{Error, Phase, Session};
impl Session<'_> {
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
        self.proposal_height(height)?;
        self.store
            .machine
            .select(height, max_tx_bytes, candidates)
            .map_err(|_| Error::Block)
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
