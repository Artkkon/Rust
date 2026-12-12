//! Local ABCI lifecycle model. The only path from pending to durable is Commit.
#[path = "check_tx.rs"]
mod check_tx;
#[path = "execution_wire.rs"]
mod execution_wire;
#[path = "init_chain.rs"]
mod init_chain;
#[path = "proposal_wire.rs"]
mod proposal_wire;
#[path = "proposals.rs"]
mod proposals;

#[path = "server.rs"]
pub mod server;

use super::super::Slot;
use super::{read, Head, Id, Labels, Machine, Pins, Store};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
pub struct Info {
    pub height: u64,
    pub app_hash: Id,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finalized {
    pub codes: Vec<u32>,
    pub app_hash: Id,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Order,
    Genesis,
    Block,
    Storage,
    Halted,
}

enum Phase {
    NeedInit,
    Ready,
    // Preserve the exact old disk image. The locked store now holds the
    // candidate state privately until publish succeeds or this session dies.
    Pending {
        prior: Vec<u8>,
        durable_slots: BTreeMap<Id, Slot>,
    },
    Halted,
}

pub struct Session<'a> {
    store: Store<'a>,
    durable: Head,
    phase: Phase,
}

impl<'a> Session<'a> {
    pub fn new(store: Store<'a>) -> Self {
        let durable = store.head();
        let phase = if durable.height == 0 {
            Phase::NeedInit
        } else {
            Phase::Ready
        };
        Self {
            store,
            durable,
            phase,
        }
    }

    pub fn info(&self) -> Result<Info, Error> {
        if matches!(self.phase, Phase::Halted) {
            return Err(Error::Halted);
        }
        Ok(Info {
            height: self.durable.height,
            app_hash: self.durable.app_hash,
        })
    }

    /// One framed message. The handler borrows the session read-only.
    pub fn respond_read_only(
        &self,
        input: &mut impl std::io::Read,
        output: &mut impl std::io::Write,
    ) -> std::io::Result<()> {
        crate::transport::respond(input, output, || {
            let info = self
                .info()
                .map_err(|_| std::io::Error::other("ABCI session unavailable"))?;
            Ok((info.height, info.app_hash))
        })
    }

    // Consume the phase before a fallible call. Any protocol or I/O error
    // leaves the session halted, with the lock held until explicit drop.
    fn begin(&mut self) -> Result<Phase, Error> {
        match std::mem::replace(&mut self.phase, Phase::Halted) {
            Phase::Halted => Err(Error::Halted),
            phase => Ok(phase),
        }
    }

    /// The caller provides decoded synthetic pins, not arbitrary genesis JSON.
    pub fn init_chain(
        &mut self,
        chain: &[u8],
        initial_height: i64,
        validators: &[(Id, i64); 5],
        entries: &[(Pins<'_>, Labels)],
    ) -> Result<Id, Error> {
        if !matches!(self.begin()?, Phase::NeedInit | Phase::Ready) || self.durable.height != 0 {
            return Err(Error::Order);
        }
        if initial_height != 1
            || validators.iter().any(|(_, power)| *power != 1)
            || entries.first().map(|(pins, _)| pins.chain) != Some(chain)
        {
            return Err(Error::Genesis);
        }
        let keys = validators.map(|(key, _)| key);
        let fixture = Machine::new(&keys, entries).map_err(|_| Error::Genesis)?;
        if fixture.app_hash() != self.durable.app_hash {
            return Err(Error::Genesis);
        }
        self.phase = Phase::Ready;
        Ok(self.durable.app_hash)
    }

    pub fn finalize_block(
        &mut self,
        height: i64,
        hash: &[u8],
        txs: &[&[u8]],
    ) -> Result<Finalized, Error> {
        if !matches!(self.begin()?, Phase::Ready) {
            return Err(Error::Order);
        }
        let block: Id = hash.try_into().map_err(|_| Error::Block)?;
        if block == [0; 32] || block == self.durable.block {
            return Err(Error::Block);
        }
        let h = u64::try_from(height).map_err(|_| Error::Block)?;
        let prior = self.store.encoded();
        let durable_slots = self.store.machine.slots.clone();
        let codes = self
            .store
            .machine
            .execute(h, txs)
            .map_err(|_| Error::Block)?;
        self.store.block = block;
        let app_hash = self.store.machine.app_hash();
        self.phase = Phase::Pending {
            prior,
            durable_slots,
        };
        Ok(Finalized { codes, app_hash })
    }

    /// Empty ABCI Commit request. Retain all blocks (retain_height = 0).
    pub fn commit(&mut self) -> Result<i64, Error> {
        self.commit_observed(|_| {})
    }

    pub(crate) fn commit_observed(&mut self, observe: impl Fn(bool)) -> Result<i64, Error> {
        let Phase::Pending { prior, .. } = self.begin()? else {
            return Err(Error::Order);
        };
        if read(&self.store.root, prior.len()).map_err(|_| Error::Storage)? != prior {
            return Err(Error::Storage);
        }
        self.store.publish(observe).map_err(|_| Error::Storage)?;
        self.durable = self.store.head();
        self.phase = Phase::Ready;
        Ok(0)
    }
}
