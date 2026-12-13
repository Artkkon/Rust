use super::super::{apply, wire, Slot};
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

// The disposable lab proposes an empty genesis block, optionally followed
// by exactly one externally signed operation at height two.
use std::sync::mpsc::{channel, Receiver, Sender};
struct Lab {
    operation: Option<Vec<u8>>,
    pause: Option<(Sender<Head>, Receiver<()>)>,
    report: Option<Sender<Head>>,
    successor: bool,
    resumed: Option<u64>,
}

impl Lab {
    fn target(&self) -> u64 {
        if let Some(height) = self.resumed {
            height
        } else if self.successor {
            3
        } else if self.operation.is_some() {
            2
        } else {
            1
        }
    }
    fn block(&self, h: i64) -> Result<Option<&[u8]>, Error> {
        if let Some(height) = self.resumed {
            return if h == height as i64 {
                Ok(None)
            } else {
                Err(Error::Block)
            };
        }
        match h {
            1 => Ok(None),
            3 if self.successor => Ok(None),
            2 if self.operation.is_some() => Ok(self.operation.as_deref()),
            _ => Err(Error::Block),
        }
    }
}

pub struct Session<'a> {
    store: Store<'a>,
    durable: Head,
    phase: Phase,
    expected: Option<Head>,
    rejoin_report: Option<Sender<Head>>,
    interrupt_at: Option<(u64, Sender<Head>, Receiver<()>)>,
    lab: Option<Lab>,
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
            expected: None,
            rejoin_report: None,
            interrupt_at: None,
            lab: None,
        }
    }

    /// Disposable five-process run. Only the engine knows the new block ID.
    pub fn validator_lab(store: Store<'a>, operation: Option<&[u8]>) -> Result<Self, Error> {
        let mut app = Self::new(store);
        if app.durable.height != 0 {
            return Err(Error::Order);
        }
        if let Some(tx) = operation {
            wire::decode(tx).map_err(|_| Error::Block)?;
        }
        app.lab = Some(Lab {
            operation: operation.map(<[u8]>::to_vec),
            pause: None,
            report: None,
            successor: false,
            resumed: None,
        });
        Ok(app)
    }

    /// One empty block after a full laboratory restart at height three.
    pub fn resume_lab(store: Store<'a>) -> Result<Self, Error> {
        Self::resume_empty(store, 3)
    }

    pub fn resume_after_replacement(store: Store<'a>) -> Result<Self, Error> {
        Self::resume_empty(store, 2)
    }

    fn resume_empty(store: Store<'a>, prior: u64) -> Result<Self, Error> {
        if store.verified_head().map_err(|_| Error::Storage)?.height != prior {
            return Err(Error::Order);
        }
        let mut app = Self::new(store);
        app.lab = Some(Lab {
            operation: None,
            pause: None,
            report: None,
            successor: false,
            resumed: Some(prior + 1),
        });
        Ok(app)
    }

    /// Disposable fault experiment only. Never pause a normal ABCI session.
    pub fn pause_first_commit(&mut self) -> Result<(Receiver<Head>, Sender<()>), Error> {
        let lab = self.lab.as_mut().ok_or(Error::Order)?;
        if lab.successor
            || lab.pause.is_some()
            || lab.operation.is_none()
            || !matches!(self.phase, Phase::NeedInit)
        {
            return Err(Error::Order);
        }
        let (notify, head) = channel();
        let (release, wait) = channel();
        lab.pause = Some((notify, wait));
        Ok((head, release))
    }

    /// One notification from each online application after block two is durable.
    pub fn report_second_commit(&mut self) -> Result<Receiver<Head>, Error> {
        let lab = self.lab.as_mut().ok_or(Error::Order)?;
        if self.interrupt_at.is_some()
            || lab.operation.is_none()
            || lab.report.is_some()
            || !matches!(self.phase, Phase::NeedInit)
        {
            return Err(Error::Order);
        }
        let (send, recv) = channel();
        lab.report = Some(send);
        Ok(recv)
    }

    /// Only the explicit proof lab can extend a replacement by one empty block.
    pub fn enable_replacement_proof(&mut self) -> Result<Receiver<Head>, Error> {
        self.configure_proof(false)
    }

    /// The four remaining validators must be gated before proof mode is enabled.
    pub fn enable_offline_proof(&mut self) -> Result<Receiver<Head>, Error> {
        self.configure_proof(true)
    }

    fn configure_proof(&mut self, paused: bool) -> Result<Receiver<Head>, Error> {
        let lab = self.lab.as_ref().ok_or(Error::Order)?;
        let tx = wire::decode(lab.operation.as_deref().ok_or(Error::Order)?)
            .map_err(|_| Error::Block)?;
        if lab.pause.is_some() != paused || !matches!(tx.action, wire::Action::Replace { .. }) {
            return Err(Error::Order);
        }
        let rx = self.report_second_commit()?;
        self.lab.as_mut().ok_or(Error::Order)?.successor = true;
        Ok(rx)
    }

    /// Only the offline, externally pinned runner uses this restriction.
    pub fn pinned(store: Store<'a>, expected: Head) -> Result<Self, Error> {
        let mut app = Self::new(store);
        if !expected.follows(app.durable) {
            return Err(Error::Block);
        }
        app.expected = Some(expected);
        Ok(app)
    }

    /// Keep the ordinary pinned catch-up path until the exact second
    /// block is durable. No operation bytes are supplied by the supervisor.
    pub fn rejoin_proof(store: Store<'a>, second: Head) -> Result<(Self, Receiver<Head>), Error> {
        let mut app = Self::pinned(store, second)?;
        if second.height != 2 {
            return Err(Error::Order);
        }
        let (send, receive) = channel();
        app.rejoin_report = Some(send);
        Ok((app, receive))
    }

    /// Only the returning lab validator can lose its height-three Commit reply.
    pub fn interrupt_third_commit(&mut self) -> Result<(Receiver<Head>, Sender<()>), Error> {
        if self.rejoin_report.is_none()
            || self.interrupt_at.is_some()
            || self.durable.height != 1
            || !matches!(self.phase, Phase::Ready)
        {
            return Err(Error::Order);
        }
        let (notify, published) = channel();
        let (stop, wait) = channel();
        self.interrupt_at = Some((3, notify, wait));
        Ok((published, stop))
    }

    pub fn interrupt_replacement_commit(&mut self) -> Result<(Receiver<Head>, Sender<()>), Error> {
        let lab = self.lab.as_ref().ok_or(Error::Order)?;
        if self.interrupt_at.is_some()
            || !matches!(self.phase, Phase::NeedInit)
            || lab.pause.is_none()
            || lab.report.is_some()
            || lab.target() != 2
            || !matches!(
                wire::decode(lab.operation.as_deref().ok_or(Error::Order)?)
                    .map_err(|_| Error::Block)?
                    .action,
                wire::Action::Replace { .. }
            )
        {
            return Err(Error::Order);
        }
        let (notify, published) = channel();
        let (stop, wait) = channel();
        self.interrupt_at = Some((2, notify, wait));
        Ok((published, stop))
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
        transport::respond(input, output, || {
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
        if let Some(lab) = &self.lab {
            if lab.block(height)?.as_slice() != txs {
                return Err(Error::Block);
            }
        }
        if self.rejoin_report.is_some() {
            let [raw] = txs else { return Err(Error::Block) };
            if !matches!(
                wire::decode(raw).map_err(|_| Error::Block)?.action,
                wire::Action::Replace { .. }
            ) {
                return Err(Error::Block);
            }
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
        if self.lab.is_some() && codes.iter().any(|&code| code != 0) {
            return Err(Error::Block);
        }
        if let Some(expected) = self.expected {
            if self.store.head() != expected || codes.iter().any(|&code| code != 0) {
                return Err(Error::Block);
            }
        }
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
        if let Some(report) = self.rejoin_report.take() {
            if self.expected.take() != Some(self.durable) || self.durable.height != 2 {
                return Err(Error::Block);
            }
            self.lab = Some(Lab {
                operation: None,
                pause: None,
                report: Some(report),
                successor: true,
                resumed: None,
            });
        }
        if self.durable.height == 2 {
            if let Some(send) = self.lab.as_mut().and_then(|lab| lab.report.take()) {
                send.send(self.durable).map_err(|_| Error::Order)?;
            }
        }
        if self
            .interrupt_at
            .as_ref()
            .is_some_and(|(height, _, _)| *height == self.durable.height)
        {
            if let Some((_, notify, wait)) = self.interrupt_at.take() {
                let head = self.store.verified_head().map_err(|_| Error::Storage)?;
                if head != self.durable {
                    return Err(Error::Storage);
                }
                notify.send(head).map_err(|_| Error::Order)?;
                // Never acknowledge this commit, including on timeout or lost supervision.
                let _ = wait.recv_timeout(std::time::Duration::from_secs(30));
                return Err(Error::Order);
            }
        }
        // Already published. If supervision is lost, stay halted and require reopen.
        if let Some((notify, wait)) = self.lab.as_mut().and_then(|lab| lab.pause.take()) {
            notify.send(self.durable).map_err(|_| Error::Order)?;
            wait.recv_timeout(std::time::Duration::from_secs(30))
                .map_err(|_| Error::Order)?;
            if self.store.verified_head().map_err(|_| Error::Storage)? != self.durable {
                return Err(Error::Storage);
            }
        }
        self.phase = Phase::Ready;
        Ok(0)
    }
}

use std::io::{self, Read, Write};
use transport::{invalid, read_bounded, read_frame};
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

    /// Caller must discard the connection after any framing or I/O error.
    /// A well-framed invalid transaction receives code 1 and leaves it usable.
    pub fn respond_mempool(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_frame(input)?;
        let (bytes, flush) = check_tx::answer(&raw, |tx| {
            self.check_tx(tx)
                .map_err(|_| io::Error::other("CheckTx unavailable"))
        })?;
        output.write_all(&bytes)?;
        if flush {
            output.flush()?;
        }
        Ok(())
    }

    /// Only call on the lab consensus path. Entries originate in local
    /// configuration. The request cannot enroll slots, role keys or validators.
    pub fn respond_init_chain(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        let result = self.init_exchange(input, output, entries);
        if result.is_err() {
            self.phase = Phase::Halted;
        }
        result
    }

    fn init_exchange(
        &mut self,
        input: &mut impl Read,
        output: &mut impl Write,
        entries: &[(Pins<'_>, Labels)],
    ) -> io::Result<()> {
        if self.durable.height != 0 || !matches!(self.phase, Phase::NeedInit | Phase::Ready) {
            return Err(invalid());
        }
        let raw = read_frame(input)?;
        let reply = init_chain::answer(&raw, self.durable.app_hash, |chain, validators| {
            self.init_chain(chain, 1, validators, entries)
                .map(|_| ())
                .map_err(|_| invalid())
        })?;
        output.write_all(&reply)
    }

    pub fn respond_proposal(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> io::Result<()> {
        let raw = read_bounded(input, proposal_wire::MAX_FRAME)?;
        if !matches!(self.phase, Phase::Ready) {
            return Err(invalid());
        }
        let machine = self.store.view();
        let reply = if let Some(lab) = &self.lab {
            let tx = lab
                .block(self.durable.height as i64 + 1)
                .map_err(|_| invalid())?;
            proposal_wire::answer_with_plan(&raw, machine, Some(tx.as_slice()))?
        } else {
            proposal_wire::answer(&raw, machine)?
        };
        output.write_all(&reply)
    }
}
