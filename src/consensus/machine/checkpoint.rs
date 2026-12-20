// Single-writer synthetic lab in a trusted, private directory. No live activation.
use super::super::writer_lock::WriterLock;
use super::{Id, Labels, Machine, Pins, Status};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const PREFIX: usize = 5 + 32 + 32;
use super::commitment::{HEADER, RECORD};
const NAME: &str = "state.dhac";
const LOCK: &str = "writer.lock";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub height: u64,
    pub block: Id,
    pub app_hash: Id,
}

impl Head {
    pub(super) fn follows(self, prior: Self) -> bool {
        prior.height.checked_add(1) == Some(self.height)
            && self.height <= i64::MAX as u64
            && self.block != [0; 32]
            && self.block != prior.block
    }
}

pub struct Store<'a> {
    root: PathBuf,
    _lock: WriterLock,
    machine: Machine<'a>,
    block: Id,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid lab checkpoint or head")
}
fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn read(root: &Path, len: usize) -> io::Result<Vec<u8>> {
    let path = root.join(NAME);
    let meta = fs::symlink_metadata(&path)?;
    require(meta.is_file() && meta.len() == len as u64)?;
    let mut bytes = Vec::with_capacity(len);
    File::open(path)?
        .take(len as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(bytes.len() == len)?;
    Ok(bytes)
}

impl<'a> Store<'a> {
    fn locked(root: &Path, machine: Machine<'a>, fresh: bool) -> io::Result<Self> {
        if fresh {
            fs::create_dir(root)?;
        }
        require(fs::symlink_metadata(root)?.is_dir())?;
        let path = root.join(LOCK);
        if !fresh {
            require(fs::symlink_metadata(&path)?.is_file())?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(fresh)
            .open(path)?;
        let lock = WriterLock::acquire(lock)?;
        Ok(Self {
            root: root.to_owned(),
            _lock: lock,
            machine,
            block: [0; 32],
        })
    }

    pub fn create(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
    ) -> io::Result<Self> {
        let machine = Machine::new(validators, entries).map_err(|_| invalid())?;
        let store = Self::locked(root, machine, true)?;
        store.publish(|_| {})?;
        Ok(store)
    }

    pub fn view(&self) -> &Machine<'a> {
        &self.machine
    }

    pub fn head(&self) -> Head {
        Head {
            height: self.machine.height(),
            block: self.block,
            app_hash: self.machine.app_hash(),
        }
    }

    fn encoded(&self) -> Vec<u8> {
        let mut bytes = b"DHAC\x01".to_vec();
        bytes.extend(self.block);
        bytes.extend(self.machine.app_hash());
        bytes.extend(self.machine.canonical_state());
        bytes
    }

    pub fn reopen(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
        expected: Head,
    ) -> io::Result<Self> {
        Self::open_matching(root, validators, entries, expected, None)
    }

    /// Identify the current image only. Never return a writable handle
    /// validated against an alternative head or replay the transaction.
    pub fn reconcile(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
        prior: Head,
        next: Head,
    ) -> io::Result<Head> {
        Ok(
            match Self::resume_prior(root, validators, entries, prior, next)? {
                Some(_) => prior,
                None => next,
            },
        )
    }

    /// Keep the same writer lock through a retry. The successor is never
    /// returned as a writable store, even if a previous reply was lost.
    pub(crate) fn resume_prior(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
        prior: Head,
        next: Head,
    ) -> io::Result<Option<Self>> {
        require((prior.height == 0) == (prior.block == [0; 32]) && next.follows(prior))?;
        let store = Self::open_matching(root, validators, entries, prior, Some(next))?;
        Ok((store.verified_head()? == prior).then_some(store))
    }

    fn open_matching(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
        prior: Head,
        next: Option<Head>,
    ) -> io::Result<Self> {
        let machine = Machine::new(validators, entries).map_err(|_| invalid())?;
        let mut store = Self::locked(root, machine, false)?;
        let bytes = read(root, PREFIX + HEADER + entries.len() * RECORD)?;
        // The block ID only selects a candidate. Full reconstruction and
        // byte equality below remain mandatory for either pinned image.
        let expected = next.filter(|h| bytes[5..37] == h.block).unwrap_or(prior);
        require(
            expected.height <= i64::MAX as u64
                && (expected.height == 0) == (expected.block == [0; 32]),
        )?;
        store.block = expected.block;
        store.machine.height = expected.height;

        // Reconstruct only reachable terminal changes on top of the original pins.
        // Exact re-encoding checks every other byte, including handles, epochs,
        // header, fixture digest, authorities, operation padding and stored hash.
        for ((p, original), record) in entries
            .iter()
            .zip(bytes[PREFIX + HEADER..].as_chunks::<RECORD>().0)
        {
            let slot = store.machine.slots.get_mut(&p.slot).ok_or_else(invalid)?;
            let op: Id = record[237..].try_into().map_err(|_| invalid())?;
            if record[236] != 0 {
                require(expected.height > 0 && op != [0; 32])?;
            }
            match record[236] {
                0 => {}
                1 => {
                    for (dst, src) in slot
                        .labels
                        .iter_mut()
                        .zip(record[44..204].as_chunks::<32>().0)
                    {
                        dst.copy_from_slice(src);
                    }
                    require(
                        slot.labels[0] != [0; 32]
                            && slot.labels.windows(2).all(|p| p[0] < p[1])
                            && slot.labels.iter().filter(|l| original.contains(l)).count() == 4,
                    )?;
                    slot.replica_epoch = 2;
                    slot.authority = p.next;
                    slot.status = Status::Replaced(op);
                }
                2 => {
                    slot.authorization_epoch = 2;
                    slot.status = Status::Cancelled(op);
                }
                _ => return Err(invalid()),
            }
        }
        require(store.head() == expected && store.encoded() == bytes)?;
        Ok(store)
    }

    // Consume the handle. Any I/O failure, including an ambiguous post-rename
    // failure, requires explicit reopen before another block may be applied.
    pub fn commit(self, h: u64, block: Id, txs: &[&[u8]]) -> io::Result<(Self, Vec<u32>)> {
        self.commit_observed(h, block, txs, |_| {})
    }

    pub(crate) fn commit_observed(
        mut self,
        h: u64,
        block: Id,
        txs: &[&[u8]],
        observe: impl Fn(bool),
    ) -> io::Result<(Self, Vec<u32>)> {
        let codes = self.stage_block(h, block, txs)?;
        self.publish(observe)?;
        Ok((self, codes))
    }

    /// Recheck the locked on-disk snapshot before disclosing the head.
    pub fn verified_head(&self) -> io::Result<Head> {
        let prior = self.encoded();
        require(read(&self.root, prior.len())? == prior)?;
        Ok(self.head())
    }

    fn stage_block(&mut self, h: u64, block: Id, txs: &[&[u8]]) -> io::Result<Vec<u32>> {
        require(block != [0; 32] && block != self.block)?;
        self.verified_head()?;
        let codes = self.machine.execute(h, txs).map_err(|_| invalid())?;
        self.block = block;
        Ok(codes)
    }

    // Offline proposals must be entirely valid. The engine's execution path
    // above still returns an ordered code for every transaction in a block.
    fn stage_proposal(&mut self, h: u64, block: Id, txs: &[&[u8]]) -> io::Result<Head> {
        let codes = self.stage_block(h, block, txs)?;
        require(codes.iter().all(|&code| code == 0))?;
        Ok(self.head())
    }

    /// Consume the handle so a preview can never leak into a later commit.
    pub fn preview_next(mut self, block: Id, txs: &[&[u8]]) -> io::Result<Head> {
        let h = self.machine.height().checked_add(1).ok_or_else(invalid)?;
        self.stage_proposal(h, block, txs)
    }

    /// Hold the writer lock from verified reopen through publication. A
    /// rejected operation or conflicting expected head must not advance height.
    pub fn advance(mut self, expected: Head, txs: &[&[u8]]) -> io::Result<Head> {
        let candidate = self.stage_proposal(expected.height, expected.block, txs)?;
        require(candidate == expected)?;
        self.publish(|_| {})?;
        Ok(candidate)
    }

    /// Offline lab only. The caller independently pins both heads. Hold all
    /// five locks until readback. A retry may find any subset already saved.
    pub(crate) fn recover_five(
        root: &Path,
        validators: &[Id; 5],
        entries: &[(Pins<'a>, Labels)],
        prior: Head,
        next: Head,
        replacement: &[u8],
        published: impl Fn(usize),
    ) -> io::Result<usize> {
        require(fs::symlink_metadata(root)?.is_dir())?;
        require(prior.height == 1 && prior.block != [0; 32] && next.follows(prior))?;
        // Check the signed transition even when every store already advanced.
        let mut reference = Machine::new(validators, entries).map_err(|_| invalid())?;
        reference.execute(1, &[]).map_err(|_| invalid())?;
        require(reference.app_hash() == prior.app_hash)?;
        let tx = super::wire::decode(replacement).map_err(|_| invalid())?;
        require(matches!(tx.action, super::wire::Action::Replace { .. }))?;
        require(
            reference
                .execute(2, &[replacement])
                .map_err(|_| invalid())?
                == [0],
        )?;
        require(reference.app_hash() == next.app_hash)?;

        let mut stores = Vec::with_capacity(5);
        for i in 0..5 {
            let path = root.join(format!("node{i}"));
            let mut store = Self::open_matching(&path, validators, entries, prior, Some(next))?;
            let pending = store.verified_head()? == prior;
            if pending {
                require(store.stage_proposal(2, next.block, &[replacement])? == next)?;
            }
            stores.push((store, pending));
        }
        // Each rename is independent. Never roll back an already published image.
        let mut count = 0;
        for (i, (store, pending)) in stores.iter().enumerate() {
            if *pending {
                store.publish(|_| {})?;
                count += 1;
                published(i);
            }
        }
        for (store, _) in &stores {
            require(store.verified_head()? == next)?;
        }
        Ok(count)
    }

    fn publish(&self, observe: impl Fn(bool)) -> io::Result<()> {
        let bytes = self.encoded();
        let mut tmp = NamedTempFile::new_in(&self.root)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        observe(false);
        let file = tmp.persist(self.root.join(NAME)).map_err(|e| e.error)?;
        observe(true);
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        require(read(&self.root, bytes.len())? == bytes)
    }
}
