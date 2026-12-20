//! One local observer in a private, trusted directory. No secret key is stored.
use super::super::writer_lock::WriterLock;
use super::{seal, verify, Observation, SigningKey, Trust, HEAD};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const DOMAIN: &[u8] = b"DecentralHost/RecoveryLab/observer-state/v1\0";
const FILE: &str = "observation.bin";
const BODY: usize = 32 + 1 + HEAD;
const SIZE: usize = BODY + 64;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid observer state or transition",
    )
}

pub(crate) struct Observer<'a> {
    root: PathBuf,
    trust: &'a Trust,
    key: &'a SigningKey,
    slot: u8,
    _lock: WriterLock,
    current: Observation,
}

impl<'a> Observer<'a> {
    #[cfg(all(test, target_os = "linux"))]
    #[allow(dead_code)] // Used by the separately compiled abci_state harness.
    pub(crate) fn duplicate_writer_for_test(&self) -> io::Result<File> {
        self._lock.duplicate_for_test()
    }

    // Bootstrap and advance accept only independently verified lab inputs.
    // The recovery query cannot initialize, repair or update this record.
    pub fn create(
        root: &Path,
        trust: &'a Trust,
        key: &'a SigningKey,
        initial: Observation,
    ) -> io::Result<Self> {
        if !initial.valid() {
            return Err(invalid());
        }
        let (root, slot, lock) = Self::lock(root, trust, key, true)?;
        let observer = Self {
            root,
            trust,
            key,
            slot,
            _lock: lock,
            current: initial,
        };
        observer.publish(|_| {})?;
        #[cfg(unix)]
        File::open(observer.root.parent().ok_or_else(invalid)?)?.sync_all()?;
        Ok(observer)
    }

    pub fn reopen(root: &Path, trust: &'a Trust, key: &'a SigningKey) -> io::Result<Self> {
        let (root, slot, lock) = Self::lock(root, trust, key, false)?;
        let current = Self::read(&root, trust, slot)?;
        Ok(Self {
            root,
            trust,
            key,
            slot,
            _lock: lock,
            current,
        })
    }

    fn lock(
        root: &Path,
        trust: &Trust,
        key: &SigningKey,
        fresh: bool,
    ) -> io::Result<(PathBuf, u8, WriterLock)> {
        let slot = trust
            .operators
            .iter()
            .position(|k| *k == key.verifying_key())
            .ok_or_else(invalid)? as u8;
        if fresh {
            fs::create_dir(root)?;
        }
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(invalid());
        }
        let root = fs::canonicalize(root)?;
        let path = root.join("writer.lock");
        if !fresh && !fs::symlink_metadata(&path)?.is_file() {
            return Err(invalid());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(fresh)
            .open(path)?;
        Ok((root, slot, WriterLock::acquire(lock)?))
    }

    fn read(root: &Path, trust: &Trust, slot: u8) -> io::Result<Observation> {
        let path = root.join(FILE);
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() || meta.len() != SIZE as u64 {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(SIZE + 1);
        File::open(path)?
            .take((SIZE + 1) as u64)
            .read_to_end(&mut bytes)?;
        let body =
            verify(&trust.operators[slot as usize], DOMAIN, &bytes, BODY).ok_or_else(invalid)?;
        if body[..32] != trust.context || body[32] != slot {
            return Err(invalid());
        }
        Observation::decode(&body[33..]).ok_or_else(invalid)
    }

    fn check(&self) -> io::Result<()> {
        if Self::read(&self.root, self.trust, self.slot)? != self.current {
            return Err(invalid());
        }
        Ok(())
    }

    fn sign_current(&self, query: &[u8], domain: &[u8]) -> io::Result<Vec<u8>> {
        self.check()?;
        let mut response = Sha256::digest(query).to_vec();
        response.push(self.slot);
        self.current.append(&mut response);
        Ok(seal(self.key, domain, response))
    }

    pub fn answer(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        self.trust
            .requested(super::QUERY, query)
            .ok_or_else(invalid)?;
        self.sign_current(query, super::REPLY)
    }

    /// Attest only to an exact, previously provisioned observation. No writes
    /// or automatic advancement are authorized by a client challenge.
    pub fn receipt(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        if self.trust.requested(super::STORAGE_QUERY, query) != Some(self.current) {
            return Err(invalid());
        }
        // A restart may follow a rename that never reached directory sync.
        self.check()?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.root.join(FILE))?
            .sync_all()?;
        #[cfg(unix)]
        {
            File::open(&self.root)?.sync_all()?;
            File::open(self.root.parent().ok_or_else(invalid)?)?.sync_all()?;
        }
        self.sign_current(query, super::STORAGE_RECEIPT)
    }

    // Consume on failure, including when a rename succeeded but sync failed.
    pub fn advance(self, next: Observation) -> io::Result<Self> {
        self.advance_observed(next, |_| {})
    }

    pub(crate) fn advance_observed(
        mut self,
        next: Observation,
        observe: impl Fn(bool),
    ) -> io::Result<Self> {
        self.check()?;
        if next == self.current {
            return Ok(self);
        }
        if !next.valid()
            || next.height != self.current.height + 1
            || next.block != self.current.successor
        {
            return Err(invalid());
        }
        self.current = next;
        self.publish(observe)?;
        Ok(self)
    }

    fn publish(&self, observe: impl Fn(bool)) -> io::Result<()> {
        let mut body = self.trust.context.to_vec();
        body.push(self.slot);
        self.current.append(&mut body);
        let bytes = seal(self.key, DOMAIN, body);
        let mut temp = NamedTempFile::new_in(&self.root)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        observe(false);
        let file = temp.persist(self.root.join(FILE)).map_err(|e| e.error)?;
        observe(true);
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        self.check()
    }
}
