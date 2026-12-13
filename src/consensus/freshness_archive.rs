//! Immutable historical evidence in a trusted, private directory.
use super::{
    Id, Observation, StorageQuorum, Trust, QUERY_BODY, REPLY_BODY, STORAGE_QUERY, STORAGE_RECEIPT,
};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::io::Write;
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};
#[cfg(test)]
use tempfile::NamedTempFile;

const MAGIC: &[u8; 4] = b"DHQ1";
const QUERY_END: usize = 4 + QUERY_BODY + 64;
const FRAME: usize = REPLY_BODY + 64;
const MAX: usize = QUERY_END + 5 * FRAME;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid historical storage quorum",
    )
}

fn load(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > MAX as u64 {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(MAX + 1);
    File::open(path)?
        .take((MAX + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
impl StorageQuorum {
    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(MAX);
        data.extend(MAGIC);
        data.extend(&self.query);
        for receipt in &self.receipts {
            data.extend(receipt);
        }
        data
    }

    /// Retain independently before publication to reconcile an uncertain exit.
    pub fn archive_digest(&self) -> Id {
        Sha256::digest(self.encode()).into()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.save_observed(path, |_| {})
    }

    pub(crate) fn save_observed(&self, path: &Path, observe: impl Fn(bool)) -> io::Result<()> {
        let path = std::path::absolute(path)?;
        let root = path.parent().ok_or_else(invalid)?;
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(invalid());
        }
        let data = self.encode();
        let mut tmp = NamedTempFile::new_in(root)?;
        tmp.write_all(&data)?;
        tmp.as_file().sync_all()?;
        observe(false);
        let file = tmp.persist_noclobber(&path).map_err(|e| e.error)?;
        observe(true);
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        File::open(root)?.sync_all()?;
        if load(&path)? != data {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Trust {
    /// The caller supplies both expected values independently. No clock,
    /// live attempt or recovery permission is reconstructed from this file.
    pub fn reopen_archive(
        &self,
        path: &Path,
        expected: Id,
        head: Observation,
    ) -> io::Result<StorageQuorum> {
        let data = load(path)?;
        if (data.len() != QUERY_END + 4 * FRAME && data.len() != MAX)
            || !data.starts_with(MAGIC)
            || Id::from(Sha256::digest(&data)) != expected
        {
            return Err(invalid());
        }
        let query = &data[4..QUERY_END];
        if self.requested(STORAGE_QUERY, query) != Some(head) {
            return Err(invalid());
        }
        let hash = Sha256::digest(query).into();
        let mut signers = 0u8;
        let mut receipts = Vec::with_capacity(5);
        let mut previous = None;
        for frame in data[QUERY_END..].chunks_exact(FRAME) {
            let (slot, observed) = self
                .verified_frame(STORAGE_RECEIPT, &hash, frame)
                .ok_or_else(invalid)?;
            if observed != head || previous.is_some_and(|p| slot <= p) {
                return Err(invalid());
            }
            previous = Some(slot);
            signers |= 1 << slot;
            receipts.push(frame.to_vec());
        }
        Ok(StorageQuorum {
            query: query.to_vec(),
            receipts,
            signers,
        })
    }
}
