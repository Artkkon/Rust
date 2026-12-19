//! Host-local evidence for the first recorded acknowledgement of a context.
//! No peer-selected path, network lookup, overwrite, repair or retransmission.
use super::{QUERY_SIZE, RESPONSE, receipt};
use crate::owner_file_access::{open_regular, publish_new_private};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"DHAC\x00\x01";
const SIZE: usize = MAGIC.len() + QUERY_SIZE + 32 + 32;

#[derive(Debug, PartialEq, Eq)]
pub enum History {
    Unknown,
    AcknowledgedAtLeastOnce,
}

// Bound by the operator before accepting a connection. The stream gets only
// the ability to record one validated acknowledgement at this fixed location.
pub(super) struct Slot {
    path: PathBuf,
    context: [u8; 32],
}

impl Slot {
    pub(super) fn new(root: &Path, context: [u8; 32]) -> Self {
        Self {
            path: root.join(format!("{}.dhack", hex::encode(context))),
            context,
        }
    }

    fn valid(&self, query: &[u8; QUERY_SIZE], nonce: &[u8; 32], ack: &[u8; 32]) -> bool {
        query[..32] == self.context
            && query[32..] != [0; 32]
            && *nonce != [0; 32]
            && receipt(query, RESPONSE, nonce) == *ack
    }

    fn read(&self) -> Option<()> {
        let mut file = open_regular(&self.path, true).ok()?;
        let mut bytes = [0; SIZE];
        file.read_exact(&mut bytes).ok()?;
        if file.read(&mut [0; 1]).ok()? != 0 {
            return None;
        }
        let body = bytes.strip_prefix(MAGIC)?;
        let (query, rest) = body.split_at(QUERY_SIZE);
        let (nonce, ack) = rest.split_at(32);
        self.valid(
            query.try_into().ok()?,
            nonce.try_into().ok()?,
            ack.try_into().ok()?,
        )
        .then_some(())
    }

    pub(super) fn inspect(&self) -> History {
        match self.read() {
            Some(()) => History::AcknowledgedAtLeastOnce,
            None => History::Unknown,
        }
    }

    pub(super) async fn record(
        self,
        query: [u8; QUERY_SIZE],
        nonce: [u8; 32],
        ack: [u8; 32],
    ) -> io::Result<()> {
        // Always validate this session before considering any historical entry.
        if !self.valid(&query, &nonce, &ack) {
            return Err(io::Error::other("receipt context mismatch"));
        }
        tokio::task::spawn_blocking(move || {
            if self.read().is_some() {
                return Ok(());
            }
            let bytes = [MAGIC, &query[..], &nonce[..], &ack[..]].concat();
            publish_new_private(&self.path, &bytes)
                .map_err(|_| io::Error::other("receipt publication uncertain"))?;
            self.read()
                .ok_or_else(|| io::Error::other("receipt readback uncertain"))
        })
        .await
        .map_err(|_| io::Error::other("receipt writer unavailable"))?
    }
}
