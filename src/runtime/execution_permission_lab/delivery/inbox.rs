//! Optional client-side retention for the fixed public response only.
use super::{confirmation, receipt, QUERY_SIZE, RESPONSE};
use crate::owner_file_access::{open_regular, publish_new_private};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

const DATA: &[u8] = b"DHCR\x00\x01";
const FINAL: &[u8] = b"DHCF\x00\x01";

#[derive(Debug, PartialEq, Eq)]
pub enum Recovery {
    Unknown,
    Saved(Vec<u8>),
    ConfirmedAtLeastOnce(Vec<u8>),
}

pub(super) struct Inbox {
    context: [u8; 32],
    data: PathBuf,
    proof: PathBuf,
}

fn read_exact_file(path: &Path, size: usize) -> Option<Vec<u8>> {
    let file = open_regular(path, true).ok()?;
    let mut raw = Vec::with_capacity(size + 1);
    file.take((size + 1) as u64).read_to_end(&mut raw).ok()?;
    (raw.len() == size).then_some(raw)
}

impl Inbox {
    pub(super) fn new(root: &Path, context: [u8; 32]) -> Self {
        let name = hex::encode(context);
        Self {
            context,
            data: root.join(format!("{name}.dhreply")),
            proof: root.join(format!("{name}.dhconfirm")),
        }
    }

    fn response(&self) -> Option<Vec<u8>> {
        let raw = read_exact_file(&self.data, DATA.len() + self.context.len() + RESPONSE.len())?;
        let bytes = raw
            .strip_prefix(DATA)?
            .strip_prefix(self.context.as_slice())?;
        (bytes == RESPONSE).then(|| bytes.to_vec())
    }

    fn valid_final(&self, request: &[u8; QUERY_SIZE], nonce: &[u8; 32], frame: &[u8; 32]) -> bool {
        request[..32] == self.context
            && request[32..] != [0; 32]
            && *nonce != [0; 32]
            && *frame == confirmation(&receipt(request, RESPONSE, nonce))
    }

    fn confirmed(&self) -> Option<()> {
        let raw = read_exact_file(&self.proof, FINAL.len() + QUERY_SIZE + 64)?;
        let (request, rest) = raw.strip_prefix(FINAL)?.split_at(QUERY_SIZE);
        let (nonce, frame) = rest.split_at(32);
        self.valid_final(
            request.try_into().ok()?,
            nonce.try_into().ok()?,
            frame.try_into().ok()?,
        )
        .then_some(())
    }

    pub(super) fn recover(&self) -> Recovery {
        let Some(bytes) = self.response() else {
            return Recovery::Unknown;
        };
        if self.confirmed().is_some() {
            Recovery::ConfirmedAtLeastOnce(bytes)
        } else {
            Recovery::Saved(bytes)
        }
    }

    // Return the slot only after verifying local storage, before sending ACK.
    pub(super) async fn save(self, bytes: &[u8]) -> io::Result<Self> {
        if bytes != RESPONSE {
            return Err(io::Error::other("unexpected response for client storage"));
        }
        let raw = [DATA, self.context.as_slice(), bytes].concat();
        tokio::task::spawn_blocking(move || {
            if self.response().is_none() {
                publish_new_private(&self.data, &raw).map_err(io::Error::other)?;
                self.response()
                    .ok_or_else(|| io::Error::other("client response readback failed"))?;
            }
            Ok(self)
        })
        .await
        .map_err(io::Error::other)?
    }

    // First valid final frame wins, but never substitute it for fresh verification.
    pub(super) async fn confirm(
        self,
        request: [u8; QUERY_SIZE],
        nonce: [u8; 32],
        frame: [u8; 32],
    ) -> io::Result<()> {
        if !self.valid_final(&request, &nonce, &frame) {
            return Err(io::Error::other("client confirmation mismatch"));
        }
        tokio::task::spawn_blocking(move || {
            if self.response().is_none() {
                return Err(io::Error::other("saved response unavailable"));
            }
            if self.confirmed().is_none() {
                let raw = [FINAL, &request[..], &nonce[..], &frame[..]].concat();
                publish_new_private(&self.proof, &raw).map_err(io::Error::other)?;
                self.confirmed()
                    .ok_or_else(|| io::Error::other("client confirmation readback failed"))?;
            }
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }
}
