//! Optional client-side retention for the fixed public response only.
use super::{QUERY_SIZE, RESPONSE, confirmation, receipt};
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

#[cfg(test)]
mod independent_inbox {
    use super::*;
    fn session(context: [u8; 32], n: u8) -> ([u8; QUERY_SIZE], [u8; 32], [u8; 32]) {
        let mut q = [n; QUERY_SIZE];
        q[..32].copy_from_slice(&context);
        let nonce = [n + 1; 32];
        (q, nonce, confirmation(&receipt(&q, RESPONSE, &nonce)))
    }

    #[tokio::test]
    async fn recovery_and_first_confirmation_are_immutable() {
        let root = crate::owner_file_access::private_test_dir();
        let ctx = [7; 32];
        let slot = || Inbox::new(root.path(), ctx);
        assert_eq!(slot().recover(), Recovery::Unknown);
        assert!(slot().save(b"wrong").await.is_err());
        assert_eq!(slot().recover(), Recovery::Unknown);
        slot().save(RESPONSE).await.unwrap();
        assert_eq!(slot().recover(), Recovery::Saved(RESPONSE.to_vec()));
        let (q, n, f) = session(ctx, 1);
        slot().confirm(q, n, f).await.unwrap();
        let snapshot = |p: &Path| {
            (
                std::fs::read(p).unwrap(),
                std::fs::metadata(p).unwrap().modified().unwrap(),
            )
        };
        let data = snapshot(&slot().data);
        let proof = snapshot(&slot().proof);
        let (q2, n2, f2) = session(ctx, 3);
        assert!(slot().confirm(q2, n2, f).await.is_err());
        slot()
            .save(RESPONSE)
            .await
            .unwrap()
            .confirm(q2, n2, f2)
            .await
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                slot().recover(),
                Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec())
            );
            assert_eq!(snapshot(&slot().data), data);
            assert_eq!(snapshot(&slot().proof), proof);
        }
        let foreign = Inbox::new(root.path(), [8; 32]);
        publish_new_private(&foreign.data, &data.0).unwrap();
        publish_new_private(&foreign.proof, &proof.0).unwrap();
        assert_eq!(foreign.recover(), Recovery::Unknown);
        std::fs::remove_file(&slot().data).unwrap();
        assert_eq!(slot().recover(), Recovery::Unknown);
    }

    #[tokio::test]
    async fn corrupt_occupied_files_are_not_replaced() {
        let ctx = [7; 32];
        let (q, n, f) = session(ctx, 1);
        let data = [DATA, &ctx[..], RESPONSE].concat();
        let proof = [FINAL, &q[..], &n[..], &f[..]].concat();
        for is_proof in [false, true] {
            let raw = if is_proof { &proof } else { &data };
            let mut variants = vec![
                raw[..raw.len() - 1].to_vec(),
                [raw.as_slice(), &[0]].concat(),
            ];
            for i in [0, 5, 6, raw.len() - 1] {
                let mut changed = raw.clone();
                changed[i] ^= 1;
                variants.push(changed);
            }
            for bad in variants {
                let root = crate::owner_file_access::private_test_dir();
                let slot = || Inbox::new(root.path(), ctx);
                let path = if is_proof {
                    slot().save(RESPONSE).await.unwrap();
                    slot().proof
                } else {
                    slot().data
                };
                publish_new_private(&path, &bad).unwrap();
                if is_proof {
                    assert_eq!(slot().recover(), Recovery::Saved(RESPONSE.to_vec()));
                    assert!(slot().confirm(q, n, f).await.is_err());
                } else {
                    assert_eq!(slot().recover(), Recovery::Unknown);
                    assert!(slot().save(RESPONSE).await.is_err());
                }
                assert_eq!(std::fs::read(path).unwrap(), bad);
            }
        }
    }
}
