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

#[cfg(test)]
mod independent_history {
    use super::*;
    use crate::owner_file_access::init_private_directory;

    fn fixture() -> (crate::owner_file_access::PrivateTestDir, PathBuf) {
        let temp = crate::owner_file_access::private_test_dir();
        let root = temp.path().join("private");
        init_private_directory(&root).unwrap();
        (temp, root)
    }

    fn session(
        context: [u8; 32],
        challenge: u8,
        host: u8,
    ) -> ([u8; QUERY_SIZE], [u8; 32], [u8; 32]) {
        let mut query = [challenge; QUERY_SIZE];
        query[..32].copy_from_slice(&context);
        let nonce = [host; 32];
        let ack = receipt(&query, RESPONSE, &nonce);
        (query, nonce, ack)
    }

    #[tokio::test]
    async fn first_record_is_immutable() {
        let (_temp, root) = fixture();
        let context = [7; 32];
        let slot = Slot::new(&root, context);
        assert_eq!(slot.inspect(), History::Unknown);
        let path = slot.path.clone();
        let (q, n, a) = session(context, 1, 2);
        slot.record(q, n, a).await.unwrap();
        let original = std::fs::read(&path).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let (q2, n2, a2) = session(context, 3, 4);
        assert!(Slot::new(&root, context).record(q2, n2, a).await.is_err());
        Slot::new(&root, context).record(q2, n2, a2).await.unwrap();
        for _ in 0..2 {
            assert_eq!(
                Slot::new(&root, context).inspect(),
                History::AcknowledgedAtLeastOnce
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert_eq!(
                std::fs::metadata(&path).unwrap().modified().unwrap(),
                modified
            );
        }
        let foreign = Slot::new(&root, [8; 32]);
        assert_eq!(foreign.inspect(), History::Unknown);
        publish_new_private(&foreign.path, &original).unwrap();
        assert_eq!(foreign.inspect(), History::Unknown);
    }

    #[tokio::test]
    async fn malformed_occupied_record_is_not_replaced() {
        let context = [7; 32];
        let (q, n, a) = session(context, 1, 2);
        let valid = [MAGIC, &q[..], &n[..], &a[..]].concat();
        let mut variants = vec![
            valid[..SIZE - 1].to_vec(),
            [valid.clone(), vec![0]].concat(),
        ];
        for index in [0, 5, SIZE - 1] {
            let mut bad = valid.clone();
            bad[index] ^= 1;
            variants.push(bad);
        }
        for (challenge, host) in [(0, 2), (1, 0)] {
            let (q, n, a) = session(context, challenge, host);
            variants.push([MAGIC, &q[..], &n[..], &a[..]].concat());
        }
        for bad in variants {
            let (_temp, root) = fixture();
            let slot = Slot::new(&root, context);
            let path = slot.path.clone();
            publish_new_private(&path, &bad).unwrap();
            assert_eq!(slot.inspect(), History::Unknown);
            assert!(slot.record(q, n, a).await.is_err());
            assert_eq!(std::fs::read(path).unwrap(), bad);
        }
    }

    #[tokio::test]
    async fn concurrent_first_records_leave_one_valid_record() {
        let (_temp, root) = fixture();
        let context = [7; 32];
        let (q, n, a) = session(context, 1, 2);
        let (q2, n2, a2) = session(context, 3, 4);
        let (left, right) = tokio::join!(
            Slot::new(&root, context).record(q, n, a),
            Slot::new(&root, context).record(q2, n2, a2)
        );
        assert!(left.is_ok() || right.is_ok());
        let slot = Slot::new(&root, context);
        assert_eq!(slot.inspect(), History::AcknowledgedAtLeastOnce);
        let bytes = std::fs::read(slot.path).unwrap();
        assert!(
            bytes == [MAGIC, &q[..], &n[..], &a[..]].concat()
                || bytes == [MAGIC, &q2[..], &n2[..], &a2[..]].concat()
        );
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 1);
    }
}
