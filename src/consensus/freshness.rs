//! Offline read protocol for the fixed five-observer lab. No activation.
use super::roles::strict_key;
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[path = "freshness_archive.rs"]
mod archive;
#[cfg(test)]
#[path = "freshness_store.rs"]
mod store;
#[cfg(test)]
#[allow(unused_imports)] // required when this file is path-included by tests/abci_state.rs
pub(super) use store::Observer;

type Id = [u8; 32];
const QUERY: &[u8] = b"DecentralHost/RecoveryLab/query/v1\0";
const REPLY: &[u8] = b"DecentralHost/RecoveryLab/reply/v1\0";
const STORAGE_QUERY: &[u8] = b"DecentralHost/RecoveryLab/storage-query/v1\0";
const STORAGE_RECEIPT: &[u8] = b"DecentralHost/RecoveryLab/storage-receipt/v1\0";
const HEAD: usize = 8 + 3 * 32;
const QUERY_BODY: usize = 32 + 32 + HEAD;
const REPLY_BODY: usize = 32 + 1 + HEAD;
const LIMIT: usize = 10;
pub(super) const MAX_BATCH: usize = QUERY_BODY + 64 + LIMIT * (REPLY_BODY + 64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Observation {
    pub height: u64,
    pub block: Id,
    pub app: Id,
    pub successor: Id,
}

impl Observation {
    fn valid(self) -> bool {
        (1..i64::MAX as u64).contains(&self.height)
            && self.block != [0; 32]
            && self.successor != [0; 32]
            && self.block != self.successor
    }

    #[cfg(test)]
    fn append(self, bytes: &mut Vec<u8>) {
        bytes.extend(self.height.to_be_bytes());
        bytes.extend(self.block);
        bytes.extend(self.app);
        bytes.extend(self.successor);
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HEAD {
            return None;
        }
        let head = Self {
            height: u64::from_be_bytes(bytes[..8].try_into().ok()?),
            block: bytes[8..40].try_into().ok()?,
            app: bytes[40..72].try_into().ok()?,
            successor: bytes[72..].try_into().ok()?,
        };
        head.valid().then_some(head)
    }
}

#[cfg(test)]
fn seal(key: &SigningKey, domain: &[u8], mut body: Vec<u8>) -> Vec<u8> {
    let sig = key.sign(&[domain, &body].concat());
    body.extend(sig.to_bytes());
    body
}

fn verify<'a>(key: &VerifyingKey, domain: &[u8], frame: &'a [u8], size: usize) -> Option<&'a [u8]> {
    if frame.len() != size + 64 {
        return None;
    }
    let (body, signature) = frame.split_at(size);
    key.verify_strict(
        &[domain, body].concat(),
        &Signature::from_slice(signature).ok()?,
    )
    .ok()?;
    Some(body)
}

pub(super) struct Trust {
    context: Id,
    client: VerifyingKey,
    operators: [VerifyingKey; 5],
}

impl Trust {
    // All keys come from independent configuration. Their order defines slots.
    pub fn new(
        chain_digest: Id,
        group: Id,
        epoch: u64,
        roster: Id,
        client: Id,
        operators: [Id; 5],
    ) -> Option<Self> {
        if epoch == 0 || [chain_digest, group, roster].contains(&[0; 32]) {
            return None;
        }
        let client = strict_key(&client).ok()?;
        let mut keys = [client; 5];
        let mut hash = Sha256::new()
            .chain_update(b"DecentralHost/RecoveryLab/context/v1\0")
            .chain_update(chain_digest)
            .chain_update(group)
            .chain_update(epoch.to_be_bytes())
            .chain_update(roster)
            .chain_update(client.as_bytes());
        for (i, raw) in operators.iter().enumerate() {
            if raw == client.as_bytes() || operators[..i].contains(raw) {
                return None;
            }
            keys[i] = strict_key(raw).ok()?;
            hash.update(raw);
        }
        Some(Self {
            context: hash.finalize().into(),
            client,
            operators: keys,
        })
    }

    // The verifier owns the nonce and the clock. Only the external client signs.
    pub fn verify_live(
        &self,
        candidate: Observation,
        exchange: impl FnOnce(Id, Instant) -> Option<Vec<u8>>,
    ) -> Option<Decision> {
        const QUERY_SIZE: usize = QUERY_BODY + 64;
        const FRAME: usize = REPLY_BODY + 64;
        let deadline = Instant::now().checked_add(Duration::from_secs(30))?;
        let mut nonce = [0; 32];
        OsRng.try_fill_bytes(&mut nonce).ok()?;
        if nonce == [0; 32] {
            return None;
        }
        let batch = exchange(nonce, deadline)?;
        let query = batch.get(..QUERY_SIZE)?;
        let rest = &batch[QUERY_SIZE..];
        if query[32..64] != nonce
            || self.requested(QUERY, query) != Some(candidate)
            || rest.len() > LIMIT * FRAME
            || rest.len() % FRAME != 0
        {
            return None;
        }
        let replies: Vec<_> = rest.chunks_exact(FRAME).map(|f| f.to_vec()).collect();
        Some(
            Attempt {
                trust: self,
                query: query.to_vec(),
                candidate,
                deadline,
            }
            .finish(&replies),
        )
    }

    #[cfg(test)]
    pub fn sign_read(&self, client: &SigningKey, candidate: Observation, nonce: Id) -> Vec<u8> {
        assert!(client.verifying_key() == self.client && candidate.valid() && nonce != [0; 32]);
        let mut body = self.context.to_vec();
        body.extend(nonce);
        candidate.append(&mut body);
        seal(client, QUERY, body)
    }

    #[cfg(test)]
    pub fn begin(
        &self,
        client: &SigningKey,
        candidate: Observation,
        window: Duration,
    ) -> Option<Attempt<'_>> {
        self.begin_signed(client, candidate, window, QUERY)
    }

    #[cfg(test)]
    pub fn begin_storage(
        &self,
        client: &SigningKey,
        candidate: Observation,
        window: Duration,
    ) -> Option<StorageRound<'_>> {
        self.begin_signed(client, candidate, window, STORAGE_QUERY)
            .map(StorageRound)
    }

    #[cfg(test)]
    fn begin_signed(
        &self,
        client: &SigningKey,
        candidate: Observation,
        window: Duration,
        domain: &[u8],
    ) -> Option<Attempt<'_>> {
        if client.verifying_key() != self.client || !candidate.valid() || window.is_zero() {
            return None;
        }
        let deadline = Instant::now().checked_add(window)?;
        let mut challenge = [0; 32];
        OsRng.try_fill_bytes(&mut challenge).ok()?;
        if challenge == [0; 32] {
            return None;
        }
        let mut body = self.context.to_vec();
        body.extend(challenge);
        candidate.append(&mut body);
        let query = seal(client, domain, body);
        Some(Attempt {
            trust: self,
            query,
            candidate,
            deadline,
        })
    }

    fn verified_frame(
        &self,
        domain: &[u8],
        expected: &Id,
        frame: &[u8],
    ) -> Option<(usize, Observation)> {
        if frame.len() != REPLY_BODY + 64 || frame[..32] != expected[..] {
            return None;
        }
        let slot = frame[32] as usize;
        let key = self.operators.get(slot)?;
        let body = verify(key, domain, frame, REPLY_BODY)?;
        Some((slot, Observation::decode(&body[33..])?))
    }

    fn requested(&self, domain: &[u8], query: &[u8]) -> Option<Observation> {
        let body = verify(&self.client, domain, query, QUERY_BODY)?;
        if body[..32] != self.context || body[32..64] == [0; 32] {
            return None;
        }
        Observation::decode(&body[64..])
    }
}

// Deliberately neither Clone nor deserializable. A decision consumes the attempt.
pub(super) struct Attempt<'a> {
    trust: &'a Trust,
    query: Vec<u8>,
    candidate: Observation,
    deadline: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Confirmed,
    Insufficient,
    Conflict,
    Expired,
    Overflow,
}

impl Attempt<'_> {
    #[cfg(test)]
    pub fn query(&self) -> &[u8] {
        &self.query
    }

    pub fn finish(self, replies: &[Vec<u8>]) -> Decision {
        self.collect(replies, REPLY, |_| {}).0
    }

    fn collect(
        &self,
        replies: &[Vec<u8>],
        domain: &[u8],
        mut accepted: impl FnMut(&[u8]),
    ) -> (Decision, u8) {
        if replies.len() > LIMIT {
            return (Decision::Overflow, 0);
        }
        let expected: Id = Sha256::digest(&self.query).into();
        let mut matches = 0u8;
        let mut veto = false;
        for frame in replies {
            if Instant::now() >= self.deadline {
                return (Decision::Expired, 0);
            }
            let Some((slot, observed)) = self.trust.verified_frame(domain, &expected, frame) else {
                continue;
            };
            if observed == self.candidate {
                if matches & (1 << slot) == 0 {
                    accepted(frame);
                }
                matches |= 1 << slot;
            } else if observed.height >= self.candidate.height {
                veto = true;
            }
        }
        let result = if Instant::now() >= self.deadline {
            Decision::Expired
        } else if veto {
            Decision::Conflict
        } else if matches.count_ones() >= 4 {
            Decision::Confirmed
        } else {
            Decision::Insufficient
        };
        (result, matches)
    }
}

// A historical acknowledgment is never a successful live read.
#[cfg(test)]
pub(super) struct StorageRound<'a>(Attempt<'a>);

#[derive(PartialEq, Eq)]
pub(super) struct StorageQuorum {
    query: Vec<u8>,
    receipts: Vec<Vec<u8>>,
    signers: u8,
}

impl std::fmt::Debug for StorageQuorum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageQuorum")
            .field("count", &self.receipts.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl StorageQuorum {
    // Low five bits in pinned operator order, only for this exact query.
    pub fn signers_for(&self, query: &[u8]) -> Option<u8> {
        (query == self.query).then_some(self.signers)
    }
}

#[cfg(test)]
impl StorageRound<'_> {
    pub fn query(&self) -> &[u8] {
        self.0.query()
    }

    pub fn finish(self, receipts: &[Vec<u8>]) -> Result<StorageQuorum, Decision> {
        let mut verified = Vec::with_capacity(5);
        match self.0.collect(receipts, STORAGE_RECEIPT, |frame| {
            verified.push(frame.to_vec())
        }) {
            (Decision::Confirmed, signers) => {
                verified.sort_by_key(|frame| frame[32]);
                Ok(StorageQuorum {
                    query: self.0.query,
                    receipts: verified,
                    signers,
                })
            }
            (failure, _) => Err(failure),
        }
    }
}
