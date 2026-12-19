//! Local fixed-demo supervisor reports. A digest detects accidental changes,
//! but cannot authenticate a host or prove execution to a remote client.
use super::super::worker_lab::{Outcome, RESPONSE};
use super::{LocalEvidence, Scope, VerifyingKey, consumption_id, inspect_local};
use crate::owner_file_access::{init_private_directory, open_regular, publish_new_private};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"DHOR\x00\x01";
const SIZE: usize = MAGIC.len() + 32 + 1 + 32 + 32;

fn directory(root: &Path, id: [u8; 32]) -> PathBuf {
    root.join(format!("outcome-{}", hex::encode(id)))
}

// The replay ID deliberately omits some scope fields. Bind the report to
// the entire canonical scope as well as the independently pinned authority.
pub(super) fn binding(scope: &Scope, authority: &VerifyingKey) -> Result<[u8; 32], &'static str> {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/LocalOutcome/v1\0");
    hash.update(authority.as_bytes());
    hash.update(scope.transcript()?);
    Ok(hash.finalize().into())
}

fn encode(bound: &[u8; 32], outcome: &Outcome) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SIZE);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(bound);
    bytes.push(match outcome {
        Outcome::Completed => 1,
        Outcome::Failed => 2,
        Outcome::Timeout => 3,
        Outcome::Cancelled => 4,
    });
    // Completed already requires byte-for-byte comparison by the supervisor.
    // Never reopen a mutable reply file to compute the reported digest.
    if matches!(outcome, Outcome::Completed) {
        bytes.extend_from_slice(&Sha256::digest(RESPONSE));
    } else {
        bytes.extend_from_slice(&[0; 32]);
    }
    let checksum = Sha256::digest(&bytes);
    bytes.extend_from_slice(&checksum);
    bytes
}

pub(super) struct Pending {
    dir: PathBuf,
    bound: [u8; 32],
}

impl Pending {
    // Reserve before the final clock check. A stale directory, including
    // one left by a crash, must never be reused for another worker.
    pub(super) fn reserve(
        root: &Path,
        scope: &Scope,
        authority: &VerifyingKey,
    ) -> Result<Self, &'static str> {
        let bound = binding(scope, authority)?;
        let dir = directory(root, consumption_id(scope, authority));
        init_private_directory(&dir)?;
        Ok(Self { dir, bound })
    }

    pub(super) fn publish(
        self,
        outcome: &Outcome,
        reply: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        match (outcome, reply) {
            (Outcome::Completed, Some(bytes)) if bytes == RESPONSE => {
                publish_new_private(&self.dir.join("response"), bytes)
                    .map_err(|_| "response publication uncertain")?;
            }
            (Outcome::Completed, _) | (_, Some(_)) => {
                return Err("inconsistent supervisor response");
            }
            (_, None) => {}
        }
        // Publish the report last. Never expose an orphan response as a result.
        publish_new_private(&self.dir.join("report"), &encode(&self.bound, outcome))
            .map_err(|_| "outcome publication uncertain")
    }
}

// Historical query using locally retained expected scope, never a new start
// authorization. None includes incomplete, mismatched and unreadable evidence.
pub(super) fn lookup(root: &Path, expected: &Scope, authority: &VerifyingKey) -> Option<Outcome> {
    let id = consumption_id(expected, authority);
    if inspect_local(root, id) != LocalEvidence::BothMarkersPresent {
        return None;
    }
    let bound = binding(expected, authority).ok()?;
    let file = open_regular(&directory(root, id).join("report"), true).ok()?;
    let mut bytes = Vec::with_capacity(SIZE + 1);
    file.take((SIZE + 1) as u64).read_to_end(&mut bytes).ok()?;
    if bytes.len() != SIZE {
        return None;
    }
    [
        Outcome::Completed,
        Outcome::Failed,
        Outcome::Timeout,
        Outcome::Cancelled,
    ]
    .into_iter()
    .find(|candidate| encode(&bound, candidate) == bytes)
}

// Status-only reports remain readable via lookup. Never synthesize missing
// output from the demo constant, even when a legacy report says Completed.
pub(super) fn lookup_reply(
    root: &Path,
    expected: &Scope,
    authority: &VerifyingKey,
) -> Option<Vec<u8>> {
    if lookup(root, expected, authority)? != Outcome::Completed {
        return None;
    }
    let path = directory(root, consumption_id(expected, authority)).join("response");
    let file = open_regular(&path, true).ok()?;
    let mut bytes = Vec::with_capacity(RESPONSE.len() + 1);
    file.take((RESPONSE.len() + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    // lookup matched the canonical Completed digest of exactly RESPONSE.
    (bytes == RESPONSE).then_some(bytes)
}
