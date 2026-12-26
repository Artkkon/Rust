//! Transferable, node-signed statement of a completed immutable payload append.
//! Not proof of retention, live availability, consensus, or execution authority.
use crate::replica_grant::Permission;
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::{
    identity::{ed25519, Keypair, PublicKey},
    PeerId,
};

const MAGIC: &[u8; 6] = b"DHRC\x00\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaStorageReceipt/signature/v1\0";
const BODY: usize = 219;
pub(super) const LEN: usize = BODY + 64;

#[derive(Clone, Copy)]
pub(super) struct Scope {
    pub(super) workload: [u8; 32],
    pub(super) key_epoch: u32,
    pub(super) replica_epoch: u32,
    pub(super) membership: [u8; 32],
    pub(super) sequence: u64,
    pub(super) permission: Permission,
    pub(super) operation: [u8; 32],
    pub(super) grant: [u8; 32],
    pub(super) record: [u8; 32],
    pub(super) record_len: u32,
    pub(super) replica: PeerId,
}

fn public_peer(raw: &[u8; 32]) -> Result<PeerId, &'static str> {
    let key = ed25519::PublicKey::try_from_bytes(raw).map_err(|_| "invalid receipt node key")?;
    let key = PublicKey::from(key);
    Ok(key.to_peer_id())
}

impl Scope {
    fn body(&self, public: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        if self.workload == [0; 32]
            || self.membership == [0; 32]
            || self.operation == [0; 32]
            || self.grant == [0; 32]
            || self.record == [0; 32]
            || self.sequence == 0
            || !(1..=0x7fff_ffff).contains(&self.key_epoch)
            || !(1..=0x7fff_ffff).contains(&self.replica_epoch)
            || !(crate::dhdr_format::HEADER_LEN + 16..=crate::dhdr_format::MAX_RECORD)
                .contains(&(self.record_len as usize))
            || public_peer(public)? != self.replica
        {
            return Err("invalid or unpinned storage receipt scope");
        }
        let mut bytes = Vec::with_capacity(BODY);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.workload);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.replica_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.membership);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.push(self.permission as u8);
        bytes.extend_from_slice(&self.operation);
        bytes.extend_from_slice(&self.grant);
        bytes.extend_from_slice(&self.record);
        bytes.extend_from_slice(&self.record_len.to_be_bytes());
        bytes.extend_from_slice(public);
        Ok(bytes)
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(DOMAIN.len() + body.len());
    result.extend_from_slice(DOMAIN);
    result.extend_from_slice(body);
    result
}

pub(super) fn check_signer(scope: &Scope, key: &Keypair) -> Result<(), &'static str> {
    let public = key
        .public()
        .try_into_ed25519()
        .map_err(|_| "receipt requires Ed25519 node identity")?
        .to_bytes();
    scope.body(&public)?;
    let parsed =
        VerifyingKey::from_bytes(&public).map_err(|_| "invalid receipt verification key")?;
    if parsed.is_weak() {
        return Err("weak receipt key");
    }
    Ok(())
}

/// Only call after a successful checked journal append. This low-level
/// signing helper cannot itself prove the caller performed storage.
pub(super) fn issue(scope: &Scope, key: &Keypair) -> Result<[u8; LEN], &'static str> {
    check_signer(scope, key)?;
    let public = key
        .public()
        .try_into_ed25519()
        .map_err(|_| "receipt requires Ed25519 node identity")?
        .to_bytes();
    let body = scope.body(&public)?;
    let signature = key
        .sign(&transcript(&body))
        .map_err(|_| "cannot sign storage receipt")?;
    if signature.len() != 64 || body.len() != BODY {
        return Err("invalid receipt signature or body size");
    }
    let mut result = [0; LEN];
    result[..BODY].copy_from_slice(&body);
    result[BODY..].copy_from_slice(&signature);
    verify(scope, &result)?;
    Ok(result)
}

/// The expected scope comes from an independently trusted approved
/// operation, including the intended replica PeerId, never from a receipt.
/// The embedded public key is accepted only if it derives that PeerId.
pub(super) fn verify(scope: &Scope, bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() != LEN || !bytes.starts_with(MAGIC) {
        return Err("invalid storage receipt length or version");
    }
    let public: [u8; 32] = bytes[BODY - 32..BODY].try_into().unwrap();
    let body = scope.body(&public)?;
    if body.as_slice() != &bytes[..BODY] {
        return Err("storage receipt differs from approved scope");
    }
    let key = VerifyingKey::from_bytes(&public).map_err(|_| "invalid storage receipt key")?;
    if key.is_weak() {
        return Err("weak receipt key");
    }
    let signature = Signature::from_bytes(bytes[BODY..].try_into().unwrap());
    key.verify_strict(&transcript(&body), &signature)
        .map_err(|_| "invalid storage receipt signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Scope, Keypair) {
        let key = Keypair::generate_ed25519();
        let scope = Scope {
            workload: [1; 32],
            key_epoch: 2,
            replica_epoch: 3,
            membership: [4; 32],
            sequence: 5,
            permission: Permission::Store,
            operation: [6; 32],
            grant: [7; 32],
            record: [8; 32],
            record_len: 216,
            replica: key.public().to_peer_id(),
        };
        (scope, key)
    }

    #[test]
    fn exact_scope_and_wrong_node_rejected() {
        let (scope, key) = fixture();
        let receipt = issue(&scope, &key).unwrap();
        verify(&scope, &receipt).unwrap();
        let other = Keypair::generate_ed25519();
        assert!(issue(&scope, &other).is_err());
        for wrong in [
            Scope {
                workload: [9; 32],
                ..scope
            },
            Scope {
                key_epoch: 3,
                ..scope
            },
            Scope {
                replica_epoch: 4,
                ..scope
            },
            Scope {
                membership: [9; 32],
                ..scope
            },
            Scope {
                sequence: 6,
                ..scope
            },
            Scope {
                permission: Permission::CatchUp,
                ..scope
            },
            Scope {
                operation: [9; 32],
                ..scope
            },
            Scope {
                grant: [9; 32],
                ..scope
            },
            Scope {
                record: [9; 32],
                ..scope
            },
            Scope {
                record_len: 217,
                ..scope
            },
            Scope {
                replica: other.public().to_peer_id(),
                ..scope
            },
        ] {
            assert!(verify(&wrong, &receipt).is_err());
        }
        let wrong = Scope {
            replica: other.public().to_peer_id(),
            ..scope
        };
        assert!(verify(&scope, &issue(&wrong, &other).unwrap()).is_err());
    }

    #[test]
    fn mutations_truncation_extension_and_raw_signature_rejected() {
        let (scope, key) = fixture();
        let receipt = issue(&scope, &key).unwrap();
        for i in 0..receipt.len() {
            let mut altered = receipt;
            altered[i] ^= 1;
            assert!(verify(&scope, &altered).is_err());
            assert!(verify(&scope, &receipt[..i]).is_err());
        }
        let mut extra = receipt.to_vec();
        extra.push(0);
        assert!(verify(&scope, &extra).is_err());
        let mut raw = receipt;
        let sig = key.sign(&raw[..BODY]).unwrap();
        raw[BODY..].copy_from_slice(&sig);
        assert!(verify(&scope, &raw).is_err());
    }

    #[test]
    fn five_distinct_node_receipts_are_not_interchangeable() {
        let (scope, _) = fixture();
        let keys: Vec<_> = (0..5).map(|_| Keypair::generate_ed25519()).collect();
        let scopes: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| Scope {
                replica: k.public().to_peer_id(),
                operation: [20 + i as u8; 32],
                ..scope
            })
            .collect();
        let receipts: Vec<_> = scopes
            .iter()
            .zip(&keys)
            .map(|(s, k)| issue(s, k).unwrap())
            .collect();
        for (i, s) in scopes.iter().enumerate() {
            for (j, r) in receipts.iter().enumerate() {
                assert_eq!(verify(s, r).is_ok(), i == j);
            }
        }
    }
}
