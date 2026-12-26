//! Experimental bounded replica grants. No storage or execution authority
//! is enabled by parsing a grant. The caller must know current membership
//! and the replication authority key independently of this record.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::PeerId;

const MAGIC: &[u8; 6] = b"DHGT\x00\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaGrant/signature/v1\0";
const HEADER: usize = 96;
const SIGNATURE_LEN: usize = 64;
const MAX_PEER_LEN: usize = 255;
pub(super) const MAX_GRANT: usize = HEADER + MAX_PEER_LEN + SIGNATURE_LEN;
// Experimental policy: at most one day, with no implicit clock tolerance.
const MAX_VALIDITY: u64 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Permission {
    Store = 1,
    CatchUp = 2,
}

#[derive(Clone)]
pub(super) struct Scope {
    pub(super) workload: [u8; 32],
    pub(super) key_epoch: u32,
    pub(super) replica_epoch: u32,
    pub(super) membership: [u8; 32],
    pub(super) replica: PeerId,
    pub(super) permission: Permission,
}

impl Scope {
    fn body(&self, not_before: u64, expires: u64) -> Result<Vec<u8>, &'static str> {
        if self.workload == [0; 32]
            || self.membership == [0; 32]
            || !(1..=0x7fff_ffff).contains(&self.key_epoch)
            || !(1..=0x7fff_ffff).contains(&self.replica_epoch)
        {
            return Err("invalid replica grant scope");
        }
        if not_before == 0
            || expires
                .checked_sub(not_before)
                .filter(|n| (1..=MAX_VALIDITY).contains(n))
                .is_none()
        {
            return Err("invalid replica grant validity");
        }
        let peer = self.replica.to_bytes();
        if peer.is_empty() || peer.len() > MAX_PEER_LEN {
            return Err("invalid replica grant peer length");
        }
        let mut bytes = Vec::with_capacity(HEADER + peer.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.workload);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.replica_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.membership);
        bytes.push(self.permission as u8);
        bytes.extend_from_slice(&not_before.to_be_bytes());
        bytes.extend_from_slice(&expires.to_be_bytes());
        bytes.push(peer.len() as u8);
        bytes.extend_from_slice(&peer);
        Ok(bytes)
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + body.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(body);
    bytes
}

/// Owner-side scoped signing handle checks its workload and replica epoch
/// before calling this encoding helper. No signer public key is embedded.
pub(super) fn issue(
    scope: &Scope,
    not_before: u64,
    expires: u64,
    key: &SigningKey,
) -> Result<Vec<u8>, &'static str> {
    let mut bytes = scope.body(not_before, expires)?;
    let signature = key.sign(&transcript(&bytes));
    bytes.extend_from_slice(&signature.to_bytes());
    Ok(bytes)
}

/// Verify only against independently obtained current policy, key and
/// trusted Unix time. The authenticated peer must be the replica itself
/// (the Noise peer on a connection to that replica). This is not a request
/// authorization: it does not authorize an arbitrary caller to write/fetch.
/// Reusing a valid grant is permitted; individual operations must have their
/// own signed scope, replay protection, current membership and fencing.
pub(super) fn verify(
    bytes: &[u8],
    current: &Scope,
    authenticated_replica: &PeerId,
    authority: &[u8; 32],
    now: u64,
) -> Result<(), &'static str> {
    if bytes.len() <= HEADER + SIGNATURE_LEN || bytes.len() > MAX_GRANT || !bytes.starts_with(MAGIC)
    {
        return Err("invalid replica grant length or version");
    }
    if authenticated_replica != &current.replica {
        return Err("replica grant Noise peer mismatch");
    }
    let not_before = u64::from_be_bytes(bytes[79..87].try_into().unwrap());
    let expires = u64::from_be_bytes(bytes[87..95].try_into().unwrap());
    let body = current.body(not_before, expires)?;
    let split = bytes.len() - SIGNATURE_LEN;
    // Exact reconstruction also rejects malformed or noncanonical PeerId
    // encodings, unknown roles, extra fields and mismatched membership.
    if bytes[..split] != body[..] {
        return Err("replica grant differs from current approved scope");
    }
    if now < not_before || now >= expires {
        return Err("replica grant is not currently valid");
    }
    let key = VerifyingKey::from_bytes(authority).map_err(|_| "invalid replica grant authority")?;
    if key.is_weak() {
        return Err("weak replica grant authority");
    }
    let signature = Signature::from_bytes(bytes[split..].try_into().unwrap());
    key.verify_strict(&transcript(&body), &signature)
        .map_err(|_| "invalid replica grant signature")
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn fixture() -> (Scope, SigningKey, Vec<u8>) {
        let scope = Scope {
            workload: [1; 32],
            key_epoch: 2,
            replica_epoch: 3,
            membership: [4; 32],
            replica: Keypair::generate_ed25519().public().to_peer_id(),
            permission: Permission::Store,
        };
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let grant = issue(&scope, 100, 200, &key).unwrap();
        (scope, key, grant)
    }

    #[test]
    fn exact_scope_and_time_boundaries() {
        let (scope, key, grant) = fixture();
        let public = key.verifying_key().to_bytes();
        for now in [100, 150, 199] {
            verify(&grant, &scope, &scope.replica, &public, now).unwrap();
        }
        for now in [0, 99, 200, u64::MAX] {
            assert!(verify(&grant, &scope, &scope.replica, &public, now).is_err());
        }
        let catch_up = Scope {
            permission: Permission::CatchUp,
            ..scope.clone()
        };
        let grant = issue(&catch_up, 100, 200, &key).unwrap();
        verify(&grant, &catch_up, &catch_up.replica, &public, 150).unwrap();
        assert!(verify(&grant, &scope, &scope.replica, &public, 150).is_err());
    }

    #[test]
    fn reject_scope_changes_and_other_authenticated_peer() {
        let (scope, key, grant) = fixture();
        let public = key.verifying_key().to_bytes();
        let other = Keypair::generate_ed25519().public().to_peer_id();
        for wrong in [
            Scope {
                workload: [9; 32],
                ..scope.clone()
            },
            Scope {
                key_epoch: 3,
                ..scope.clone()
            },
            Scope {
                replica_epoch: 4,
                ..scope.clone()
            },
            Scope {
                membership: [9; 32],
                ..scope.clone()
            },
            Scope {
                replica: other,
                ..scope.clone()
            },
            Scope {
                permission: Permission::CatchUp,
                ..scope.clone()
            },
        ] {
            assert!(verify(&grant, &wrong, &wrong.replica, &public, 150).is_err());
        }
        assert!(verify(&grant, &scope, &other, &public, 150).is_err());
    }

    #[test]
    fn reject_every_single_byte_mutation_truncation_and_extension() {
        let (scope, key, grant) = fixture();
        let public = key.verifying_key().to_bytes();
        for i in 0..grant.len() {
            let mut altered = grant.clone();
            altered[i] ^= 1;
            assert!(verify(&altered, &scope, &scope.replica, &public, 150).is_err());
            assert!(verify(&grant[..i], &scope, &scope.replica, &public, 150).is_err());
        }
        let mut extra = grant;
        extra.push(0);
        assert!(verify(&extra, &scope, &scope.replica, &public, 150).is_err());
        assert!(verify(
            &vec![0; MAX_GRANT + 1],
            &scope,
            &scope.replica,
            &public,
            150
        )
        .is_err());
    }

    #[test]
    fn reject_wrong_key_weak_key_and_other_signature_domain() {
        let (scope, key, grant) = fixture();
        let other = SigningKey::generate(&mut rand_crypto::rng());
        assert!(verify(
            &grant,
            &scope,
            &scope.replica,
            &other.verifying_key().to_bytes(),
            150
        )
        .is_err());
        let mut weak = [0; 32];
        weak[0] = 1; // identity point
        assert!(verify(&grant, &scope, &scope.replica, &weak, 150).is_err());
        let mut raw = scope.body(100, 200).unwrap();
        let signature = key.sign(&raw);
        raw.extend_from_slice(&signature.to_bytes());
        assert!(verify(
            &raw,
            &scope,
            &scope.replica,
            &key.verifying_key().to_bytes(),
            150
        )
        .is_err());
    }

    #[test]
    fn reject_invalid_scope_and_unbounded_validity_at_issuance() {
        let (scope, key, _) = fixture();
        for wrong in [
            Scope {
                workload: [0; 32],
                ..scope.clone()
            },
            Scope {
                membership: [0; 32],
                ..scope.clone()
            },
            Scope {
                key_epoch: 0,
                ..scope.clone()
            },
            Scope {
                key_epoch: 0x8000_0000,
                ..scope.clone()
            },
            Scope {
                replica_epoch: 0,
                ..scope.clone()
            },
            Scope {
                replica_epoch: 0x8000_0000,
                ..scope.clone()
            },
        ] {
            assert!(issue(&wrong, 100, 200, &key).is_err());
        }
        for (start, end) in [
            (0, 1),
            (100, 100),
            (100, 99),
            (100, 100 + MAX_VALIDITY + 1),
            (u64::MAX, 0),
        ] {
            assert!(issue(&scope, start, end, &key).is_err());
        }
        assert!(issue(&scope, 100, 100 + MAX_VALIDITY, &key).is_ok());
    }
}
