//! Experimental one-shot authorization primitive for demo DHDR transfers.
//! Not a wire protocol or an admission policy. The operator must independently
//! pin the workload authority and approve the exact scope before issuing a
//! challenge. No tenant root, DEK, or global tenant identity crosses this API.
use crate::dhdr_format::{validate_payload, HEADER_LEN, MAX_RECORD};
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::PeerId;
use rand::{rngs::OsRng, RngCore};
use std::time::{Duration, Instant};

const DOMAIN: &[u8] = b"DecentralHost/DemoPayload/authorization/v1\0";
// Maximum canonical transcript size, including two u8-length PeerIds.
pub(super) const MAX_TRANSCRIPT: usize = DOMAIN.len() + 1 + 32 + 4 + 32 + 4 + 2 * (1 + 255) + 32;
const CHALLENGE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Store,
    Fetch,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scope {
    pub operation: Operation,
    pub workload_id: [u8; 32],
    pub key_epoch: u32,
    pub record_hash: [u8; 32],
    pub record_len: u32,
    pub client: PeerId,
    pub host: PeerId,
    pub challenge: [u8; 32],
}

pub(super) fn validate_record_scope(
    workload: &[u8; 32],
    epoch: u32,
    hash: &[u8; 32],
    len: u32,
) -> Result<(), &'static str> {
    if *workload == [0; 32]
        || !(1..(1u32 << 31)).contains(&epoch)
        || *hash == [0; 32]
        || !(HEADER_LEN + 16..=MAX_RECORD).contains(&(len as usize))
    {
        return Err("invalid demo payload authorization scope");
    }
    Ok(())
}

impl Scope {
    pub(super) fn transcript(&self) -> Result<Vec<u8>, &'static str> {
        validate_record_scope(
            &self.workload_id,
            self.key_epoch,
            &self.record_hash,
            self.record_len,
        )?;
        if self.client == self.host || self.challenge == [0; 32] {
            return Err("invalid demo payload authorization scope");
        }
        let mut bytes = DOMAIN.to_vec();
        bytes.push(match self.operation {
            Operation::Store => 1,
            Operation::Fetch => 2,
        });
        bytes.extend_from_slice(&self.workload_id);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.record_hash);
        bytes.extend_from_slice(&self.record_len.to_be_bytes());
        for peer in [&self.client, &self.host] {
            let encoded = peer.to_bytes();
            let len = u8::try_from(encoded.len()).map_err(|_| "invalid demo peer length")?;
            bytes.push(len);
            bytes.extend_from_slice(&encoded);
        }
        bytes.extend_from_slice(&self.challenge);
        Ok(bytes)
    }

    /// Parse only the exact canonical signature transcript. A parsed scope
    /// is untrusted until matched against local policy and a fresh challenge.
    pub(super) fn parse_transcript(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_TRANSCRIPT {
            return Err("demo scope exceeds transcript limit");
        }
        let mut rest = bytes
            .strip_prefix(DOMAIN)
            .ok_or("invalid demo scope domain")?;
        fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], &'static str> {
            if rest.len() < len {
                return Err("truncated demo scope");
            }
            let (field, tail) = rest.split_at(len);
            *rest = tail;
            Ok(field)
        }
        fn array<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], &'static str> {
            take(rest, N)?
                .try_into()
                .map_err(|_| "invalid demo scope field")
        }
        fn peer(rest: &mut &[u8]) -> Result<PeerId, &'static str> {
            let len = usize::from(array::<1>(rest)?[0]);
            let encoded = take(rest, len)?;
            let peer = PeerId::from_bytes(encoded).map_err(|_| "invalid demo scope peer")?;
            if peer.to_bytes().as_slice() != encoded {
                return Err("noncanonical demo scope peer");
            }
            Ok(peer)
        }
        let operation = match array::<1>(&mut rest)?[0] {
            1 => Operation::Store,
            2 => Operation::Fetch,
            _ => return Err("invalid demo scope operation"),
        };
        let scope = Self {
            operation,
            workload_id: array(&mut rest)?,
            key_epoch: u32::from_be_bytes(array(&mut rest)?),
            record_hash: array(&mut rest)?,
            record_len: u32::from_be_bytes(array(&mut rest)?),
            client: peer(&mut rest)?,
            host: peer(&mut rest)?,
            challenge: array(&mut rest)?,
        };
        if !rest.is_empty() || scope.transcript()?.as_slice() != bytes {
            return Err("noncanonical demo scope");
        }
        Ok(scope)
    }

    /// The caller must pass the exact ciphertext bytes used for storage or
    /// return. The digest covers the entire header including profile,
    /// manifest, record ID and envelope pin. The owner still verifies AEAD.
    pub(super) fn check_payload(&self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() != self.record_len as usize
            || blake3::hash(bytes).as_bytes() != &self.record_hash
        {
            return Err("demo payload differs from authorized bytes");
        }
        validate_payload(bytes)?;
        if bytes[6..38] != self.workload_id
            || bytes[38..46] != u64::from(self.key_epoch).to_be_bytes()
        {
            return Err("demo payload differs from authorized workload or epoch");
        }
        Ok(())
    }
}

/// One in-memory challenge, tied to an operator-approved scope and a trusted
/// authority key. No unbounded challenge collection is introduced.
pub(super) struct PendingRequest {
    scope: Scope,
    authority: VerifyingKey,
    deadline: Instant,
    consumed: bool,
}

impl PendingRequest {
    /// The supplied scope is LOCAL approved configuration, not a received
    /// request. Its challenge field is replaced using the system RNG.
    pub(super) fn issue(mut scope: Scope, authority: &[u8; 32]) -> Result<Self, &'static str> {
        let authority = VerifyingKey::from_bytes(authority)
            .map_err(|_| "invalid pinned demo workload authority")?;
        if authority.is_weak() {
            return Err("weak pinned demo workload authority");
        }
        OsRng
            .try_fill_bytes(&mut scope.challenge)
            .map_err(|_| "demo challenge entropy unavailable")?;
        scope.transcript()?;
        let deadline = Instant::now()
            .checked_add(CHALLENGE_TTL)
            .ok_or("demo challenge clock overflow")?;
        Ok(Self {
            scope,
            authority,
            deadline,
            consumed: false,
        })
    }

    pub(super) fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Peer arguments must come from the authenticated transport connection
    /// and local node identity, not from caller-controlled message fields.
    /// Successful authorization consumes this challenge even if subsequent
    /// storage fails. A new approved challenge is required for a retry.
    pub(super) fn authorize(
        &mut self,
        authenticated_peer: &PeerId,
        local_peer: &PeerId,
        submitted: &Scope,
        signature: &[u8; 64],
    ) -> Result<AuthorizedRequest, &'static str> {
        if self.consumed || Instant::now() >= self.deadline {
            return Err("demo challenge already consumed or expired");
        }
        if authenticated_peer != &self.scope.client
            || local_peer != &self.scope.host
            || submitted != &self.scope
        {
            return Err("demo authorization scope or authenticated peer mismatch");
        }
        self.authority
            .verify_strict(&submitted.transcript()?, &Signature::from_bytes(signature))
            .map_err(|_| "invalid demo workload authority signature")?;
        self.consumed = true;
        Ok(AuthorizedRequest {
            scope: self.scope.clone(),
            deadline: self.deadline,
        })
    }
}

/// Non-cloneable one-shot authorization for the exact operation and payload.
/// Consuming this token is not a storage transaction or a success receipt.
pub(super) struct AuthorizedRequest {
    scope: Scope,
    deadline: Instant,
}

impl AuthorizedRequest {
    /// A short-lived token is not an unlimited lease. Check before accessing
    /// storage and again after validating the exact record.
    pub(super) fn record_hash(&self, operation: Operation) -> Result<[u8; 32], &'static str> {
        if Instant::now() >= self.deadline {
            return Err("demo authorization expired");
        }
        if operation != self.scope.operation {
            return Err("wrong authorized demo operation");
        }
        Ok(self.scope.record_hash)
    }

    pub(super) fn check(self, operation: Operation, bytes: &[u8]) -> Result<(), &'static str> {
        self.record_hash(operation)?;
        self.scope.check_payload(bytes)?;
        self.record_hash(operation)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use libp2p::identity::Keypair;

    fn peer() -> PeerId {
        PeerId::from(Keypair::generate_ed25519().public())
    }

    fn fixture() -> (Vec<u8>, Scope, SigningKey) {
        let mut bytes = vec![0; HEADER_LEN + 16 + 3];
        bytes[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        bytes[6..38].fill(1);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[79] = 1;
        bytes[88..120].fill(2);
        bytes[120..152].fill(3);
        bytes[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&3u32.to_be_bytes());
        let scope = Scope {
            operation: Operation::Store,
            workload_id: [1; 32],
            key_epoch: 1,
            record_hash: *blake3::hash(&bytes).as_bytes(),
            record_len: bytes.len() as u32,
            client: peer(),
            host: peer(),
            challenge: [0; 32],
        };
        (bytes, scope, SigningKey::generate(&mut rand_crypto::rng()))
    }

    #[test]
    fn exact_scope_authorizes_once_and_only_for_exact_bytes() {
        let (bytes, scope, key) = fixture();
        let mut pending = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
        let scope = pending.scope().clone();
        let signature = key.sign(&scope.transcript().unwrap()).to_bytes();
        let token = pending
            .authorize(&scope.client, &scope.host, &scope, &signature)
            .unwrap();
        token.check(Operation::Store, &bytes).unwrap();
        assert!(pending
            .authorize(&scope.client, &scope.host, &scope, &signature)
            .is_err());
    }

    #[test]
    fn wrong_signature_peers_and_every_changed_scope_field_are_rejected() {
        let (_, scope, key) = fixture();
        let mut pending = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
        let scope = pending.scope().clone();
        let signature = key.sign(&scope.transcript().unwrap()).to_bytes();
        let attacker = SigningKey::generate(&mut rand_crypto::rng());
        let wrong_signature = attacker.sign(&scope.transcript().unwrap()).to_bytes();
        assert!(pending
            .authorize(&scope.client, &scope.host, &scope, &wrong_signature)
            .is_err());
        assert!(pending
            .authorize(&peer(), &scope.host, &scope, &signature)
            .is_err());
        assert!(pending
            .authorize(&scope.client, &peer(), &scope, &signature)
            .is_err());
        for changed in [
            Scope {
                operation: Operation::Fetch,
                ..scope.clone()
            },
            Scope {
                workload_id: [9; 32],
                ..scope.clone()
            },
            Scope {
                key_epoch: 2,
                ..scope.clone()
            },
            Scope {
                record_hash: [9; 32],
                ..scope.clone()
            },
            Scope {
                record_len: scope.record_len + 1,
                ..scope.clone()
            },
            Scope {
                client: peer(),
                ..scope.clone()
            },
            Scope {
                host: peer(),
                ..scope.clone()
            },
            Scope {
                challenge: [9; 32],
                ..scope.clone()
            },
        ] {
            let changed_signature = key.sign(&changed.transcript().unwrap()).to_bytes();
            assert!(pending
                .authorize(&scope.client, &scope.host, &changed, &changed_signature)
                .is_err());
        }
        assert!(pending
            .authorize(&scope.client, &scope.host, &scope, &signature)
            .is_ok());
    }

    #[test]
    fn new_challenge_and_expiry_reject_replay() {
        let (_, scope, key) = fixture();
        let first = PendingRequest::issue(scope.clone(), key.verifying_key().as_bytes()).unwrap();
        let old_scope = first.scope().clone();
        let old_signature = key.sign(&old_scope.transcript().unwrap()).to_bytes();
        let mut next = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
        let fresh = next.scope().clone();
        assert!(old_scope.challenge != fresh.challenge);
        assert!(next
            .authorize(&fresh.client, &fresh.host, &old_scope, &old_signature)
            .is_err());
        next.deadline = Instant::now();
        let signature = key.sign(&fresh.transcript().unwrap()).to_bytes();
        assert!(next
            .authorize(&fresh.client, &fresh.host, &fresh, &signature)
            .is_err());
    }

    #[test]
    fn authorized_token_rejects_wrong_operation_bytes_and_payload_context() {
        let (bytes, scope, key) = fixture();
        let authorize = |scope: Scope| {
            let mut pending = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
            let actual = pending.scope().clone();
            let signature = key.sign(&actual.transcript().unwrap()).to_bytes();
            pending
                .authorize(&actual.client, &actual.host, &actual, &signature)
                .unwrap()
        };
        assert!(authorize(scope.clone())
            .check(Operation::Fetch, &bytes)
            .is_err());
        let mut altered = bytes.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(authorize(scope.clone())
            .check(Operation::Store, &altered)
            .is_err());
        let wrong = Scope {
            workload_id: [4; 32],
            ..scope.clone()
        };
        assert!(authorize(wrong).check(Operation::Store, &bytes).is_err());
        let wrong = Scope {
            key_epoch: 2,
            ..scope.clone()
        };
        assert!(authorize(wrong).check(Operation::Store, &bytes).is_err());
        let wrong = Scope {
            record_len: 1,
            ..scope.clone()
        };
        assert!(PendingRequest::issue(wrong, key.verifying_key().as_bytes()).is_err());
        // Small-order identity point, encoded as Edwards y=1.
        let mut weak = [0; 32];
        weak[0] = 1;
        assert!(PendingRequest::issue(scope, &weak).is_err());
    }

    #[test]
    fn issued_authorization_token_expires_before_use() {
        let (bytes, scope, key) = fixture();
        let mut pending = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
        let scope = pending.scope().clone();
        let signature = key.sign(&scope.transcript().unwrap()).to_bytes();
        let mut token = pending
            .authorize(&scope.client, &scope.host, &scope, &signature)
            .unwrap();
        token.deadline = Instant::now();
        assert!(token.record_hash(Operation::Store).is_err());
        assert!(token.check(Operation::Store, &bytes).is_err());
    }
}
