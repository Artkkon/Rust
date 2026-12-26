//! Immutable, signed preparation package. Never an activation record.
//! The existing checkpoint remains current until a future authorized
//! ciphertext/replica transaction and independent freshness commit succeed.
use crate::owner_key_registry::{KeyCheckpoint, CHECKPOINT_LEN};
use crate::signed_owner_envelope::{record_hash, SignedOwnerEnvelope, FILE_LEN};
use crate::tenant_identity_recovery::WorkloadAuthoritySigner;
use ed25519_dalek::Signature;

const HEADER: &[u8; 6] = b"DHRT\x00\x01";
const ENVELOPE_START: usize = 6 + CHECKPOINT_LEN;
const SIGNED_LEN: usize = ENVELOPE_START + FILE_LEN;
pub(super) const PACKAGE_LEN: usize = SIGNED_LEN + 64;

pub(super) struct PreparedRotation {
    bytes: Vec<u8>,
}

impl PreparedRotation {
    pub(super) fn create(
        current: &KeyCheckpoint,
        next: &SignedOwnerEnvelope,
        current_authority: &WorkloadAuthoritySigner,
    ) -> Result<Self, &'static str> {
        if current_authority.key_epoch() != current.epoch() {
            return Err("rotation signer epoch mismatch");
        }
        let envelope = next.to_bytes();
        let checkpoint = current.successor(record_hash(&envelope)?)?;
        let mut bytes = Vec::with_capacity(PACKAGE_LEN);
        bytes.extend_from_slice(HEADER);
        bytes.extend_from_slice(&checkpoint.to_bytes());
        bytes.extend_from_slice(&envelope);
        let signature = current_authority.sign_rotation_preparation(&bytes);
        bytes.extend_from_slice(&signature.to_bytes());
        Ok(Self { bytes })
    }

    pub(super) fn from_bytes(bytes: Vec<u8>) -> Result<Self, &'static str> {
        if bytes.len() != PACKAGE_LEN || &bytes[..6] != HEADER {
            return Err("invalid prepared rotation format or length");
        }
        Ok(Self { bytes })
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Validate the old-authority signature and exact successor scope.
    /// The caller must additionally authenticate/open the next envelope
    /// using the independently derived next-epoch authority and context.
    pub(super) fn verify(
        &self,
        current: &KeyCheckpoint,
        current_authority: &WorkloadAuthoritySigner,
    ) -> Result<SignedOwnerEnvelope, &'static str> {
        if current_authority.key_epoch() != current.epoch() {
            return Err("rotation signer epoch mismatch");
        }
        let signature = Signature::from_bytes(
            self.bytes[SIGNED_LEN..]
                .try_into()
                .map_err(|_| "invalid rotation signature length")?,
        );
        current_authority.verify_rotation_preparation(&self.bytes[..SIGNED_LEN], &signature)?;
        let envelope = &self.bytes[ENVELOPE_START..SIGNED_LEN];
        let expected = current.successor(record_hash(envelope)?)?;
        if self.bytes[6..ENVELOPE_START] != expected.to_bytes()[..] {
            return Err("rotation does not extend the trusted checkpoint");
        }
        SignedOwnerEnvelope::from_bytes(envelope)
    }
}
