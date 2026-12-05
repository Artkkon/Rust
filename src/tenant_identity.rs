//! Owner-side tenant identity primitives.
//!
//! This module is deliberately not wired into P2P, workload execution, or
//! persistence yet. A descriptor contains a global tenant identifier and root
//! public key; callers must keep it in owner-controlled storage and must not
//! send it to hosts, DHT records, replicas, or telemetry.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

const DESCRIPTOR_VERSION: u32 = 1;
const DESCRIPTOR_DOMAIN: &[u8] = b"decentralhost:tenant-identity-descriptor:v1\0";

/// Random, permanent owner-side identifier. Do not expose it in host-visible
/// workload metadata or network messages.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId([u8; 32]);

impl TenantId {
    fn generate(rng: &mut impl RngCore) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Return the identifier bytes for owner-controlled backup and recovery.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Owner-only binding between a random Tenant ID and its Ed25519 root key.
/// This descriptor is signed, but it is not an authorization for workload
/// operations and must not be treated as a public identity document. Its
/// self-signature proves internal consistency, not who supplied the file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TenantIdentityDescriptor {
    version: u32,
    tenant_id: TenantId,
    root_public_key: [u8; 32],
    // Vec is used because serde's portable fixed-array support is not
    // guaranteed for a 64-byte signature. Verification enforces its length.
    root_signature: Vec<u8>,
}

impl TenantIdentityDescriptor {
    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    pub fn root_public_key(&self) -> &[u8; 32] {
        &self.root_public_key
    }

    /// Verify the root signature over the versioned, fixed-width descriptor
    /// transcript. Unknown versions and malformed key/signature encodings fail.
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.version != DESCRIPTOR_VERSION {
            return Err("unsupported tenant identity descriptor version");
        }
        let public_key = VerifyingKey::from_bytes(&self.root_public_key)
            .map_err(|_| "invalid tenant root public key")?;
        let signature = Signature::from_slice(&self.root_signature)
            .map_err(|_| "invalid tenant root signature length")?;
        let transcript =
            descriptor_transcript(self.version, &self.tenant_id, &self.root_public_key);
        public_key
            .verify_strict(&transcript, &signature)
            .map_err(|_| "tenant identity descriptor signature is invalid")
    }
}

/// Owner-side identity state. The signing key is private to this object and
/// is not serialized or exposed. Durable protected storage and recovery are a
/// separate implementation stage.
pub struct TenantIdentity {
    tenant_id: TenantId,
    root_signing_key: SigningKey,
}

impl TenantIdentity {
    /// Generate a fresh random Tenant ID and independent Ed25519 root key
    /// using the operating system cryptographic random source.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self {
            tenant_id: TenantId::generate(&mut rng),
            root_signing_key: SigningKey::generate(&mut rng),
        }
    }

    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// Create an owner-only descriptor that can later be stored in an
    /// owner-controlled recovery package.
    pub fn descriptor(&self) -> TenantIdentityDescriptor {
        let root_public_key = self.root_signing_key.verifying_key().to_bytes();
        let transcript =
            descriptor_transcript(DESCRIPTOR_VERSION, &self.tenant_id, &root_public_key);
        let root_signature = self.root_signing_key.sign(&transcript).to_bytes().to_vec();
        TenantIdentityDescriptor {
            version: DESCRIPTOR_VERSION,
            tenant_id: self.tenant_id,
            root_public_key,
            root_signature,
        }
    }
}

fn descriptor_transcript(
    version: u32,
    tenant_id: &TenantId,
    root_public_key: &[u8; 32],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(DESCRIPTOR_DOMAIN.len() + 4 + 32 + 32);
    transcript.extend_from_slice(DESCRIPTOR_DOMAIN);
    transcript.extend_from_slice(&version.to_be_bytes());
    transcript.extend_from_slice(tenant_id.as_bytes());
    transcript.extend_from_slice(root_public_key);
    transcript
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identities_have_independent_random_ids_and_roots() {
        let first = TenantIdentity::generate();
        let second = TenantIdentity::generate();

        assert_ne!(first.tenant_id(), second.tenant_id());
        let first_descriptor = first.descriptor();
        let second_descriptor = second.descriptor();
        assert_ne!(
            first_descriptor.root_public_key(),
            second_descriptor.root_public_key()
        );
    }

    #[test]
    fn issued_descriptor_verifies_and_round_trips() {
        let identity = TenantIdentity::generate();
        let descriptor = identity.descriptor();
        descriptor.verify().unwrap();

        let encoded = serde_json::to_vec(&descriptor).unwrap();
        let decoded: TenantIdentityDescriptor = serde_json::from_slice(&encoded).unwrap();
        decoded.verify().unwrap();
        assert_eq!(decoded.tenant_id(), identity.tenant_id());
    }

    #[test]
    fn descriptor_signature_binds_tenant_id_root_key_and_version() {
        let identity = TenantIdentity::generate();
        let descriptor = identity.descriptor();

        let mut changed_id = descriptor.clone();
        changed_id.tenant_id = TenantId([0xA5; 32]);
        assert!(changed_id.verify().is_err());

        let mut changed_root = descriptor.clone();
        changed_root.root_public_key[0] ^= 1;
        assert!(changed_root.verify().is_err());

        let mut changed_version = descriptor.clone();
        changed_version.version += 1;
        assert_eq!(
            changed_version.verify(),
            Err("unsupported tenant identity descriptor version")
        );
    }

    #[test]
    fn malformed_signature_length_is_rejected() {
        let identity = TenantIdentity::generate();
        let mut descriptor = identity.descriptor();
        descriptor.root_signature.pop();
        assert_eq!(descriptor.verify(), Err("invalid tenant root signature length"));
    }

    #[test]
    fn descriptor_transcript_has_stable_domain_separated_encoding() {
        let tenant_id = TenantId([0x11; 32]);
        let root_public_key = [0x22; 32];
        let transcript = descriptor_transcript(1, &tenant_id, &root_public_key);
        let expected_prefix =
            b"decentralhost:tenant-identity-descriptor:v1\0\0\0\0\x01";

        assert!(transcript.starts_with(expected_prefix));
        assert_eq!(
            &transcript[expected_prefix.len()..expected_prefix.len() + 32],
            &[0x11; 32]
        );
        assert_eq!(
            &transcript[expected_prefix.len() + 32..],
            &[0x22; 32]
        );
        assert_eq!(transcript.len(), expected_prefix.len() + 64);
    }
}
