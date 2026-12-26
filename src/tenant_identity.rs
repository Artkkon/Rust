//! Owner-side tenant identity primitives.
//!
//! This module is deliberately not wired into P2P, workload execution, or
//! persistence yet. A descriptor contains a global tenant identifier and root
//! public key; callers must keep it in owner-controlled storage and must not
//! send it to hosts, DHT records, replicas, or telemetry.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const DESCRIPTOR_VERSION: u32 = 1;
const DESCRIPTOR_DOMAIN: &[u8] = b"decentralhost:tenant-identity-descriptor:v1\0";
const DEVICE_AUTHORIZATION_VERSION: u32 = 1;
const DEVICE_AUTHORIZATION_DOMAIN: &[u8] = b"decentralhost:tenant-device-authorization:v1\0";
const WORKLOAD_AUTHORIZATION_DOMAIN: &[u8] = b"decentralhost:workload-authority-authorization:v1\0";

/// Random, permanent owner-side identifier. Do not expose it in host-visible
/// workload metadata or network messages.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId([u8; 32]);

impl TenantId {
    pub(crate) fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, &'static str> {
        Ok(Self(random_bytes(rng)?))
    }

    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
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
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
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

/// Owner-only proof that the tenant root enrolled a device signing key.
/// Keep it in the encrypted owner vault; it is not a host RPC credential and
/// does not grant workload-scoped authority by itself.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorization {
    version: u32,
    device_signing_public_key: [u8; 32],
    root_signature: Vec<u8>,
}

impl DeviceAuthorization {
    pub(crate) fn from_recovery_signature(
        device_signing_public_key: [u8; 32],
        root_signature: [u8; 64],
    ) -> Self {
        Self {
            version: DEVICE_AUTHORIZATION_VERSION,
            device_signing_public_key,
            root_signature: root_signature.to_vec(),
        }
    }

    pub fn device_signing_public_key(&self) -> &[u8; 32] {
        &self.device_signing_public_key
    }

    pub(crate) fn enrollment_signature(&self) -> Result<[u8; 64], &'static str> {
        self.root_signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid enrollment signature length")
    }

    /// Verify enrollment against a previously verified owner descriptor.
    /// This confirms root enrollment only; revocation freshness and
    /// workload-scoped permissions are enforced by later protocol stages.
    pub fn verify(&self, owner: &TenantIdentityDescriptor) -> Result<(), &'static str> {
        owner.verify()?;
        self.verify_with_root_public_key(owner.root_public_key())
    }

    pub(crate) fn verify_with_root_public_key(
        &self,
        root_public_key: &[u8; 32],
    ) -> Result<(), &'static str> {
        if self.version != DEVICE_AUTHORIZATION_VERSION {
            return Err("unsupported device authorization version");
        }
        VerifyingKey::from_bytes(&self.device_signing_public_key)
            .map_err(|_| "invalid device signing public key")?;
        if self.device_signing_public_key == *root_public_key {
            return Err("device signing key must be distinct from tenant root key");
        }
        let root_key = VerifyingKey::from_bytes(root_public_key)
            .map_err(|_| "invalid tenant root public key")?;
        let signature = Signature::from_slice(&self.root_signature)
            .map_err(|_| "invalid device authorization signature length")?;
        let transcript =
            device_authorization_transcript(self.version, &self.device_signing_public_key);
        root_key
            .verify_strict(&transcript, &signature)
            .map_err(|_| "device authorization signature is invalid")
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
    pub fn generate() -> Result<Self, &'static str> {
        let mut rng = OsRng;
        let tenant_id = TenantId::generate(&mut rng)?;
        let root_seed = Zeroizing::new(random_bytes(&mut rng)?);
        let root_signing_key = SigningKey::from_bytes(&root_seed);
        Ok(Self {
            tenant_id,
            root_signing_key,
        })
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

    /// Enroll a device signing key under the tenant root. The returned proof
    /// is owner-only and is not sufficient to authorize a workload RPC.
    pub fn authorize_device(
        &self,
        device_signing_public_key: [u8; 32],
    ) -> Result<DeviceAuthorization, &'static str> {
        VerifyingKey::from_bytes(&device_signing_public_key)
            .map_err(|_| "invalid device signing public key")?;
        if device_signing_public_key == self.root_signing_key.verifying_key().to_bytes() {
            return Err("device signing key must be distinct from tenant root key");
        }
        let transcript = device_authorization_transcript(
            DEVICE_AUTHORIZATION_VERSION,
            &device_signing_public_key,
        );
        Ok(DeviceAuthorization {
            version: DEVICE_AUTHORIZATION_VERSION,
            device_signing_public_key,
            root_signature: self.root_signing_key.sign(&transcript).to_bytes().to_vec(),
        })
    }
}

/// Random, workload-scoped identifier. Unlike TenantId, this is suitable for
/// host-visible workload metadata; it must not be reused across workloads.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkloadId([u8; 32]);

impl WorkloadId {
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Owner-side workload authority. Its signing key is independent from tenant,
/// device, and node keys and is not serializable. Persistent owner-vault
/// storage is a separate stage.
pub struct WorkloadIdentity {
    workload_id: WorkloadId,
    authority_signing_key: SigningKey,
}

impl WorkloadIdentity {
    pub fn generate() -> Result<Self, &'static str> {
        let mut rng = OsRng;
        let workload_id = WorkloadId(random_bytes(&mut rng)?);
        let authority_seed = Zeroizing::new(random_bytes(&mut rng)?);
        let authority_signing_key = SigningKey::from_bytes(&authority_seed);
        Ok(Self {
            workload_id,
            authority_signing_key,
        })
    }

    pub fn workload_id(&self) -> WorkloadId {
        self.workload_id
    }

    pub fn authority_signing_public_key(&self) -> [u8; 32] {
        self.authority_signing_key.verifying_key().to_bytes()
    }

    /// Sign a caller-provided canonical operation transcript. This helper
    /// binds it to this workload and a dedicated domain; replay protection,
    /// operation semantics, and RPC authorization are not implemented here.
    pub fn sign_authorization(&self, canonical_operation: &[u8]) -> Signature {
        let transcript = workload_authorization_transcript(&self.workload_id, canonical_operation);
        self.authority_signing_key.sign(&transcript)
    }

    pub fn verify_authorization(
        workload_id: &WorkloadId,
        authority_signing_public_key: &[u8; 32],
        canonical_operation: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        let authority_key = VerifyingKey::from_bytes(authority_signing_public_key)
            .map_err(|_| "invalid workload authority public key")?;
        let transcript = workload_authorization_transcript(workload_id, canonical_operation);
        authority_key
            .verify_strict(&transcript, signature)
            .map_err(|_| "workload authorization signature is invalid")
    }
}

fn random_bytes(rng: &mut (impl RngCore + CryptoRng)) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0u8; 32];
    if rng.try_fill_bytes(&mut bytes).is_err() {
        bytes.zeroize();
        return Err("cryptographic identity generation failed");
    }
    Ok(bytes)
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

pub(crate) fn device_authorization_transcript(
    version: u32,
    device_signing_public_key: &[u8; 32],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(DEVICE_AUTHORIZATION_DOMAIN.len() + 4 + 32);
    transcript.extend_from_slice(DEVICE_AUTHORIZATION_DOMAIN);
    transcript.extend_from_slice(&version.to_be_bytes());
    transcript.extend_from_slice(device_signing_public_key);
    transcript
}

pub(crate) fn workload_authorization_transcript(
    workload_id: &WorkloadId,
    canonical_operation: &[u8],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(
        WORKLOAD_AUTHORIZATION_DOMAIN.len() + workload_id.0.len() + canonical_operation.len(),
    );
    transcript.extend_from_slice(WORKLOAD_AUTHORIZATION_DOMAIN);
    transcript.extend_from_slice(workload_id.as_bytes());
    transcript.extend_from_slice(canonical_operation);
    transcript
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingRng;

    impl RngCore for FailingRng {
        fn next_u32(&mut self) -> u32 {
            panic!("fallible RNG test must use try_fill_bytes")
        }

        fn next_u64(&mut self) -> u64 {
            panic!("fallible RNG test must use try_fill_bytes")
        }

        fn fill_bytes(&mut self, _dest: &mut [u8]) {
            panic!("fallible RNG test must use try_fill_bytes")
        }

        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand::Error> {
            Err(rand::Error::new(std::io::Error::other(
                "simulated entropy failure",
            )))
        }
    }

    impl CryptoRng for FailingRng {}

    #[test]
    fn identity_randomness_failure_is_reported() {
        assert!(matches!(
            TenantId::generate(&mut FailingRng),
            Err("cryptographic identity generation failed")
        ));
        assert!(matches!(
            random_bytes(&mut FailingRng),
            Err("cryptographic identity generation failed")
        ));
    }

    #[test]
    fn generated_identities_have_independent_random_ids_and_roots() {
        let first = TenantIdentity::generate().unwrap();
        let second = TenantIdentity::generate().unwrap();

        assert!(first.tenant_id() != second.tenant_id());
        let first_descriptor = first.descriptor();
        let second_descriptor = second.descriptor();
        assert_ne!(
            first_descriptor.root_public_key(),
            second_descriptor.root_public_key()
        );
    }

    #[test]
    fn issued_descriptor_verifies_and_round_trips() {
        let identity = TenantIdentity::generate().unwrap();
        let descriptor = identity.descriptor();
        descriptor.verify().unwrap();

        let encoded = serde_json::to_vec(&descriptor).unwrap();
        let decoded: TenantIdentityDescriptor = serde_json::from_slice(&encoded).unwrap();
        decoded.verify().unwrap();
        assert!(decoded.tenant_id() == identity.tenant_id());
    }

    #[test]
    fn descriptor_signature_binds_tenant_id_root_key_and_version() {
        let identity = TenantIdentity::generate().unwrap();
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
        let identity = TenantIdentity::generate().unwrap();
        let mut descriptor = identity.descriptor();
        descriptor.root_signature.pop();
        assert_eq!(
            descriptor.verify(),
            Err("invalid tenant root signature length")
        );
    }

    #[test]
    fn descriptor_transcript_has_stable_domain_separated_encoding() {
        let tenant_id = TenantId([0x11; 32]);
        let root_public_key = [0x22; 32];
        let transcript = descriptor_transcript(1, &tenant_id, &root_public_key);
        let expected_prefix = b"decentralhost:tenant-identity-descriptor:v1\0\0\0\0\x01";

        assert!(transcript.starts_with(expected_prefix));
        assert_eq!(
            &transcript[expected_prefix.len()..expected_prefix.len() + 32],
            &[0x11; 32]
        );
        assert_eq!(&transcript[expected_prefix.len() + 32..], &[0x22; 32]);
        assert_eq!(transcript.len(), expected_prefix.len() + 64);
    }

    #[test]
    fn descriptor_signature_matches_known_answer_vector() {
        // Fixed test-only seed: this is a protocol vector, never a runtime key.
        let seed = std::array::from_fn(|index| (index + 1) as u8);
        let signing_key = SigningKey::from_bytes(&seed);
        let tenant_id = TenantId([0x11; 32]);
        let root_public_key = signing_key.verifying_key().to_bytes();
        let transcript = descriptor_transcript(1, &tenant_id, &root_public_key);
        let signature = signing_key.sign(&transcript);

        assert_eq!(
            hex::encode(root_public_key),
            "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
        );
        assert_eq!(
            hex::encode(signature.to_bytes()),
            "5135ef68600da75299ec59a1fcc558f159078d1b38a1cf75a553507aa4009f588c044a8b7a3b654e26781f41497664865032f7a1a83c551704d17c471c03b903"
        );

        let descriptor = TenantIdentityDescriptor {
            version: 1,
            tenant_id,
            root_public_key,
            root_signature: signature.to_bytes().to_vec(),
        };
        descriptor.verify().unwrap();
    }

    #[test]
    fn root_can_enroll_a_device_signing_key() {
        let owner = TenantIdentity::generate().unwrap();
        let device_key = SigningKey::generate(&mut rand_crypto::rng());
        let authorization = owner
            .authorize_device(device_key.verifying_key().to_bytes())
            .unwrap();

        authorization.verify(&owner.descriptor()).unwrap();
        assert_eq!(
            authorization.device_signing_public_key(),
            &device_key.verifying_key().to_bytes()
        );
        assert_ne!(
            authorization.device_signing_public_key(),
            owner.descriptor().root_public_key()
        );
    }

    #[test]
    fn tenant_root_key_cannot_be_reused_as_a_device_key() {
        let owner = TenantIdentity::generate().unwrap();
        let root_public_key = owner.descriptor().root_public_key().to_owned();

        assert!(matches!(
            owner.authorize_device(root_public_key),
            Err("device signing key must be distinct from tenant root key")
        ));
    }

    #[test]
    fn device_authorization_is_bound_to_device_key_and_owner_root() {
        let owner = TenantIdentity::generate().unwrap();
        let other_owner = TenantIdentity::generate().unwrap();
        let device_key = SigningKey::generate(&mut rand_crypto::rng());
        let authorization = owner
            .authorize_device(device_key.verifying_key().to_bytes())
            .unwrap();
        let owner_descriptor = owner.descriptor();

        authorization.verify(&owner_descriptor).unwrap();
        assert!(authorization.verify(&other_owner.descriptor()).is_err());

        let mut changed_key = authorization.clone();
        changed_key.device_signing_public_key[0] ^= 1;
        assert!(changed_key.verify(&owner_descriptor).is_err());
    }

    #[test]
    fn device_authorization_rejects_bad_signatures_and_versions() {
        let owner = TenantIdentity::generate().unwrap();
        let device_key = SigningKey::generate(&mut rand_crypto::rng());
        let mut authorization = owner
            .authorize_device(device_key.verifying_key().to_bytes())
            .unwrap();
        let owner_descriptor = owner.descriptor();

        authorization.root_signature[0] ^= 1;
        assert!(authorization.verify(&owner_descriptor).is_err());

        let mut authorization = owner
            .authorize_device(device_key.verifying_key().to_bytes())
            .unwrap();
        authorization.version += 1;
        assert_eq!(
            authorization.verify(&owner_descriptor),
            Err("unsupported device authorization version")
        );
    }

    #[test]
    fn device_authorization_round_trips_as_owner_vault_data() {
        let owner = TenantIdentity::generate().unwrap();
        let device_key = SigningKey::generate(&mut rand_crypto::rng());
        let authorization = owner
            .authorize_device(device_key.verifying_key().to_bytes())
            .unwrap();
        let owner_descriptor = owner.descriptor();

        let encoded = serde_json::to_vec(&authorization).unwrap();
        let decoded: DeviceAuthorization = serde_json::from_slice(&encoded).unwrap();
        decoded.verify(&owner_descriptor).unwrap();
    }

    #[test]
    fn workload_identities_have_independent_random_ids_and_authority_keys() {
        let owner = TenantIdentity::generate().unwrap();
        let device = SigningKey::generate(&mut rand_crypto::rng());
        let node = SigningKey::generate(&mut rand_crypto::rng());
        let first = WorkloadIdentity::generate().unwrap();
        let second = WorkloadIdentity::generate().unwrap();

        assert!(first.workload_id() != second.workload_id());
        assert_ne!(
            first.authority_signing_public_key(),
            second.authority_signing_public_key()
        );
        assert_ne!(
            first.authority_signing_public_key(),
            *owner.descriptor().root_public_key()
        );
        assert_ne!(
            first.authority_signing_public_key(),
            device.verifying_key().to_bytes()
        );
        assert_ne!(
            first.authority_signing_public_key(),
            node.verifying_key().to_bytes()
        );
    }

    #[test]
    fn workload_authorization_signature_is_bound_to_workload_and_payload() {
        let identity = WorkloadIdentity::generate().unwrap();
        let workload_id = identity.workload_id();
        let public_key = identity.authority_signing_public_key();
        let operation = b"canonical deploy operation";
        let signature = identity.sign_authorization(operation);

        WorkloadIdentity::verify_authorization(&workload_id, &public_key, operation, &signature)
            .unwrap();
        let other_workload_id = WorkloadIdentity::generate().unwrap().workload_id();
        assert!(WorkloadIdentity::verify_authorization(
            &other_workload_id,
            &public_key,
            operation,
            &signature
        )
        .is_err());
        assert!(WorkloadIdentity::verify_authorization(
            &workload_id,
            &public_key,
            b"altered operation",
            &signature
        )
        .is_err());
    }

    #[test]
    fn workload_id_serializes_without_exposing_tenant_identity() {
        let workload = WorkloadIdentity::generate().unwrap();
        let encoded = serde_json::to_string(&workload.workload_id()).unwrap();
        let decoded: WorkloadId = serde_json::from_str(&encoded).unwrap();

        assert!(decoded == workload.workload_id());
        assert!(!encoded.contains("tenant"));
    }
}
