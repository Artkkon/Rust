//! Owner-side Tenant Recovery descriptor and scoped signing keys.
//!
//! This module is deliberately not called by node startup, P2P, or workload
//! execution. It never returns a Tenant root private key or serializes secret
//! material. Root signing keys exist only for the duration of one operation.

use crate::tenant_derivation::{
    derive_ed25519_private, derive_tenant_x25519_private, PURPOSE_DHOS,
    ROLE_REPLICATION_AUTHORIZATION, ROLE_TENANT_ROOT, ROLE_WORKLOAD_AUTHORITY,
};
use crate::tenant_identity::{
    device_authorization_transcript, DeviceAuthorization, TenantId, WorkloadId,
};
use crate::tenant_recovery::{RecoveryPassphrase, RecoveryPhrase, RecoverySeed};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519SecretKey};

pub(crate) const BUNDLE_LEN: usize = 194;
const CORE_LEN: usize = 114;
const FORMAT_VERSION: u16 = 2;
const DERIVATION_SCHEMA_VERSION: u16 = 1;
const MNEMONIC_PROFILE_ID: u16 = 1;
const ROOT_ALGORITHM_ID: u16 = 1;
const ENCRYPTION_ALGORITHM_ID: u16 = 1;
const MAX_HARDENED_INDEX: u32 = 0x8000_0000;
const SIGNATURE_DOMAIN: &[u8] = b"DecentralHost/TenantRecoveryDescriptor/signature/v2\0";
const FINGERPRINT_DOMAIN: &[u8] = b"DecentralHost/TenantRecoveryDescriptor/fingerprint/v2\0";
const DERIVED_WORKLOAD_AUTHORIZATION_DOMAIN: &[u8] =
    b"decentralhost:derived-workload-authority-authorization:v1\0";
const REPLICATION_AUTHORIZATION_DOMAIN: &[u8] =
    b"decentralhost:replication-authority-authorization:v1\0";

/// Public, owner-controlled recovery descriptor. It contains no secret
/// fields and intentionally has no serde or Debug implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct TenantRecoveryBundleV2 {
    tenant_slot: u32,
    tenant_id: TenantId,
    root_public_key: [u8; 32],
    tenant_encryption_public_key: [u8; 32],
    root_signature: [u8; 64],
    fingerprint: [u8; 16],
}

impl TenantRecoveryBundleV2 {
    /// Create a new identity descriptor. The Tenant ID is generated from the
    /// operating system CSPRNG. The root private key is not retained.
    pub fn create(
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        tenant_slot: u32,
    ) -> Result<Self, &'static str> {
        let mut rng = OsRng;
        Self::create_with_rng(phrase, passphrase, tenant_slot, &mut rng)
    }

    fn create_with_rng(
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        tenant_slot: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, &'static str> {
        validate_tenant_slot(tenant_slot)?;
        let tenant_id = TenantId::generate(rng)?;
        Self::create_with_tenant_id(phrase, passphrase, tenant_slot, tenant_id)
    }

    fn create_with_tenant_id(
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        tenant_slot: u32,
        tenant_id: TenantId,
    ) -> Result<Self, &'static str> {
        validate_tenant_slot(tenant_slot)?;
        let seed = phrase.derive_seed(passphrase);
        let root_key = derive_root_signing_key(seed.as_bytes(), tenant_slot)?;
        let root_public_key = root_key.verifying_key().to_bytes();
        let tenant_encryption_public_key =
            derive_tenant_encryption_public_key(seed.as_bytes(), tenant_slot)?;
        let core = core_bytes(
            tenant_slot,
            &tenant_id,
            &root_public_key,
            &tenant_encryption_public_key,
        );
        let transcript = signature_transcript(&core);
        let root_signature = root_key.sign(&transcript).to_bytes();
        let fingerprint = fingerprint(&core);
        Ok(Self {
            tenant_slot,
            tenant_id,
            root_public_key,
            tenant_encryption_public_key,
            root_signature,
            fingerprint,
        })
    }

    pub fn tenant_slot(&self) -> u32 {
        self.tenant_slot
    }

    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    pub fn root_public_key(&self) -> &[u8; 32] {
        &self.root_public_key
    }

    pub fn tenant_encryption_public_key(&self) -> &[u8; 32] {
        &self.tenant_encryption_public_key
    }

    pub fn fingerprint(&self) -> &[u8; 16] {
        &self.fingerprint
    }

    /// Encode the canonical fixed-width DHTI v2 format.
    pub fn to_bytes(&self) -> [u8; BUNDLE_LEN] {
        let mut encoded = [0u8; BUNDLE_LEN];
        encoded[..CORE_LEN].copy_from_slice(&core_bytes(
            self.tenant_slot,
            &self.tenant_id,
            &self.root_public_key,
            &self.tenant_encryption_public_key,
        ));
        encoded[114..178].copy_from_slice(&self.root_signature);
        encoded[178..194].copy_from_slice(&self.fingerprint);
        encoded
    }

    /// Parse and authenticate exactly one DHTI v2 bundle. Unknown versions,
    /// algorithm identifiers, malformed signatures, and trailing data fail.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, &'static str> {
        if encoded.len() != BUNDLE_LEN {
            return Err("invalid DHTI v2 bundle length");
        }
        if &encoded[..4] != b"DHTI" {
            return Err("invalid DHTI v2 magic");
        }
        if read_u16(encoded, 4)? != FORMAT_VERSION {
            return Err("unsupported DHTI bundle version");
        }
        if read_u16(encoded, 6)? != DERIVATION_SCHEMA_VERSION {
            return Err("unsupported Tenant derivation schema");
        }
        if read_u16(encoded, 8)? != MNEMONIC_PROFILE_ID
            || read_u16(encoded, 10)? != ROOT_ALGORITHM_ID
            || read_u16(encoded, 12)? != ENCRYPTION_ALGORITHM_ID
        {
            return Err("unsupported DHTI v2 algorithm identifier");
        }
        let tenant_slot = read_u32(encoded, 14)?;
        validate_tenant_slot(tenant_slot)?;
        let tenant_id = TenantId::from_bytes(encoded[18..50].try_into().unwrap());
        let root_public_key = encoded[50..82].try_into().unwrap();
        let tenant_encryption_public_key = encoded[82..114].try_into().unwrap();
        let root_signature = encoded[114..178].try_into().unwrap();
        let fingerprint = encoded[178..194].try_into().unwrap();
        let bundle = Self {
            tenant_slot,
            tenant_id,
            root_public_key,
            tenant_encryption_public_key,
            root_signature,
            fingerprint,
        };
        bundle.verify_integrity()?;
        Ok(bundle)
    }

    /// Check the self-signature and public fingerprint. This validates
    /// internal consistency only; trust must come from an owner-controlled
    /// copy or successful mnemonic recovery comparison.
    pub fn verify_integrity(&self) -> Result<(), &'static str> {
        validate_tenant_slot(self.tenant_slot)?;
        let core = core_bytes(
            self.tenant_slot,
            &self.tenant_id,
            &self.root_public_key,
            &self.tenant_encryption_public_key,
        );
        let expected_fingerprint = fingerprint(&core);
        if self.fingerprint != expected_fingerprint {
            return Err("DHTI v2 fingerprint mismatch");
        }
        let root = VerifyingKey::from_bytes(&self.root_public_key)
            .map_err(|_| "invalid tenant root public key")?;
        let signature = Signature::from_bytes(&self.root_signature);
        root.verify_strict(&signature_transcript(&core), &signature)
            .map_err(|_| "DHTI v2 root signature is invalid")
    }

    /// Confirm that a mnemonic and passphrase restore this exact descriptor.
    /// Wrong passphrases are valid BIP-39 inputs but fail these public-key
    /// comparisons. No private key leaves the method.
    pub fn verify_recovery(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
    ) -> Result<(), &'static str> {
        self.checked_seed(phrase, passphrase).map(|_| ())
    }

    /// Use the recovered Tenant X25519 key only for a bounded owner-side
    /// operation, such as opening/sealing a workload DEK HPKE envelope. The
    /// private key is not returned and the owner key is dropped on return.
    pub fn with_owner_encryption_key<T>(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        operation: impl FnOnce(&crate::workload_envelope::OwnerEncryptionKey) -> T,
    ) -> Result<T, &'static str> {
        let seed = self.checked_seed(phrase, passphrase)?;
        let private = derive_tenant_x25519_private(seed.as_bytes(), self.tenant_slot)?;
        let owner_key = crate::workload_envelope::OwnerEncryptionKey::from_private_bytes(&private)?;
        if owner_key.public_key_bytes() != self.tenant_encryption_public_key {
            return Err("recovery material does not match DHTI v2 descriptor");
        }
        Ok(operation(&owner_key))
    }

    /// Authorize an independently random device key using a short-lived root
    /// signing key. The root private key is not returned or retained.
    pub fn authorize_device(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        device_public_key: [u8; 32],
    ) -> Result<DeviceAuthorization, &'static str> {
        let seed = self.checked_seed(phrase, passphrase)?;
        VerifyingKey::from_bytes(&device_public_key)
            .map_err(|_| "invalid device signing public key")?;
        if device_public_key == self.root_public_key {
            return Err("device signing key must be distinct from tenant root key");
        }
        let root_key = derive_root_signing_key(seed.as_bytes(), self.tenant_slot)?;
        let transcript = device_authorization_transcript(1, &device_public_key);
        let signature = root_key.sign(&transcript).to_bytes();
        Ok(DeviceAuthorization::from_recovery_signature(
            device_public_key,
            signature,
        ))
    }

    /// Derive the workload-scoped authority signer for a Workload ID and key
    /// epoch. It cannot expose or serialize its private key.
    pub fn derive_workload_authority(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        workload_id: WorkloadId,
        key_epoch: u32,
    ) -> Result<WorkloadAuthoritySigner, &'static str> {
        let seed = self.checked_seed(phrase, passphrase)?;
        let key = derive_scoped_signing_key(
            seed.as_bytes(),
            self.tenant_slot,
            ROLE_WORKLOAD_AUTHORITY,
            &workload_id,
            key_epoch,
        )?;
        Ok(WorkloadAuthoritySigner {
            workload_id,
            key_epoch,
            key,
        })
    }

    /// Derive the separate replication authorization signer for a workload
    /// and replica epoch. This key is distinct from workload authority.
    pub fn derive_replication_authority(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        workload_id: WorkloadId,
        replica_epoch: u32,
    ) -> Result<ReplicationAuthorizationSigner, &'static str> {
        let seed = self.checked_seed(phrase, passphrase)?;
        let key = derive_scoped_signing_key(
            seed.as_bytes(),
            self.tenant_slot,
            ROLE_REPLICATION_AUTHORIZATION,
            &workload_id,
            replica_epoch,
        )?;
        Ok(ReplicationAuthorizationSigner {
            workload_id,
            replica_epoch,
            key,
        })
    }

    fn checked_seed(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
    ) -> Result<RecoverySeed, &'static str> {
        self.verify_integrity()?;
        let seed = phrase.derive_seed(passphrase);
        let root = derive_root_signing_key(seed.as_bytes(), self.tenant_slot)?;
        let root_matches = root.verifying_key().to_bytes() == self.root_public_key;
        drop(root);
        let encryption_matches =
            derive_tenant_encryption_public_key(seed.as_bytes(), self.tenant_slot)?
                == self.tenant_encryption_public_key;
        if !root_matches || !encryption_matches {
            return Err("recovery material does not match DHTI v2 descriptor");
        }
        Ok(seed)
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn sign_repair_device_event(
        &self,
        phrase: &RecoveryPhrase,
        passphrase: &RecoveryPassphrase,
        event: &crate::repair_device_state::Event,
    ) -> Result<[u8; 64], &'static str> {
        let message = event.message(self)?;
        let seed = self.checked_seed(phrase, passphrase)?;
        let root = derive_root_signing_key(seed.as_bytes(), self.tenant_slot)?;
        Ok(root.sign(&message).to_bytes())
    }
}

/// Workload authority signing handle. The key stays private to this type and
/// is zeroized by ed25519-dalek when dropped.
pub struct WorkloadAuthoritySigner {
    workload_id: WorkloadId,
    key_epoch: u32,
    key: SigningKey,
}

impl WorkloadAuthoritySigner {
    /// Experimental demo-transfer signature; separate from vault, rotation
    /// and production RPC domains. Caller must independently approve scope.
    pub(crate) fn sign_demo_payload(
        &self,
        scope: &crate::demo_payload_auth::Scope,
    ) -> Result<Signature, &'static str> {
        if self.workload_id.as_bytes() != &scope.workload_id || self.key_epoch != scope.key_epoch {
            return Err("demo request does not match scoped workload authority");
        }
        Ok(self.key.sign(&scope.transcript()?))
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn sign_local_review(&self, grant: &crate::local_consent::Grant) -> Signature {
        self.key
            .sign(&grant.message(self.workload_id.as_bytes(), self.key_epoch))
    }

    // Separate signature domain: a vault envelope signature is not a
    // workload RPC authorization, even though the scoped key is shared.
    pub(crate) fn sign_owner_envelope(&self, encoded: &[u8]) -> Signature {
        self.key.sign(&owner_envelope_transcript(
            &self.workload_id,
            self.key_epoch,
            encoded,
        ))
    }

    pub(crate) fn verify_owner_envelope(
        &self,
        encoded: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        self.key
            .verifying_key()
            .verify_strict(
                &owner_envelope_transcript(&self.workload_id, self.key_epoch, encoded),
                signature,
            )
            .map_err(|_| "owner envelope signature is invalid")
    }

    pub(crate) fn sign_rotation_inventory(&self, encoded: &[u8]) -> Signature {
        self.key.sign(&rotation_inventory_transcript(
            &self.workload_id,
            self.key_epoch,
            encoded,
        ))
    }

    pub(crate) fn verify_rotation_inventory(
        &self,
        encoded: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        self.key
            .verifying_key()
            .verify_strict(
                &rotation_inventory_transcript(&self.workload_id, self.key_epoch, encoded),
                signature,
            )
            .map_err(|_| "rotation inventory signature is invalid")
    }

    pub(crate) fn sign_rotation_preparation(&self, encoded: &[u8]) -> Signature {
        self.key.sign(&rotation_preparation_transcript(
            &self.workload_id,
            self.key_epoch,
            encoded,
        ))
    }

    pub(crate) fn verify_rotation_preparation(
        &self,
        encoded: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        self.key
            .verifying_key()
            .verify_strict(
                &rotation_preparation_transcript(&self.workload_id, self.key_epoch, encoded),
                signature,
            )
            .map_err(|_| "rotation preparation signature is invalid")
    }

    pub(crate) fn sign_rotation_decision(&self, encoded: &[u8]) -> Signature {
        self.key.sign(&rotation_decision_transcript(
            &self.workload_id,
            self.key_epoch,
            encoded,
        ))
    }

    pub(crate) fn verify_rotation_decision(
        &self,
        encoded: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        self.key
            .verifying_key()
            .verify_strict(
                &rotation_decision_transcript(&self.workload_id, self.key_epoch, encoded),
                signature,
            )
            .map_err(|_| "rotation decision signature is invalid")
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    pub fn sign_authorization(&self, canonical_operation: &[u8]) -> Signature {
        let mut transcript = Vec::with_capacity(
            DERIVED_WORKLOAD_AUTHORIZATION_DOMAIN.len() + 32 + 4 + canonical_operation.len(),
        );
        transcript.extend_from_slice(DERIVED_WORKLOAD_AUTHORIZATION_DOMAIN);
        transcript.extend_from_slice(self.workload_id.as_bytes());
        transcript.extend_from_slice(&self.key_epoch.to_be_bytes());
        transcript.extend_from_slice(canonical_operation);
        self.key.sign(&transcript)
    }

    pub fn verify_authorization(
        workload_id: &WorkloadId,
        key_epoch: u32,
        public_key: &[u8; 32],
        canonical_operation: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        let verifying_key =
            VerifyingKey::from_bytes(public_key).map_err(|_| "invalid workload authority key")?;
        let mut transcript = Vec::with_capacity(
            DERIVED_WORKLOAD_AUTHORIZATION_DOMAIN.len() + 32 + 4 + canonical_operation.len(),
        );
        transcript.extend_from_slice(DERIVED_WORKLOAD_AUTHORIZATION_DOMAIN);
        transcript.extend_from_slice(workload_id.as_bytes());
        transcript.extend_from_slice(&key_epoch.to_be_bytes());
        transcript.extend_from_slice(canonical_operation);
        verifying_key
            .verify_strict(&transcript, signature)
            .map_err(|_| "workload authority signature is invalid")
    }
}

fn rotation_decision_transcript(workload_id: &WorkloadId, epoch: u32, encoded: &[u8]) -> Vec<u8> {
    let mut transcript = b"DecentralHost/OwnerRotation/decision/v1\0".to_vec();
    transcript.extend_from_slice(workload_id.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.extend_from_slice(encoded);
    transcript
}

fn rotation_inventory_transcript(workload_id: &WorkloadId, epoch: u32, encoded: &[u8]) -> Vec<u8> {
    let mut transcript = b"DecentralHost/OwnerRotation/inventory/v1\0".to_vec();
    transcript.extend_from_slice(workload_id.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.extend_from_slice(encoded);
    transcript
}

fn rotation_preparation_transcript(
    workload_id: &WorkloadId,
    epoch: u32,
    encoded: &[u8],
) -> Vec<u8> {
    let mut transcript = b"DecentralHost/OwnerRotation/prepare/v1\0".to_vec();
    transcript.extend_from_slice(workload_id.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.extend_from_slice(encoded);
    transcript
}

fn owner_envelope_transcript(workload_id: &WorkloadId, epoch: u32, encoded: &[u8]) -> Vec<u8> {
    let mut transcript = b"DecentralHost/OwnerEnvelope/signature/v1\0".to_vec();
    transcript.extend_from_slice(workload_id.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.extend_from_slice(encoded);
    transcript
}

/// Replication authorization signing handle with a distinct derivation role
/// and signature domain.
pub struct ReplicationAuthorizationSigner {
    workload_id: WorkloadId,
    replica_epoch: u32,
    key: SigningKey,
}

impl ReplicationAuthorizationSigner {
    /// Sign a read-only DHRF challenge for the independently pinned storage
    /// ticket. Callers must verify the owner-local current checkpoint before
    /// signing; this primitive alone does not establish freshness.
    pub(super) fn sign_replica_fetch(
        &self,
        scope: &crate::replica_fetch_auth::Scope,
        challenge: &[u8; 32],
    ) -> Result<[u8; 64], &'static str> {
        if self.workload_id.as_bytes() != scope.workload()
            || self.replica_epoch != scope.replica_epoch()
        {
            return Err("fetch request differs from derived replication signer scope");
        }
        scope.sign(challenge, &self.key)
    }

    /// Issue a storage roster only for this derived workload and replica epoch.
    /// The owner must independently approve the roster and its current context.
    pub(super) fn issue_replica_membership(
        &self,
        context: &crate::replica_membership::Context,
        members: &[crate::replica_membership::Member],
    ) -> Result<Vec<u8>, &'static str> {
        if self.workload_id.as_bytes() != &context.workload
            || self.replica_epoch != context.replica_epoch
        {
            return Err("replica membership differs from signer scope");
        }
        crate::replica_membership::issue(context, members, &self.key)
    }

    /// Prepare a membership-only transition with both owner-derived keys.
    /// The caller must establish the current pinned roster and approve the next.
    #[allow(dead_code)] // owner-side lab helper retained for the tested transition primitive
    pub(super) fn prepare_replica_transition(
        &self,
        old: &crate::replica_membership::VerifiedMembership,
        next: &crate::replica_membership::VerifiedMembership,
        next_bytes: &[u8],
        next_signer: &Self,
    ) -> Result<Vec<u8>, &'static str> {
        let a = old.context();
        let b = next.context();
        if self.workload_id.as_bytes() != &a.workload
            || self.replica_epoch != a.replica_epoch
            || next_signer.workload_id.as_bytes() != &b.workload
            || next_signer.replica_epoch != b.replica_epoch
        {
            return Err("membership transition differs from derived signer scope");
        }
        crate::replica_transition::issue(old, next, next_bytes, &self.key, &next_signer.key)
    }

    /// Authorize an exact immutable payload transfer using the scoped
    /// replication key. The owner supplies the independently current head.
    pub(super) fn issue_replica_operation(
        &self,
        head: &crate::replica_operation::Head,
        membership: &crate::replica_membership::VerifiedMembership,
        input: &crate::replica_operation::Transfer<'_>,
        now: u64,
        expires: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let context = membership.context();
        if self.workload_id.as_bytes() != &context.workload
            || self.replica_epoch != context.replica_epoch
        {
            return Err("replica operation differs from derived signer scope");
        }
        crate::replica_operation::issue(head, membership, input, now, expires, &self.key)
    }

    /// Issue grants only for a verified, independently pinned roster and
    /// its approved member/permission. No arbitrary membership hash input.
    pub(super) fn issue_replica_grant(
        &self,
        membership: &crate::replica_membership::VerifiedMembership,
        peer: &libp2p::PeerId,
        permission: crate::replica_grant::Permission,
        not_before: u64,
        expires: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let context = membership.context();
        if self.workload_id.as_bytes() != &context.workload
            || self.replica_epoch != context.replica_epoch
            || &self.public_key() != membership.authority()
        {
            return Err("replica membership differs from signer scope or key");
        }
        let scope = membership.grant_scope(peer, permission)?;
        crate::replica_grant::issue(&scope, not_before, expires, &self.key)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn replica_epoch(&self) -> u32 {
        self.replica_epoch
    }

    pub fn sign_authorization(&self, canonical_operation: &[u8]) -> Signature {
        let mut transcript = Vec::with_capacity(
            REPLICATION_AUTHORIZATION_DOMAIN.len() + 32 + 4 + canonical_operation.len(),
        );
        transcript.extend_from_slice(REPLICATION_AUTHORIZATION_DOMAIN);
        transcript.extend_from_slice(self.workload_id.as_bytes());
        transcript.extend_from_slice(&self.replica_epoch.to_be_bytes());
        transcript.extend_from_slice(canonical_operation);
        self.key.sign(&transcript)
    }

    pub fn verify_authorization(
        workload_id: &WorkloadId,
        replica_epoch: u32,
        public_key: &[u8; 32],
        canonical_operation: &[u8],
        signature: &Signature,
    ) -> Result<(), &'static str> {
        let verifying_key = VerifyingKey::from_bytes(public_key)
            .map_err(|_| "invalid replication authorization key")?;
        let mut transcript = Vec::with_capacity(
            REPLICATION_AUTHORIZATION_DOMAIN.len() + 32 + 4 + canonical_operation.len(),
        );
        transcript.extend_from_slice(REPLICATION_AUTHORIZATION_DOMAIN);
        transcript.extend_from_slice(workload_id.as_bytes());
        transcript.extend_from_slice(&replica_epoch.to_be_bytes());
        transcript.extend_from_slice(canonical_operation);
        verifying_key
            .verify_strict(&transcript, signature)
            .map_err(|_| "replication authorization signature is invalid")
    }
}

fn validate_tenant_slot(slot: u32) -> Result<(), &'static str> {
    if slot >= MAX_HARDENED_INDEX {
        return Err("tenant slot is outside the supported range");
    }
    Ok(())
}

fn derive_root_signing_key(seed: &[u8; 64], tenant_slot: u32) -> Result<SigningKey, &'static str> {
    let path = [PURPOSE_DHOS, tenant_slot, ROLE_TENANT_ROOT, 0];
    let secret = derive_ed25519_private(seed, &path)?;
    Ok(SigningKey::from_bytes(&secret))
}

fn derive_tenant_encryption_public_key(
    seed: &[u8; 64],
    tenant_slot: u32,
) -> Result<[u8; 32], &'static str> {
    let private = derive_tenant_x25519_private(seed, tenant_slot)?;
    let secret = X25519SecretKey::from(*private);
    Ok(X25519PublicKey::from(&secret).to_bytes())
}

fn derive_scoped_signing_key(
    seed: &[u8; 64],
    tenant_slot: u32,
    role: u32,
    workload_id: &WorkloadId,
    epoch: u32,
) -> Result<SigningKey, &'static str> {
    validate_tenant_slot(tenant_slot)?;
    if epoch >= MAX_HARDENED_INDEX {
        return Err("key epoch is outside the supported range");
    }
    let mut path = Vec::with_capacity(20);
    path.extend_from_slice(&[PURPOSE_DHOS, tenant_slot, role]);
    for pair in workload_id.as_bytes().chunks_exact(2) {
        path.push(u16::from_be_bytes([pair[0], pair[1]]) as u32);
    }
    path.push(epoch);
    let secret = derive_ed25519_private(seed, &path)?;
    Ok(SigningKey::from_bytes(&secret))
}

fn core_bytes(
    tenant_slot: u32,
    tenant_id: &TenantId,
    root_public_key: &[u8; 32],
    tenant_encryption_public_key: &[u8; 32],
) -> [u8; CORE_LEN] {
    let mut core = [0u8; CORE_LEN];
    core[..4].copy_from_slice(b"DHTI");
    core[4..6].copy_from_slice(&FORMAT_VERSION.to_be_bytes());
    core[6..8].copy_from_slice(&DERIVATION_SCHEMA_VERSION.to_be_bytes());
    core[8..10].copy_from_slice(&MNEMONIC_PROFILE_ID.to_be_bytes());
    core[10..12].copy_from_slice(&ROOT_ALGORITHM_ID.to_be_bytes());
    core[12..14].copy_from_slice(&ENCRYPTION_ALGORITHM_ID.to_be_bytes());
    core[14..18].copy_from_slice(&tenant_slot.to_be_bytes());
    core[18..50].copy_from_slice(tenant_id.as_bytes());
    core[50..82].copy_from_slice(root_public_key);
    core[82..114].copy_from_slice(tenant_encryption_public_key);
    core
}

fn signature_transcript(core: &[u8; CORE_LEN]) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(SIGNATURE_DOMAIN.len() + CORE_LEN);
    transcript.extend_from_slice(SIGNATURE_DOMAIN);
    transcript.extend_from_slice(core);
    transcript
}

fn fingerprint(core: &[u8; CORE_LEN]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(core);
    let digest = hasher.finalize();
    digest[..16].try_into().unwrap()
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let field: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or("truncated DHTI v2 field")?
        .try_into()
        .map_err(|_| "truncated DHTI v2 field")?;
    Ok(u16::from_be_bytes(field))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    let field: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or("truncated DHTI v2 field")?
        .try_into()
        .map_err(|_| "truncated DHTI v2 field")?;
    Ok(u32::from_be_bytes(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector_recovery() -> (RecoveryPhrase, RecoveryPassphrase, TenantId) {
        let phrase = format!("{} art", "abandon ".repeat(23).trim_end());
        let phrase = RecoveryPhrase::parse(&phrase).unwrap();
        let passphrase = RecoveryPassphrase::new("TREZOR".to_owned());
        let tenant_id = TenantId::from_bytes(core::array::from_fn(|i| i as u8));
        (phrase, passphrase, tenant_id)
    }

    #[test]
    fn approved_golden_vector_matches_exact_dhti_signature_fingerprint_and_recovery() {
        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let expected = hex::decode(include_str!("../tests/fixtures/dhti-v2.hex").trim()).unwrap();
        let encoded = bundle.to_bytes();
        assert!(encoded.len() == BUNDLE_LEN, "DHTI v2 length mismatch");
        assert!(
            encoded.as_slice() == expected.as_slice(),
            "DHTI v2 golden vector mismatch"
        );
        assert!(hex::encode(&bundle.root_signature) == "d3f16eb149b0f7164c9e652bcb129a68502b71a19a2053c4a02298f95869278e0bd974e29364735d14c7085c9a31689d75b21a5e1b590b08b44b80d337b0b805", "signature vector mismatch");
        assert!(
            hex::encode(bundle.fingerprint) == "2353934ce7d0bd324c744bf846b369f4",
            "fingerprint vector mismatch"
        );
        let parsed = TenantRecoveryBundleV2::from_bytes(&encoded).unwrap();
        assert!(parsed == bundle, "DHTI v2 round-trip mismatch");
        assert!(
            parsed.verify_recovery(&phrase, &passphrase).is_ok(),
            "recovery vector mismatch"
        );
        let owner_encryption_public = parsed
            .with_owner_encryption_key(&phrase, &passphrase, |key| key.public_key_bytes())
            .unwrap();
        assert!(
            owner_encryption_public == *parsed.tenant_encryption_public_key(),
            "HPKE owner key does not match DHTI v2 X25519 public key"
        );

        let workload_id = WorkloadId::from_bytes(core::array::from_fn(|i| i as u8));
        let workload_authority = parsed
            .derive_workload_authority(&phrase, &passphrase, workload_id, 0)
            .unwrap();
        assert!(
            hex::encode(workload_authority.public_key())
                == "45c84c44290225be80fa28a73c01c8825e08a6e82c77cda204479e8fcaee9795",
            "workload authority public-key vector mismatch"
        );
        let replication_authority = parsed
            .derive_replication_authority(&phrase, &passphrase, workload_id, 0)
            .unwrap();
        assert!(
            hex::encode(replication_authority.public_key())
                == "2569335abbab3271001dc9d03be0e86a6d969f292f69175bf867ce64a3397610",
            "replication authority public-key vector mismatch"
        );
    }

    #[test]
    fn descriptor_recovery_rejects_wrong_passphrase_and_changed_descriptor() {
        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let wrong = RecoveryPassphrase::new("wrong".to_owned());
        assert_eq!(
            bundle.verify_recovery(&phrase, &wrong),
            Err("recovery material does not match DHTI v2 descriptor")
        );
        let mut changed = bundle.to_bytes();
        changed[18] ^= 1;
        assert!(TenantRecoveryBundleV2::from_bytes(&changed).is_err());
    }

    #[test]
    fn parser_rejects_bad_length_versions_algorithms_signature_and_fingerprint() {
        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let valid = bundle.to_bytes();
        assert!(TenantRecoveryBundleV2::from_bytes(&valid[..valid.len() - 1]).is_err());
        assert!(TenantRecoveryBundleV2::from_bytes(&[valid.as_slice(), &[0]].concat()).is_err());
        for offset in [0usize, 4, 6, 8, 10, 12, 14, 50, 82, 114, 178] {
            let mut altered = valid;
            altered[offset] ^= 1;
            assert!(TenantRecoveryBundleV2::from_bytes(&altered).is_err());
        }
        assert!(TenantRecoveryBundleV2::from_bytes(&[0u8; BUNDLE_LEN]).is_err());
    }

    #[test]
    fn slots_and_scoped_key_roles_produce_distinct_public_keys() {
        let (phrase, passphrase, tenant_id) = vector_recovery();
        let slot_zero =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let slot_one =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 1, tenant_id)
                .unwrap();
        assert_ne!(slot_zero.root_public_key(), slot_one.root_public_key());
        assert_ne!(
            slot_zero.tenant_encryption_public_key(),
            slot_one.tenant_encryption_public_key()
        );
        assert!(TenantRecoveryBundleV2::create_with_tenant_id(
            &phrase,
            &passphrase,
            0x8000_0000,
            tenant_id,
        )
        .is_err());

        let workload_id = WorkloadId::from_bytes([0x01; 32]);
        let other_id = WorkloadId::from_bytes([0x02; 32]);
        let authority = slot_zero
            .derive_workload_authority(&phrase, &passphrase, workload_id, 0)
            .unwrap();
        let same_authority = slot_zero
            .derive_workload_authority(&phrase, &passphrase, workload_id, 0)
            .unwrap();
        let next_epoch = slot_zero
            .derive_workload_authority(&phrase, &passphrase, workload_id, 1)
            .unwrap();
        let other_workload = slot_zero
            .derive_workload_authority(&phrase, &passphrase, other_id, 0)
            .unwrap();
        let replication = slot_zero
            .derive_replication_authority(&phrase, &passphrase, workload_id, 0)
            .unwrap();
        assert_eq!(authority.public_key(), same_authority.public_key());
        assert_eq!(authority.key_epoch(), 0);
        assert_ne!(authority.public_key(), next_epoch.public_key());
        assert_ne!(authority.public_key(), other_workload.public_key());
        assert_ne!(authority.public_key(), replication.public_key());
        let operation = b"replica handoff";
        let authority_signature = authority.sign_authorization(operation);
        WorkloadAuthoritySigner::verify_authorization(
            &workload_id,
            0,
            &authority.public_key(),
            operation,
            &authority_signature,
        )
        .unwrap();
        assert!(WorkloadAuthoritySigner::verify_authorization(
            &other_id,
            0,
            &authority.public_key(),
            operation,
            &authority_signature,
        )
        .is_err());
        assert!(WorkloadAuthoritySigner::verify_authorization(
            &workload_id,
            1,
            &authority.public_key(),
            operation,
            &authority_signature,
        )
        .is_err());
        let replication_signature = replication.sign_authorization(operation);
        ReplicationAuthorizationSigner::verify_authorization(
            &workload_id,
            0,
            &replication.public_key(),
            operation,
            &replication_signature,
        )
        .unwrap();
        assert!(ReplicationAuthorizationSigner::verify_authorization(
            &workload_id,
            1,
            &replication.public_key(),
            operation,
            &replication_signature,
        )
        .is_err());
        assert!(slot_zero
            .derive_workload_authority(&phrase, &passphrase, workload_id, 0x8000_0000,)
            .is_err());
    }

    #[test]
    fn root_authorizes_random_device_key_without_exposing_root_private_key() {
        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let device = SigningKey::generate(&mut rand_crypto::rng());
        let authorization = bundle
            .authorize_device(&phrase, &passphrase, device.verifying_key().to_bytes())
            .unwrap();
        authorization
            .verify_with_root_public_key(bundle.root_public_key())
            .unwrap();
        assert_eq!(
            authorization.device_signing_public_key(),
            &device.verifying_key().to_bytes()
        );
    }

    #[test]
    fn recovered_tenant_key_opens_serialized_owner_workload_envelope() {
        use crate::privacy_profile::PrivacyProfile;
        use crate::workload_envelope::OwnerWrappedWorkloadKey;
        use crate::workload_keys::WorkloadKeyMaterial;

        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let workload_id = WorkloadId::from_bytes([0x4d; 32]);
        let workload_key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let manifest_hash = [0x84; 32];
        let envelope = OwnerWrappedWorkloadKey::seal(
            &workload_key,
            bundle.tenant_encryption_public_key(),
            PrivacyProfile::Standard,
            manifest_hash,
        )
        .unwrap();
        let encoded = envelope.to_bytes();
        let decoded = OwnerWrappedWorkloadKey::from_bytes(&encoded).unwrap();

        let opened = bundle
            .with_owner_encryption_key(&phrase, &passphrase, |owner_key| {
                decoded.open(
                    owner_key,
                    workload_id,
                    workload_key.key_epoch(),
                    PrivacyProfile::Standard,
                    manifest_hash,
                )
            })
            .unwrap()
            .unwrap();

        assert_eq!(opened.as_bytes(), workload_key.as_bytes());
    }

    #[test]
    fn invalid_recovery_or_envelope_context_never_opens_owner_workload_key() {
        use crate::privacy_profile::PrivacyProfile;
        use crate::workload_envelope::OwnerWrappedWorkloadKey;
        use crate::workload_keys::WorkloadKeyMaterial;
        use std::cell::Cell;

        let (phrase, passphrase, tenant_id) = vector_recovery();
        let bundle =
            TenantRecoveryBundleV2::create_with_tenant_id(&phrase, &passphrase, 0, tenant_id)
                .unwrap();
        let workload_id = WorkloadId::from_bytes([0x5e; 32]);
        let workload_key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let manifest_hash = [0x95; 32];
        let envelope = OwnerWrappedWorkloadKey::seal(
            &workload_key,
            bundle.tenant_encryption_public_key(),
            PrivacyProfile::Confidential,
            manifest_hash,
        )
        .unwrap();
        let wrong_passphrase = RecoveryPassphrase::new("wrong".to_owned());
        let callback_called = Cell::new(false);
        let wrong_recovery = bundle
            .with_owner_encryption_key(&phrase, &wrong_passphrase, |_| callback_called.set(true));
        assert!(wrong_recovery.is_err());
        assert!(!callback_called.get());

        let wrong_context = bundle
            .with_owner_encryption_key(&phrase, &passphrase, |owner_key| {
                envelope.open(
                    owner_key,
                    workload_id,
                    workload_key.key_epoch(),
                    PrivacyProfile::Standard,
                    manifest_hash,
                )
            })
            .unwrap();
        assert!(wrong_context.is_err());
    }
}

#[cfg(test)]
#[test]
fn recovered_workload_authority_signs_only_its_demo_scope() {
    use crate::demo_payload_auth::{Operation, PendingRequest, Scope};
    use libp2p::{identity::Keypair, PeerId};
    let phrase = RecoveryPhrase::generate().unwrap();
    let passphrase = RecoveryPassphrase::empty();
    let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
    let workload_id = WorkloadId::from_bytes([7; 32]);
    let authority = owner
        .derive_workload_authority(&phrase, &passphrase, workload_id, 1)
        .unwrap();
    let scope = Scope {
        operation: Operation::Fetch,
        workload_id: [7; 32],
        key_epoch: 1,
        record_hash: [8; 32],
        record_len: 216,
        client: PeerId::from(Keypair::generate_ed25519().public()),
        host: PeerId::from(Keypair::generate_ed25519().public()),
        challenge: [0; 32],
    };
    let mut pending = PendingRequest::issue(scope, &authority.public_key()).unwrap();
    let scope = pending.scope().clone();
    assert!(authority
        .sign_demo_payload(&Scope {
            key_epoch: 2,
            ..scope.clone()
        })
        .is_err());
    assert!(authority
        .sign_demo_payload(&Scope {
            workload_id: [9; 32],
            ..scope.clone()
        })
        .is_err());
    let wrong_domain = authority
        .sign_authorization(&scope.transcript().unwrap())
        .to_bytes();
    assert!(pending
        .authorize(&scope.client, &scope.host, &scope, &wrong_domain)
        .is_err());
    let signature = authority.sign_demo_payload(&scope).unwrap().to_bytes();
    assert!(pending
        .authorize(&scope.client, &scope.host, &scope, &signature)
        .is_ok());
}

#[cfg(test)]
#[test]
fn recovered_replication_signer_issues_only_its_grant_scope() {
    use crate::replica_grant::Permission;
    use crate::replica_membership::{Context, Member, VerifiedMembership};
    use libp2p::identity::Keypair;
    let phrase = RecoveryPhrase::generate().unwrap();
    let passphrase = RecoveryPassphrase::empty();
    let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
    let workload = WorkloadId::from_bytes([7; 32]);
    let signer = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 3)
        .unwrap();
    let context = Context {
        workload: [7; 32],
        key_epoch: 1,
        replica_epoch: 3,
    };
    let peer = Keypair::generate_ed25519().public().to_peer_id();
    let members = [Member {
        peer,
        store: true,
        catch_up: false,
    }];
    assert!(signer
        .issue_replica_membership(
            &Context {
                workload: [9; 32],
                ..context
            },
            &members
        )
        .is_err());
    assert!(signer
        .issue_replica_membership(
            &Context {
                replica_epoch: 4,
                ..context
            },
            &members
        )
        .is_err());
    let bytes = signer.issue_replica_membership(&context, &members).unwrap();
    let hash = *blake3::hash(&bytes).as_bytes();
    let roster = VerifiedMembership::verify(&bytes, context, &hash, &signer.public_key()).unwrap();
    let grant = signer
        .issue_replica_grant(&roster, &peer, Permission::Store, 100, 200)
        .unwrap();
    roster
        .verify_grant(&grant, &peer, Permission::Store, 150)
        .unwrap();
    assert!(signer
        .issue_replica_grant(&roster, &peer, Permission::CatchUp, 100, 200)
        .is_err());
    let outsider = Keypair::generate_ed25519().public().to_peer_id();
    assert!(signer
        .issue_replica_grant(&roster, &outsider, Permission::Store, 100, 200)
        .is_err());
    let next = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 4)
        .unwrap();
    assert!(next
        .issue_replica_grant(&roster, &peer, Permission::Store, 100, 200)
        .is_err());
    let authority = owner
        .derive_workload_authority(&phrase, &passphrase, workload, 1)
        .unwrap();
    assert!(VerifiedMembership::verify(&bytes, context, &hash, &authority.public_key()).is_err());
    let other_owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 1).unwrap();
    let other = other_owner
        .derive_replication_authority(&phrase, &passphrase, workload, 3)
        .unwrap();
    assert!(other
        .issue_replica_grant(&roster, &peer, Permission::Store, 100, 200)
        .is_err());
}

#[cfg(test)]
#[test]
fn recovered_replication_signers_prepare_exact_successor() {
    use crate::replica_membership::{Context, Member, VerifiedMembership};
    use libp2p::identity::Keypair;
    let phrase = RecoveryPhrase::generate().unwrap();
    let passphrase = RecoveryPassphrase::empty();
    let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
    let workload = WorkloadId::from_bytes([7; 32]);
    let a = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 1)
        .unwrap();
    let b = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 2)
        .unwrap();
    let members = [Member {
        peer: Keypair::generate_ed25519().public().to_peer_id(),
        store: true,
        catch_up: true,
    }];
    let context = Context {
        workload: [7; 32],
        key_epoch: 1,
        replica_epoch: 1,
    };
    let successor = Context {
        replica_epoch: 2,
        ..context
    };
    let old_bytes = a.issue_replica_membership(&context, &members).unwrap();
    let new_bytes = b.issue_replica_membership(&successor, &members).unwrap();
    let old = VerifiedMembership::verify(
        &old_bytes,
        context,
        blake3::hash(&old_bytes).as_bytes(),
        &a.public_key(),
    )
    .unwrap();
    let next = VerifiedMembership::verify(
        &new_bytes,
        successor,
        blake3::hash(&new_bytes).as_bytes(),
        &b.public_key(),
    )
    .unwrap();
    let package = a
        .prepare_replica_transition(&old, &next, &new_bytes, &b)
        .unwrap();
    assert_eq!(
        crate::replica_transition::verify(&old, &package)
            .unwrap()
            .hash(),
        next.hash()
    );
    assert!(a
        .prepare_replica_transition(&old, &next, &new_bytes, &a)
        .is_err());
    assert!(b
        .prepare_replica_transition(&old, &next, &new_bytes, &b)
        .is_err());
}

#[cfg(test)]
#[test]
fn recovered_replication_signer_authorizes_exact_payload_transfer() {
    use crate::replica_grant::Permission;
    use crate::replica_membership::{Context, Member, VerifiedMembership};
    use crate::replica_operation::{self, Head, Policy, Transfer};
    use libp2p::identity::Keypair;
    let phrase = RecoveryPhrase::generate().unwrap();
    let passphrase = RecoveryPassphrase::empty();
    let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
    let workload = WorkloadId::from_bytes([7; 32]);
    let signer = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 1)
        .unwrap();
    let wrong = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 2)
        .unwrap();
    let receiver = Keypair::generate_ed25519().public().to_peer_id();
    let sender = Keypair::generate_ed25519().public().to_peer_id();
    let context = Context {
        workload: [7; 32],
        key_epoch: 1,
        replica_epoch: 1,
    };
    let bytes = signer
        .issue_replica_membership(
            &context,
            &[Member {
                peer: receiver,
                store: true,
                catch_up: false,
            }],
        )
        .unwrap();
    let membership = VerifiedMembership::verify(
        &bytes,
        context,
        blake3::hash(&bytes).as_bytes(),
        &signer.public_key(),
    )
    .unwrap();
    let grant = signer
        .issue_replica_grant(&membership, &receiver, Permission::Store, 100, 200)
        .unwrap();
    let head = Head::initial(
        &membership,
        receiver,
        Policy {
            profile: 0,
            manifest: [2; 32],
            envelope: [3; 32],
        },
    )
    .unwrap();
    let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16];
    record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
    record[6..38].fill(7);
    record[38..46].copy_from_slice(&1u64.to_be_bytes());
    record[47..79].fill(2);
    record[79] = 1;
    record[88..120].fill(4);
    record[120..152].fill(3);
    let input = Transfer {
        sender: &sender,
        permission: Permission::Store,
        grant: &grant,
        record: &record,
    };
    let operation = signer
        .issue_replica_operation(&head, &membership, &input, 110, 150)
        .unwrap();
    assert_eq!(
        replica_operation::verify(&head, &membership, &input, &receiver, 120, &operation)
            .unwrap()
            .sequence(),
        1
    );
    assert!(wrong
        .issue_replica_operation(&head, &membership, &input, 110, 150)
        .is_err());
}

#[cfg(test)]
#[test]
fn recovered_replication_signer_proves_read_scope_without_upload_key_or_dek_release() {
    use crate::{
        replica_fetch_auth::{Pending, Scope},
        replica_grant::Permission,
        replica_lab::Ticket,
        replica_membership::{Context, Member},
        replica_operation::Policy,
        replica_session::Approval,
    };
    use libp2p::identity::Keypair;
    let phrase = RecoveryPhrase::generate().unwrap();
    let passphrase = RecoveryPassphrase::empty();
    let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
    let workload = WorkloadId::from_bytes([7; 32]);
    let signer = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 1)
        .unwrap();
    let wrong = owner
        .derive_replication_authority(&phrase, &passphrase, workload, 2)
        .unwrap();
    let wrong_workload = owner
        .derive_replication_authority(&phrase, &passphrase, WorkloadId::from_bytes([8; 32]), 1)
        .unwrap();
    let host = Keypair::generate_ed25519().public().to_peer_id();
    let client = Keypair::generate_ed25519().public().to_peer_id();
    let context = Context {
        workload: [7; 32],
        key_epoch: 1,
        replica_epoch: 1,
    };
    let roster = signer
        .issue_replica_membership(
            &context,
            &[Member {
                peer: host,
                store: true,
                catch_up: false,
            }],
        )
        .unwrap();
    let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16];
    record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
    record[6..38].fill(7);
    record[38..46].copy_from_slice(&1u64.to_be_bytes());
    record[47..79].fill(2);
    record[79] = 1;
    record[88..120].fill(4);
    record[120..152].fill(3);
    let ticket = Ticket {
        context,
        policy: Policy {
            profile: 0,
            manifest: [2; 32],
            envelope: [3; 32],
        },
        authority: signer.public_key(),
        membership_hash: *blake3::hash(&roster).as_bytes(),
        roster,
        approval: Approval {
            sender: Keypair::generate_ed25519().public().to_peer_id(),
            receiver: host,
            permission: Permission::Store,
            operation_hash: [8; 32],
            grant_hash: [9; 32],
            record_hash: *blake3::hash(&record).as_bytes(),
            record_len: record.len() as u32,
            sequence: 1,
        },
    };
    let scope = Scope::from_ticket(
        &ticket,
        blake3::hash(ticket.text().as_bytes()).as_bytes(),
        client,
    )
    .unwrap();
    let pending = Pending::issue(scope.clone(), &client, &host).unwrap();
    assert!(wrong
        .sign_replica_fetch(&scope, pending.challenge())
        .is_err());
    assert!(wrong_workload
        .sign_replica_fetch(&scope, pending.challenge())
        .is_err());
    let proof = signer
        .sign_replica_fetch(&scope, pending.challenge())
        .unwrap();
    pending
        .authorize(&client, &host, &proof)
        .unwrap()
        .check(&record)
        .unwrap();
}
