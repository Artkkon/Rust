//! Owner-local authenticated wrapper for the existing DHWE HPKE envelope.
//! The verification key is derived from trusted recovery context, never
//! supplied by the file. This is not a network authorization or rollback log.

use crate::tenant_identity_recovery::WorkloadAuthoritySigner;
use crate::workload_envelope::{OwnerWrappedWorkloadKey, ENCODED_LEN};
use ed25519_dalek::Signature;

const HEADER: &[u8; 6] = b"DHWS\x00\x01";
const SIGNED_LEN: usize = HEADER.len() + ENCODED_LEN;
pub(crate) const FILE_LEN: usize = SIGNED_LEN + 64;

pub(crate) struct SignedOwnerEnvelope {
    envelope: OwnerWrappedWorkloadKey,
    signature: Signature,
}

impl SignedOwnerEnvelope {
    pub(crate) fn sign(
        envelope: OwnerWrappedWorkloadKey,
        authority: &WorkloadAuthoritySigner,
    ) -> Self {
        let signature = authority.sign_owner_envelope(&signed_bytes(&envelope));
        Self {
            envelope,
            signature,
        }
    }

    /// The caller must derive the authority from the pinned descriptor,
    /// recovery material, expected workload ID and expected epoch.
    pub(crate) fn verify(
        &self,
        authority: &WorkloadAuthoritySigner,
    ) -> Result<&OwnerWrappedWorkloadKey, &'static str> {
        authority.verify_owner_envelope(&signed_bytes(&self.envelope), &self.signature)?;
        Ok(&self.envelope)
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = signed_bytes(&self.envelope);
        bytes.extend_from_slice(&self.signature.to_bytes());
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != FILE_LEN {
            return Err(
                "invalid signed owner envelope length; unsigned envelopes are not accepted",
            );
        }
        if &bytes[..HEADER.len()] != HEADER {
            return Err("unsupported signed owner envelope format");
        }
        let envelope = OwnerWrappedWorkloadKey::from_bytes(&bytes[HEADER.len()..SIGNED_LEN])?;
        let signature = Signature::from_bytes(
            bytes[SIGNED_LEN..]
                .try_into()
                .map_err(|_| "invalid owner envelope signature length")?,
        );
        // Structural parsing is not authentication; verify() is mandatory.
        Ok(Self {
            envelope,
            signature,
        })
    }
}

/// BLAKE3 over the exact fixed-width signed record (including its signature).
/// This public digest identifies a file; it is not a signature or proof of
/// freshness. The expected digest must come from an independent trust anchor.
pub(crate) fn record_hash(bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    if bytes.len() != FILE_LEN {
        return Err("invalid signed owner envelope length");
    }
    Ok(*blake3::hash(bytes).as_bytes())
}

pub(crate) fn verify_record_hash(bytes: &[u8], expected: &[u8; 32]) -> Result<(), &'static str> {
    if &record_hash(bytes)? != expected {
        return Err("signed owner envelope does not match the trusted hash");
    }
    Ok(())
}

fn signed_bytes(envelope: &OwnerWrappedWorkloadKey) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SIGNED_LEN);
    bytes.extend_from_slice(HEADER);
    bytes.extend_from_slice(&envelope.to_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy_profile::PrivacyProfile;
    use crate::tenant_identity::WorkloadId;
    use crate::tenant_identity_recovery::TenantRecoveryBundleV2;
    use crate::tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};
    use crate::workload_keys::WorkloadKeyMaterial;

    #[test]
    fn rejects_valid_hpke_replacement_and_cross_scope_signatures() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        let id = WorkloadId::from_bytes([7; 32]);
        let authority = owner
            .derive_workload_authority(&phrase, &passphrase, id, 1)
            .unwrap();
        let key = WorkloadKeyMaterial::generate(id).unwrap();
        let wrapped = OwnerWrappedWorkloadKey::seal(
            &key,
            owner.tenant_encryption_public_key(),
            PrivacyProfile::Standard,
            [8; 32],
        )
        .unwrap();
        let signed = SignedOwnerEnvelope::sign(wrapped, &authority);
        let encoded = signed.to_bytes();
        assert_eq!(encoded.len(), FILE_LEN);
        let parsed = SignedOwnerEnvelope::from_bytes(&encoded).unwrap();
        assert!(parsed.verify(&authority).is_ok());

        // Anyone knowing the owner's encryption public key can create a
        // valid HPKE envelope, but cannot authenticate it as the owner.
        let attacker_key = WorkloadKeyMaterial::generate(id).unwrap();
        let replacement = OwnerWrappedWorkloadKey::seal(
            &attacker_key,
            owner.tenant_encryption_public_key(),
            PrivacyProfile::Standard,
            [8; 32],
        )
        .unwrap();
        let mut forged = encoded.clone();
        forged[HEADER.len()..SIGNED_LEN].copy_from_slice(&replacement.to_bytes());
        let forged = SignedOwnerEnvelope::from_bytes(&forged).unwrap();
        assert!(forged.verify(&authority).is_err());
        assert!(SignedOwnerEnvelope::from_bytes(&replacement.to_bytes()).is_err());

        for (other_id, epoch) in [(WorkloadId::from_bytes([9; 32]), 1), (id, 2)] {
            let other = owner
                .derive_workload_authority(&phrase, &passphrase, other_id, epoch)
                .unwrap();
            assert!(parsed.verify(&other).is_err());
        }
        let other_phrase = RecoveryPhrase::generate().unwrap();
        let other_owner = TenantRecoveryBundleV2::create(&other_phrase, &passphrase, 0).unwrap();
        let other = other_owner
            .derive_workload_authority(&other_phrase, &passphrase, id, 1)
            .unwrap();
        assert!(parsed.verify(&other).is_err());

        // An RPC-domain signature cannot be replayed as a vault signature.
        let rpc_signature = authority.sign_authorization(&encoded[..SIGNED_LEN]);
        let mut wrong_domain = encoded.clone();
        wrong_domain[SIGNED_LEN..].copy_from_slice(&rpc_signature.to_bytes());
        assert!(SignedOwnerEnvelope::from_bytes(&wrong_domain)
            .unwrap()
            .verify(&authority)
            .is_err());
        assert!(WorkloadAuthoritySigner::verify_authorization(
            &id,
            1,
            &authority.public_key(),
            &encoded[..SIGNED_LEN],
            &signed.signature,
        )
        .is_err());
    }

    #[test]
    fn rejects_unknown_format_truncation_and_trailing_bytes() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        let id = WorkloadId::from_bytes([7; 32]);
        let key = WorkloadKeyMaterial::generate(id).unwrap();
        let authority = owner
            .derive_workload_authority(&phrase, &passphrase, id, 1)
            .unwrap();
        let wrapped = OwnerWrappedWorkloadKey::seal(
            &key,
            owner.tenant_encryption_public_key(),
            PrivacyProfile::Standard,
            [8; 32],
        )
        .unwrap();
        let mut bytes = SignedOwnerEnvelope::sign(wrapped, &authority).to_bytes();
        assert!(SignedOwnerEnvelope::from_bytes(&bytes[..FILE_LEN - 1]).is_err());
        bytes.push(0);
        assert!(SignedOwnerEnvelope::from_bytes(&bytes).is_err());
        bytes.pop();
        bytes[5] = 2;
        assert!(SignedOwnerEnvelope::from_bytes(&bytes).is_err());
    }
}
