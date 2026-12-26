//! Owner-only HPKE envelope for a workload data-encryption key.
//!
//! This additive format does not change `SealedWorkload` or release keys to
//! hosts. Persistent owner-key storage and execution-key delivery are separate
//! stages.

use crate::privacy_profile::PrivacyProfile;
use crate::tenant_identity::WorkloadId;
use crate::workload_keys::WorkloadKeyMaterial;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable,
    Kem as KemTrait, OpModeR, OpModeS, Serializable,
};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

type EnvelopeKem = X25519HkdfSha256;
type EnvelopeKdf = HkdfSha256;
type EnvelopeAead = ChaCha20Poly1305;

const ENVELOPE_MAGIC: &[u8; 4] = b"DHWE";
const ENVELOPE_VERSION: u16 = 1;
const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;
const AEAD_ID: u16 = 0x0003;
const ENVELOPE_INFO: &[u8] = b"decentralhost:owner-workload-dek-hpke:v1\0";
const DEK_LEN: usize = 32;
const ENCAPSULATED_KEY_LEN: usize = 32;
const HPKE_TAG_LEN: usize = 16;
const CIPHERTEXT_LEN: usize = DEK_LEN + HPKE_TAG_LEN;
pub(crate) const ENCODED_LEN: usize =
    4 + 2 + 2 + 2 + 2 + 32 + 8 + 1 + 32 + ENCAPSULATED_KEY_LEN + CIPHERTEXT_LEN;

/// Owner-side X25519 keypair for HPKE recipient operations. The private key
/// cannot be serialized or sent to a host. Protected persistence is pending.
pub struct OwnerEncryptionKey {
    private_key: <EnvelopeKem as KemTrait>::PrivateKey,
    public_key: <EnvelopeKem as KemTrait>::PublicKey,
}

impl OwnerEncryptionKey {
    pub(crate) fn from_private_bytes(bytes: &[u8; 32]) -> Result<Self, &'static str> {
        let private_key = <<EnvelopeKem as KemTrait>::PrivateKey>::from_bytes(bytes)
            .map_err(|_| "invalid owner X25519 private key")?;
        let public_key = EnvelopeKem::sk_to_pk(&private_key);
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn generate() -> Result<Self, &'static str> {
        let mut input_key_material = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut input_key_material[..])
            .map_err(|_| "owner encryption key generation failed")?;
        let (private_key, public_key) = EnvelopeKem::derive_keypair(&input_key_material[..]);
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("X25519 public key has a fixed 32-byte encoding")
    }
}

/// Fixed-suite owner envelope. Its canonical binary representation has an
/// exact length and binds workload ID, key epoch, profile, and manifest hash
/// as authenticated associated data.
pub struct OwnerWrappedWorkloadKey {
    workload_id: WorkloadId,
    key_epoch: u64,
    privacy_profile: PrivacyProfile,
    manifest_hash: [u8; 32],
    encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
    ciphertext: [u8; CIPHERTEXT_LEN],
}

impl OwnerWrappedWorkloadKey {
    /// Public context only; callers must authenticate the signed envelope
    /// before treating these fields as an owner-approved context.
    pub(crate) fn context(&self) -> (WorkloadId, u64, PrivacyProfile, [u8; 32]) {
        (
            self.workload_id,
            self.key_epoch,
            self.privacy_profile,
            self.manifest_hash,
        )
    }

    pub fn seal(
        key: &WorkloadKeyMaterial,
        owner_public_key: &[u8; 32],
        privacy_profile: PrivacyProfile,
        manifest_hash: [u8; 32],
    ) -> Result<Self, &'static str> {
        let owner_public_key = <<EnvelopeKem as KemTrait>::PublicKey>::from_bytes(owner_public_key)
            .map_err(|_| "invalid owner HPKE public key")?;
        let (encapsulated_key, mut sender) =
            hpke::setup_sender::<EnvelopeAead, EnvelopeKdf, EnvelopeKem>(
                &OpModeS::Base,
                &owner_public_key,
                ENVELOPE_INFO,
            )
            .map_err(|_| "HPKE encapsulation failed")?;
        let aad = envelope_aad(
            &key.workload_id(),
            key.key_epoch(),
            privacy_profile,
            &manifest_hash,
        );
        let ciphertext = sender
            .seal(key.as_bytes(), &aad)
            .map_err(|_| "workload DEK sealing failed")?;
        let encapsulated_key: [u8; ENCAPSULATED_KEY_LEN] = encapsulated_key
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| "unexpected HPKE encapsulated key length")?;
        let ciphertext: [u8; CIPHERTEXT_LEN] = ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| "unexpected HPKE ciphertext length")?;

        Ok(Self {
            workload_id: key.workload_id(),
            key_epoch: key.key_epoch(),
            privacy_profile,
            manifest_hash,
            encapsulated_key,
            ciphertext,
        })
    }

    pub fn open(
        &self,
        owner_key: &OwnerEncryptionKey,
        expected_workload_id: WorkloadId,
        expected_key_epoch: u64,
        expected_privacy_profile: PrivacyProfile,
        expected_manifest_hash: [u8; 32],
    ) -> Result<WorkloadKeyMaterial, &'static str> {
        if self.workload_id != expected_workload_id
            || self.key_epoch != expected_key_epoch
            || self.privacy_profile != expected_privacy_profile
            || self.manifest_hash != expected_manifest_hash
        {
            return Err("workload key envelope context mismatch");
        }
        if self.key_epoch == 0 {
            return Err("workload key epoch must be nonzero");
        }
        let encapsulated_key =
            <<EnvelopeKem as KemTrait>::EncappedKey>::from_bytes(&self.encapsulated_key)
                .map_err(|_| "invalid HPKE encapsulated key")?;
        let mut receiver = hpke::setup_receiver::<EnvelopeAead, EnvelopeKdf, EnvelopeKem>(
            &OpModeR::Base,
            &owner_key.private_key,
            &encapsulated_key,
            ENVELOPE_INFO,
        )
        .map_err(|_| "HPKE decapsulation failed")?;
        let aad = envelope_aad(
            &self.workload_id,
            self.key_epoch,
            self.privacy_profile,
            &self.manifest_hash,
        );
        let mut plaintext = Zeroizing::new(
            receiver
                .open(&self.ciphertext, &aad)
                .map_err(|_| "workload DEK envelope authentication failed")?,
        );
        let dek: [u8; DEK_LEN] = match plaintext.as_slice().try_into() {
            Ok(dek) => dek,
            Err(_) => return Err("invalid workload DEK length"),
        };
        plaintext.zeroize();
        WorkloadKeyMaterial::from_bytes(self.workload_id, self.key_epoch, dek)
    }

    /// Encode the envelope in a fixed-width, versioned binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(ENCODED_LEN);
        encoded.extend_from_slice(ENVELOPE_MAGIC);
        encoded.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
        encoded.extend_from_slice(&KEM_ID.to_be_bytes());
        encoded.extend_from_slice(&KDF_ID.to_be_bytes());
        encoded.extend_from_slice(&AEAD_ID.to_be_bytes());
        encoded.extend_from_slice(self.workload_id.as_bytes());
        encoded.extend_from_slice(&self.key_epoch.to_be_bytes());
        encoded.push(privacy_profile_id(self.privacy_profile));
        encoded.extend_from_slice(&self.manifest_hash);
        encoded.extend_from_slice(&self.encapsulated_key);
        encoded.extend_from_slice(&self.ciphertext);
        encoded
    }

    /// Decode exactly one supported envelope. Rejects trailing bytes,
    /// unknown suites, unsupported versions, and zero epochs.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self, &'static str> {
        if encoded.len() != ENCODED_LEN {
            return Err("invalid workload key envelope length");
        }
        if &encoded[..4] != ENVELOPE_MAGIC {
            return Err("invalid workload key envelope magic");
        }
        if read_u16(encoded, 4)? != ENVELOPE_VERSION {
            return Err("unsupported workload key envelope version");
        }
        if read_u16(encoded, 6)? != KEM_ID
            || read_u16(encoded, 8)? != KDF_ID
            || read_u16(encoded, 10)? != AEAD_ID
        {
            return Err("unsupported workload key envelope suite");
        }

        let workload_id = WorkloadId::from_bytes(encoded[12..44].try_into().unwrap());
        let key_epoch = u64::from_be_bytes(encoded[44..52].try_into().unwrap());
        if key_epoch == 0 {
            return Err("workload key epoch must be nonzero");
        }
        let privacy_profile = privacy_profile_from_id(encoded[52])?;
        let manifest_hash = encoded[53..85].try_into().unwrap();
        let encapsulated_key = encoded[85..117].try_into().unwrap();
        let ciphertext = encoded[117..165].try_into().unwrap();
        Ok(Self {
            workload_id,
            key_epoch,
            privacy_profile,
            manifest_hash,
            encapsulated_key,
            ciphertext,
        })
    }
}

fn envelope_aad(
    workload_id: &WorkloadId,
    key_epoch: u64,
    privacy_profile: PrivacyProfile,
    manifest_hash: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 2 + 6 + 32 + 8 + 1 + 32);
    aad.extend_from_slice(ENVELOPE_MAGIC);
    aad.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    aad.extend_from_slice(&KEM_ID.to_be_bytes());
    aad.extend_from_slice(&KDF_ID.to_be_bytes());
    aad.extend_from_slice(&AEAD_ID.to_be_bytes());
    aad.extend_from_slice(workload_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.push(privacy_profile_id(privacy_profile));
    aad.extend_from_slice(manifest_hash);
    aad
}

fn privacy_profile_id(profile: PrivacyProfile) -> u8 {
    match profile {
        PrivacyProfile::Standard => 0,
        PrivacyProfile::Preferred => 1,
        PrivacyProfile::Confidential => 2,
    }
}

fn privacy_profile_from_id(value: u8) -> Result<PrivacyProfile, &'static str> {
    match value {
        0 => Ok(PrivacyProfile::Standard),
        1 => Ok(PrivacyProfile::Preferred),
        2 => Ok(PrivacyProfile::Confidential),
        _ => Err("invalid workload privacy profile"),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let field: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or("truncated workload key envelope")?
        .try_into()
        .map_err(|_| "truncated workload key envelope")?;
    Ok(u16::from_be_bytes(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_envelope_round_trips_through_the_fixed_binary_format() {
        let owner = OwnerEncryptionKey::generate().unwrap();
        let workload = crate::tenant_identity::WorkloadIdentity::generate().unwrap();
        let workload_id = workload.workload_id();
        let key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let manifest_hash = [0xA7; 32];
        let envelope = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            PrivacyProfile::Confidential,
            manifest_hash,
        )
        .unwrap();

        let encoded = envelope.to_bytes();
        assert_eq!(encoded.len(), ENCODED_LEN);
        let decoded = OwnerWrappedWorkloadKey::from_bytes(&encoded).unwrap();
        let opened = decoded
            .open(
                &owner,
                workload_id,
                key.key_epoch(),
                PrivacyProfile::Confidential,
                manifest_hash,
            )
            .unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }

    #[test]
    fn envelope_cannot_be_opened_with_another_owner_key() {
        let owner = OwnerEncryptionKey::generate().unwrap();
        let other_owner = OwnerEncryptionKey::generate().unwrap();
        let workload_id = crate::tenant_identity::WorkloadIdentity::generate()
            .unwrap()
            .workload_id();
        let key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let envelope = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            PrivacyProfile::Standard,
            [0x31; 32],
        )
        .unwrap();

        assert!(envelope
            .open(
                &other_owner,
                workload_id,
                key.key_epoch(),
                PrivacyProfile::Standard,
                [0x31; 32],
            )
            .is_err());
    }

    #[test]
    fn envelope_context_and_ciphertext_tampering_are_rejected() {
        let owner = OwnerEncryptionKey::generate().unwrap();
        let workload_id = crate::tenant_identity::WorkloadIdentity::generate()
            .unwrap()
            .workload_id();
        let key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let manifest_hash = [0x62; 32];
        let envelope = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            PrivacyProfile::Preferred,
            manifest_hash,
        )
        .unwrap();

        assert!(envelope
            .open(
                &owner,
                crate::tenant_identity::WorkloadIdentity::generate()
                    .unwrap()
                    .workload_id(),
                key.key_epoch(),
                PrivacyProfile::Preferred,
                manifest_hash,
            )
            .is_err());
        assert!(envelope
            .open(
                &owner,
                workload_id,
                key.key_epoch() + 1,
                PrivacyProfile::Preferred,
                manifest_hash,
            )
            .is_err());
        assert!(envelope
            .open(
                &owner,
                workload_id,
                key.key_epoch(),
                PrivacyProfile::Standard,
                manifest_hash,
            )
            .is_err());
        assert!(envelope
            .open(
                &owner,
                workload_id,
                key.key_epoch(),
                PrivacyProfile::Preferred,
                [0x63; 32],
            )
            .is_err());

        let mut corrupted = envelope.to_bytes();
        corrupted[164] ^= 1;
        let corrupted = OwnerWrappedWorkloadKey::from_bytes(&corrupted).unwrap();
        assert!(corrupted
            .open(
                &owner,
                workload_id,
                key.key_epoch(),
                PrivacyProfile::Preferred,
                manifest_hash,
            )
            .is_err());
    }

    #[test]
    fn decoder_rejects_bad_versions_suites_profiles_and_lengths() {
        let owner = OwnerEncryptionKey::generate().unwrap();
        let workload_id = crate::tenant_identity::WorkloadIdentity::generate()
            .unwrap()
            .workload_id();
        let key = WorkloadKeyMaterial::generate(workload_id).unwrap();
        let envelope = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            PrivacyProfile::Standard,
            [0x42; 32],
        )
        .unwrap();
        let encoded = envelope.to_bytes();

        let mut invalid = encoded.clone();
        invalid[5] = 2;
        assert!(OwnerWrappedWorkloadKey::from_bytes(&invalid).is_err());
        let mut invalid = encoded.clone();
        invalid[7] ^= 1;
        assert!(OwnerWrappedWorkloadKey::from_bytes(&invalid).is_err());
        let mut invalid = encoded.clone();
        invalid[52] = 255;
        assert!(OwnerWrappedWorkloadKey::from_bytes(&invalid).is_err());
        assert!(OwnerWrappedWorkloadKey::from_bytes(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(OwnerWrappedWorkloadKey::from_bytes(&trailing).is_err());
    }
}
