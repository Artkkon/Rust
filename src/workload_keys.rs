//! Owner-side workload encryption key material.
//!
//! Keys are intentionally not serializable or printable. Secure persistence,
//! owner wrapping, and delivery to an execution boundary are separate stages.

use crate::tenant_identity::WorkloadId;
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A random DEK scoped to one workload and monotonically versioned key epoch.
/// The DEK is zeroized when this value is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WorkloadKeyMaterial {
    #[zeroize(skip)]
    workload_id: WorkloadId,
    #[zeroize(skip)]
    key_epoch: u64,
    dek: [u8; 32],
}

impl WorkloadKeyMaterial {
    /// Create the initial random data-encryption key for a workload.
    pub fn generate(workload_id: WorkloadId) -> Result<Self, &'static str> {
        Self::generate_at_epoch(workload_id, 1)
    }

    /// Replace this in-memory key with the next independent key and return
    /// the previous key material for re-encryption. This is not a durable or
    /// atomic storage transaction; callers must retain the old key until all
    /// ciphertext and replica updates for the new epoch are committed.
    pub fn rotate(&mut self) -> Result<Self, &'static str> {
        let mut rng = OsRng;
        self.rotate_with_rng(&mut rng)
    }

    fn rotate_with_rng(
        &mut self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, &'static str> {
        let next_epoch = self
            .key_epoch
            .checked_add(1)
            .ok_or("workload key epoch exhausted")?;
        let previous_epoch = self.key_epoch;
        let next_dek = generate_dek(rng)?;
        let previous_dek = std::mem::replace(&mut self.dek, next_dek);
        self.key_epoch = next_epoch;
        Ok(Self {
            workload_id: self.workload_id,
            key_epoch: previous_epoch,
            dek: previous_dek,
        })
    }

    pub fn workload_id(&self) -> WorkloadId {
        self.workload_id
    }

    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Access the DEK only for the in-process cryptographic operation that
    /// needs it. Never serialize, log, or send this byte array to a storage
    /// replica.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.dek
    }

    pub(crate) fn from_bytes(
        workload_id: WorkloadId,
        key_epoch: u64,
        mut dek: [u8; 32],
    ) -> Result<Self, &'static str> {
        if key_epoch == 0 {
            dek.zeroize();
            return Err("workload key epoch must be nonzero");
        }
        Ok(Self {
            workload_id,
            key_epoch,
            dek,
        })
    }

    fn generate_at_epoch(workload_id: WorkloadId, key_epoch: u64) -> Result<Self, &'static str> {
        let mut rng = OsRng;
        let dek = generate_dek(&mut rng)?;
        Ok(Self {
            workload_id,
            key_epoch,
            dek,
        })
    }
}

fn generate_dek(rng: &mut (impl RngCore + CryptoRng)) -> Result<[u8; 32], &'static str> {
    let mut dek = [0u8; 32];
    if rng.try_fill_bytes(&mut dek).is_err() {
        dek.zeroize();
        return Err("workload DEK generation failed");
    }
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        ChaCha20Poly1305, Nonce,
    };

    fn workload_id() -> WorkloadId {
        crate::tenant_identity::WorkloadIdentity::generate()
            .unwrap()
            .workload_id()
    }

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
    fn generated_deks_are_random_and_workload_scoped() {
        let first_id = workload_id();
        let second_id = workload_id();
        let first = WorkloadKeyMaterial::generate(first_id).unwrap();
        let second = WorkloadKeyMaterial::generate(second_id).unwrap();

        assert_eq!(first.key_epoch(), 1);
        assert!(first.workload_id() == first_id);
        assert!(second.workload_id() == second_id);
        assert!(
            first.dek != second.dek,
            "independent workload DEK check failed"
        );
    }

    #[test]
    fn rotation_advances_epoch_and_generates_an_independent_dek() {
        let id = workload_id();
        let mut current = WorkloadKeyMaterial::generate(id).unwrap();
        let previous_bytes = current.dek;
        let previous = current.rotate().unwrap();

        assert!(current.workload_id() == id);
        assert_eq!(current.key_epoch(), 2);
        assert_eq!(previous.key_epoch(), 1);
        assert!(
            previous.dek == previous_bytes,
            "rotation did not preserve the prior DEK"
        );
        assert!(
            previous.dek != current.dek,
            "rotation did not create an independent DEK"
        );
    }

    #[test]
    fn key_epoch_overflow_fails_closed() {
        let mut key = WorkloadKeyMaterial::generate(workload_id()).unwrap();
        key.key_epoch = u64::MAX;

        assert_eq!(key.rotate().err(), Some("workload key epoch exhausted"));
    }

    #[test]
    fn generated_dek_works_with_existing_chacha_encryption() {
        let mut key = WorkloadKeyMaterial::generate(workload_id()).unwrap();
        let previous = key.dek;
        let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
        let nonce = Nonce::from_slice(&[0x5a; 12]);
        let ciphertext = cipher.encrypt(nonce, b"workload payload".as_ref()).unwrap();

        assert_eq!(
            cipher.decrypt(nonce, ciphertext.as_ref()).unwrap(),
            b"workload payload"
        );
        let previous_key = key.rotate().unwrap();
        assert!(
            previous_key.dek == previous,
            "rotation did not preserve the prior DEK"
        );
        let rotated_cipher = ChaCha20Poly1305::new(key.as_bytes().into());
        assert!(rotated_cipher.decrypt(nonce, ciphertext.as_ref()).is_err());
        let previous_cipher = ChaCha20Poly1305::new(previous_key.as_bytes().into());
        assert_eq!(
            previous_cipher.decrypt(nonce, ciphertext.as_ref()).unwrap(),
            b"workload payload"
        );
        let next_ciphertext = rotated_cipher
            .encrypt(nonce, b"rotated workload payload".as_ref())
            .unwrap();
        assert_eq!(
            rotated_cipher
                .decrypt(nonce, next_ciphertext.as_ref())
                .unwrap(),
            b"rotated workload payload"
        );
    }

    #[test]
    fn generation_reports_entropy_failure() {
        assert_eq!(
            generate_dek(&mut FailingRng),
            Err("workload DEK generation failed")
        );
    }

    #[test]
    fn failed_rotation_preserves_the_current_key_and_epoch() {
        let id = workload_id();
        let mut key = WorkloadKeyMaterial::generate(id).unwrap();
        let original_dek = *key.as_bytes();
        let original_epoch = key.key_epoch();

        assert!(matches!(
            key.rotate_with_rng(&mut FailingRng),
            Err("workload DEK generation failed")
        ));
        assert!(
            key.as_bytes() == &original_dek,
            "failed rotation changed the DEK"
        );
        assert_eq!(key.key_epoch(), original_epoch);
    }
}
