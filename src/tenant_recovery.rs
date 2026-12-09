//! BIP-39 recovery phrase primitives.
//!
//! This module owns BIP-39 recovery input. It deliberately exposes no seed,
//! mnemonic Debug output, Clone, or serialization interface.

use bip39::{Language, Mnemonic};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const RECOVERY_ENTROPY_LEN: usize = 32;
const RECOVERY_WORD_COUNT: usize = 24;

/// A 24-word BIP-39 phrase held in a zeroizing mnemonic container.
///
/// This type intentionally does not implement `Debug`, `Clone`, or serde
/// traits. The phrase is secret material and must not enter logs or network
/// messages.
pub struct RecoveryPhrase {
    mnemonic: Mnemonic,
}

/// Owner-supplied optional BIP-39 passphrase. The string is moved into a
/// zeroizing allocation and is never formatted or serialized by this type.
pub struct RecoveryPassphrase {
    value: Zeroizing<String>,
}

/// Zeroizing mnemonic copy for an explicit trusted backup ceremony. It has
/// no Debug, Display, Clone, or serde implementation.
pub struct RecoveryWords {
    value: Zeroizing<String>,
}

impl RecoveryWords {
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }
}

/// Internal BIP-39 seed wrapper. The raw seed is not directly formatable or
/// serializable and is zeroized when dropped.
pub(crate) struct RecoverySeed {
    value: Zeroizing<[u8; 64]>,
}

impl RecoverySeed {
    pub(crate) fn as_bytes(&self) -> &[u8; 64] {
        &self.value
    }
}

impl RecoveryPassphrase {
    pub fn new(value: String) -> Self {
        Self {
            value: Zeroizing::new(value),
        }
    }

    pub fn empty() -> Self {
        Self::new(String::new())
    }

    fn normalized(&self) -> Zeroizing<String> {
        Zeroizing::new(self.value.nfkd().collect())
    }
}

impl RecoveryPhrase {
    /// Generate 256 bits of OS-backed entropy and encode it as an English
    /// 24-word BIP-39 phrase.
    pub fn generate() -> Result<Self, &'static str> {
        let mut rng = OsRng;
        Self::generate_with_rng(&mut rng)
    }

    /// Validate a phrase against the English BIP-39 word list and checksum.
    pub fn parse(phrase: &str) -> Result<Self, &'static str> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase)
            .map_err(|_| "invalid BIP-39 recovery phrase")?;
        if mnemonic.word_count() != RECOVERY_WORD_COUNT {
            return Err("recovery phrase must contain 24 words");
        }
        Ok(Self { mnemonic })
    }

    /// Return a temporary owner-facing copy for the recovery ceremony.
    /// Callers should display it only in a trusted local interface and must
    /// not persist or log it automatically.
    pub fn words_for_backup(&self) -> RecoveryWords {
        RecoveryWords {
            value: Zeroizing::new(self.mnemonic.to_string()),
        }
    }

    /// Derive the standard 64-byte BIP-39 seed for internal recovery use.
    /// The returned secret has no Debug/Serialize API and is zeroized on drop.
    pub(crate) fn derive_seed(&self, passphrase: &RecoveryPassphrase) -> RecoverySeed {
        let normalized = passphrase.normalized();
        RecoverySeed {
            value: Zeroizing::new(self.mnemonic.to_seed_normalized(&normalized)),
        }
    }

    fn generate_with_rng(rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, &'static str> {
        let mut entropy = Zeroizing::new([0u8; RECOVERY_ENTROPY_LEN]);
        rng.try_fill_bytes(&mut entropy[..])
            .map_err(|_| "recovery phrase entropy generation failed")?;
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy[..])
            .map_err(|_| "recovery phrase generation failed")?;
        Ok(Self { mnemonic })
    }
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
    fn generation_returns_a_valid_24_word_phrase() {
        let generated = RecoveryPhrase::generate().unwrap();
        let words = generated.words_for_backup();
        assert_eq!(
            words.as_str().split_whitespace().count(),
            RECOVERY_WORD_COUNT
        );
        assert!(RecoveryPhrase::parse(words.as_str()).is_ok());
    }

    #[test]
    fn official_zero_entropy_vector_matches_phrase_and_seed() {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &[0u8; 32]).unwrap();
        let phrase = mnemonic.to_string();
        let expected_phrase = format!("{} art", "abandon ".repeat(23).trim_end());
        assert!(phrase == expected_phrase, "BIP-39 mnemonic vector mismatch");

        let recovery = RecoveryPhrase::parse(&phrase).unwrap();
        let passphrase = RecoveryPassphrase::new("TREZOR".to_owned());
        let actual = recovery.derive_seed(&passphrase);
        let expected = Zeroizing::new(
            hex::decode(concat!(
                "bda85446c68413707090a52022edd26a",
                "1c9462295029f2e60cd7c4f2bbd30971",
                "70af7a4d73245cafa9c3cca8d561a7c3",
                "de6f5d4a10be8ed2a5e608d68f92fcc8"
            ))
            .unwrap(),
        );
        assert!(
            actual.as_bytes().as_slice() == expected.as_slice(),
            "BIP-39 seed vector mismatch"
        );
    }

    #[test]
    fn passphrase_is_nfkd_normalized_and_wrong_passphrases_are_valid_inputs() {
        let recovery =
            RecoveryPhrase::parse(&format!("{} art", "abandon ".repeat(23).trim_end())).unwrap();
        let composed = RecoveryPassphrase::new("é".to_owned());
        let decomposed = RecoveryPassphrase::new("e\u{301}".to_owned());
        let wrong = RecoveryPassphrase::new("wrong".to_owned());
        let first = recovery.derive_seed(&composed);
        let second = recovery.derive_seed(&decomposed);
        let different = recovery.derive_seed(&wrong);
        assert!(
            first.as_bytes() == second.as_bytes(),
            "BIP-39 NFKD normalization mismatch"
        );
        assert!(
            first.as_bytes() != different.as_bytes(),
            "wrong passphrase must derive a different seed"
        );
    }

    #[test]
    fn invalid_word_count_or_checksum_is_rejected() {
        assert!(RecoveryPhrase::parse("abandon abandon abandon").is_err());
        let invalid_checksum = format!("{} abandon", "abandon ".repeat(23).trim_end());
        assert!(RecoveryPhrase::parse(&invalid_checksum).is_err());
    }

    #[test]
    fn generation_fails_closed_when_entropy_source_fails() {
        assert!(matches!(
            RecoveryPhrase::generate_with_rng(&mut FailingRng),
            Err("recovery phrase entropy generation failed")
        ));
    }
}
