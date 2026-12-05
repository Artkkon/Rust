//! BIP-39 recovery phrase primitives.
//!
//! This module does not derive Tenant Identity keys or persist a recovery
//! package. Those steps require a separately reviewed derivation scheme and
//! owner-controlled storage design.

use bip39::{Language, Mnemonic};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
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
    pub fn words_for_backup(&self) -> Zeroizing<String> {
        Zeroizing::new(self.mnemonic.to_string())
    }

    /// Convert the phrase to the 64-byte BIP-39 seed. This seed is not itself
    /// a DecentralHost signing key or encryption key; purpose-separated key
    /// derivation remains a separate reviewed step.
    pub fn to_bip39_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.mnemonic.to_seed(passphrase))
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
        assert_eq!(words.split_whitespace().count(), RECOVERY_WORD_COUNT);
        assert!(RecoveryPhrase::parse(&words).is_ok());
    }

    #[test]
    fn official_zero_entropy_vector_matches_phrase_and_seed() {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &[0u8; 32]).unwrap();
        let phrase = mnemonic.to_string();
        let expected_phrase = format!("{} art", "abandon ".repeat(23).trim_end());
        assert_eq!(phrase, expected_phrase);

        let recovery = RecoveryPhrase::parse(&phrase).unwrap();
        assert_eq!(
            hex::encode(recovery.to_bip39_seed("TREZOR").as_ref()),
            concat!(
                "bda85446c68413707090a52022edd26a",
                "1c9462295029f2e60cd7c4f2bbd30971",
                "70af7a4d73245cafa9c3cca8d561a7c3",
                "de6f5d4a10be8ed2a5e608d68f92fcc8"
            )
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
