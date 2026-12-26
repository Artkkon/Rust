//! Windows user-scoped DPAPI wrapping for node identity only.
//! No machine-wide flag, interactive prompt, or plaintext fallback.
//! This is not a tenant root key store or a portable backup format.
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

const MAGIC: &[u8; 6] = b"DHNI\x00\x01";
const HEADER: usize = MAGIC.len() + 4;
pub(super) const MAX_RECORD: usize = 16 * 1024;
fn entropy(instance: &str) -> Result<Vec<u8>, &'static str> {
    if instance.is_empty()
        || instance.len() > 64
        || !instance
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid node identity instance");
    }
    let mut value = b"DecentralHost/NodeIdentity/DPAPI/v1\x00".to_vec();
    value.extend_from_slice(instance.as_bytes());
    Ok(value)
}

pub(super) fn seal(instance: &str, key: &SigningKey) -> Result<Vec<u8>, &'static str> {
    let seed = Zeroizing::new(key.to_bytes());
    let mut plaintext = Zeroizing::new([0u8; 64]);
    plaintext[..32].copy_from_slice(&seed[..]);
    plaintext[32..].copy_from_slice(&key.verifying_key().to_bytes());
    let ciphertext = crate::user_dpapi::protect(&mut plaintext[..], &entropy(instance)?)?;
    if ciphertext.len() > MAX_RECORD - HEADER {
        return Err("DPAPI record too large");
    }
    let mut record = Vec::with_capacity(HEADER + ciphertext.len());
    record.extend_from_slice(MAGIC);
    record.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    record.extend_from_slice(&ciphertext);
    // Verify the exact output before it is eligible for publication.
    if open(instance, &record)?.verifying_key() != key.verifying_key() {
        return Err("DPAPI identity self-check failed");
    }
    Ok(record)
}

pub(super) fn open(instance: &str, record: &[u8]) -> Result<SigningKey, &'static str> {
    if record.len() <= HEADER || record.len() > MAX_RECORD || !record.starts_with(MAGIC) {
        return Err("invalid DPAPI node identity record");
    }
    let size = u32::from_be_bytes(
        record[6..10]
            .try_into()
            .map_err(|_| "invalid DPAPI header")?,
    ) as usize;
    if size != record.len() - HEADER {
        return Err("invalid DPAPI record length");
    }
    let plain = crate::user_dpapi::unprotect(&record[HEADER..], &entropy(instance)?)?;
    if plain.len() != 64 {
        return Err("invalid decrypted node identity length");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plain[..32]);
    let key = SigningKey::from_bytes(&seed);
    if key.verifying_key().to_bytes().as_slice() != &plain[32..] {
        return Err("decrypted node identity public key mismatch");
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_scoped_record_round_trips_and_is_bound_to_instance() {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let record = seal("9001", &key).unwrap();
        assert_eq!(open("9001", &record).unwrap().to_bytes(), key.to_bytes());
        assert!(open("9002", &record).is_err());
        assert!(open("9001", &key.to_bytes()).is_err());
        assert!(seal("../bad", &key).is_err());
    }

    #[test]
    fn malformed_records_are_rejected() {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let record = seal("9001", &key).unwrap();
        assert!(open("9001", &record[..record.len() - 1]).is_err());
        let mut extra = record.clone();
        extra.push(0);
        assert!(open("9001", &extra).is_err());
        let mut changed = record;
        changed[5] = 2;
        assert!(open("9001", &changed).is_err());
        assert!(open("9001", &vec![0; MAX_RECORD + 1]).is_err());
    }
}
