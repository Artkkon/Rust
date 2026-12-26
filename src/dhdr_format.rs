//! Public DHDR v1 framing shared by owner and storage-only binaries.
//! Structural checks do not authenticate ciphertext or prove encryption.

pub(super) const MAGIC: &[u8; 6] = b"DHDR\x00\x01";
pub(super) const CONTEXT_LEN: usize = 6 + 32 + 8 + 1 + 32 + 1 + 8 + 32 + 32;
pub(super) const HEADER_LEN: usize = CONTEXT_LEN + 32 + 12 + 4;
pub(super) const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
pub(super) const MAX_RECORD: usize = HEADER_LEN + MAX_PLAINTEXT + 16;

/// Accept only the immutable payload subset emitted by seal-owner-payload.
/// The owner must still verify the trusted context and AEAD tag.
pub(super) fn validate_payload(bytes: &[u8]) -> Result<(), &'static str> {
    if !(HEADER_LEN + 16..=MAX_RECORD).contains(&bytes.len()) || !bytes.starts_with(MAGIC) {
        return Err("invalid DHDR v1 payload framing");
    }
    let epoch = u64::from_be_bytes(bytes[38..46].try_into().map_err(|_| "invalid epoch")?);
    if !(1..(1u64 << 31)).contains(&epoch)
        || bytes[46] > 2
        || bytes[79] != 1
        || bytes[80..88] != [0; 8]
        || bytes[88..120] == [0; 32]
        || bytes[120..152] == [0; 32]
    {
        return Err("invalid DHDR payload context");
    }
    let len = u32::from_be_bytes(
        bytes[HEADER_LEN - 4..HEADER_LEN]
            .try_into()
            .map_err(|_| "invalid length")?,
    ) as usize;
    if len > MAX_PLAINTEXT || bytes.len() != HEADER_LEN + len + 16 {
        return Err("invalid DHDR payload length");
    }
    Ok(())
}
