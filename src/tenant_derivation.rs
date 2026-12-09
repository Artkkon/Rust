//! Versioned, owner-side key derivation for Tenant Identity recovery.
//!
//! This module is not used by node identity, P2P, workload runtime, or host
//! startup. Secret outputs are crate-private, short-lived, and zeroized.

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

pub(crate) const PURPOSE_DHOS: u32 = 0x4448_4f53;
pub(crate) const ROLE_TENANT_ROOT: u32 = 0;
pub(crate) const ROLE_WORKLOAD_AUTHORITY: u32 = 2;
pub(crate) const ROLE_REPLICATION_AUTHORIZATION: u32 = 3;

const X25519_HKDF_SALT: &[u8] = b"DecentralHost Tenant Identity HKDF-SHA512 v1";
const X25519_HKDF_INFO_PREFIX: &[u8] =
    b"DecentralHost/TenantIdentity/X25519/tenant-encryption-key/v1\0";
const X25519_HKDF_INFO_SUFFIX: &[u8] = b"\0X25519 private input";

/// SLIP-0010 Ed25519 private derivation. Inputs are logical indices; this
/// function applies the hardened bit once and serializes each index big-endian.
pub(crate) fn derive_ed25519_private(
    seed: &[u8; 64],
    logical_path: &[u32],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut node = hmac_sha512(b"ed25519 seed", seed)?;
    let mut private_key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    private_key.copy_from_slice(&node[..32]);
    chain_code.copy_from_slice(&node[32..]);
    node.zeroize();

    for logical_index in logical_path {
        if *logical_index >= 0x8000_0000 {
            return Err("SLIP-0010 logical index is outside hardened range");
        }
        let encoded_index = (*logical_index | 0x8000_0000).to_be_bytes();
        let mut child_data = Zeroizing::new([0u8; 37]);
        child_data[1..33].copy_from_slice(&private_key[..]);
        child_data[33..].copy_from_slice(&encoded_index);

        let mut child = hmac_sha512(&chain_code[..], &child_data[..])?;
        private_key.copy_from_slice(&child[..32]);
        chain_code.copy_from_slice(&child[32..]);
        child.zeroize();
    }

    Ok(private_key)
}

/// RFC 5869 HKDF-SHA512 specialized to this schema's single 32-byte X25519
/// output. HKDF-Expand needs one block because 32 <= SHA-512's 64-byte output.
pub(crate) fn derive_tenant_x25519_private(
    seed: &[u8; 64],
    tenant_slot: u32,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if tenant_slot >= 0x8000_0000 {
        return Err("tenant slot is outside the supported range");
    }

    let mut prk = hmac_sha512(X25519_HKDF_SALT, seed)?;
    let mut info = Zeroizing::new(Vec::with_capacity(
        X25519_HKDF_INFO_PREFIX.len() + 4 + X25519_HKDF_INFO_SUFFIX.len(),
    ));
    info.extend_from_slice(X25519_HKDF_INFO_PREFIX);
    info.extend_from_slice(&tenant_slot.to_be_bytes());
    info.extend_from_slice(X25519_HKDF_INFO_SUFFIX);
    info.push(1); // RFC 5869 T(1) counter for L=32.

    let mut block = hmac_sha512(&prk[..], &info[..])?;
    let mut output = Zeroizing::new([0u8; 32]);
    output.copy_from_slice(&block[..32]);
    block.zeroize();
    prk.zeroize();
    Ok(output)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<Zeroizing<[u8; 64]>, &'static str> {
    let mut mac = HmacSha512::new_from_slice(key).map_err(|_| "HMAC initialization failed")?;
    mac.update(data);
    let mut digest = mac.finalize().into_bytes();
    let mut output = Zeroizing::new([0u8; 64]);
    output.copy_from_slice(&digest);
    digest.zeroize();
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_index_encoding_is_applied_once() {
        assert_eq!(
            (PURPOSE_DHOS | 0x8000_0000).to_be_bytes(),
            [0xC4, 0x48, 0x4F, 0x53]
        );
        assert_eq!((0u32 | 0x8000_0000).to_be_bytes(), [0x80, 0, 0, 0]);
        assert_eq!((0x0001u32 | 0x8000_0000).to_be_bytes(), [0x80, 0, 0, 1]);
        assert_eq!((0x0203u32 | 0x8000_0000).to_be_bytes(), [0x80, 0, 2, 3]);
        assert_eq!(
            (0x1E1Fu32 | 0x8000_0000).to_be_bytes(),
            [0x80, 0, 0x1E, 0x1F]
        );
    }

    #[test]
    fn derivation_rejects_pre_hardened_logical_indices() {
        let seed = [0u8; 64];
        assert_eq!(
            derive_ed25519_private(&seed, &[0x8000_0000]).err(),
            Some("SLIP-0010 logical index is outside hardened range")
        );
        assert_eq!(
            derive_tenant_x25519_private(&seed, 0x8000_0000).err(),
            Some("tenant slot is outside the supported range")
        );
    }
}
