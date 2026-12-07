//! Windows user-scoped DPAPI wrapping for node identity only.
//! No machine-wide flag, interactive prompt, or plaintext fallback.
//! This is not a tenant root key store or a portable backup format.
use ed25519_dalek::SigningKey;
use std::ffi::c_void;
use std::ptr::null_mut;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 6] = b"DHNI\x00\x01";
const HEADER: usize = MAGIC.len() + 4;
pub(super) const MAX_RECORD: usize = 16 * 1024;
const UI_FORBIDDEN: u32 = 1;

#[repr(C)]
struct Blob {
    len: u32,
    data: *mut u8,
}

impl Blob {
    fn input(bytes: &mut [u8]) -> Self {
        // Every caller supplies at most MAX_RECORD bytes.
        Self { len: bytes.len() as u32, data: bytes.as_mut_ptr() }
    }
}

#[link(name = "Crypt32")]
unsafe extern "system" {
    fn CryptProtectData(input: *mut Blob, description: *const u16,
        entropy: *mut Blob, reserved: *mut c_void, prompt: *mut c_void,
        flags: u32, output: *mut Blob) -> i32;
    fn CryptUnprotectData(input: *mut Blob, description: *mut *mut u16,
        entropy: *mut Blob, reserved: *mut c_void, prompt: *mut c_void,
        flags: u32, output: *mut Blob) -> i32;
}

struct Output(Blob);
impl Output {
    fn new() -> Self { Self(Blob { len: 0, data: null_mut() }) }
    fn bytes(&self) -> Result<&[u8], &'static str> {
        let n = self.0.len as usize;
        if self.0.data.is_null() || n == 0 || n > MAX_RECORD {
            return Err("invalid DPAPI output length");
        }
        // SAFETY: the successful Windows API allocated len initialized bytes.
        Ok(unsafe { std::slice::from_raw_parts(self.0.data, n) })
    }
}
impl Drop for Output {
    fn drop(&mut self) {
        #[link(name = "Kernel32")]
        unsafe extern "system" {
            fn LocalFree(memory: *mut c_void) -> *mut c_void;
        }
        if !self.0.data.is_null() {
            // SAFETY: Windows owns this allocation until LocalFree; wipe it
            // before release, including decrypted seed material.
            unsafe {
                let n = self.0.len as usize;
                if n <= isize::MAX as usize {
                    std::slice::from_raw_parts_mut(self.0.data, n).zeroize();
                }
                LocalFree(self.0.data.cast());
            }
        }
    }
}

fn entropy(instance: &str) -> Result<Vec<u8>, &'static str> {
    if instance.is_empty() || instance.len() > 64
        || !instance.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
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
    let mut extra = entropy(instance)?;
    let mut input = Blob::input(&mut plaintext[..]);
    let mut extra_blob = Blob::input(&mut extra);
    let mut output = Output::new();
    // SAFETY: all blobs and buffers remain valid for the synchronous call.
    if unsafe { CryptProtectData(&mut input, std::ptr::null(), &mut extra_blob,
        null_mut(), null_mut(), UI_FORBIDDEN, &mut output.0) } == 0 {
        return Err("Windows DPAPI could not protect node identity");
    }
    let ciphertext = output.bytes()?;
    if ciphertext.len() > MAX_RECORD - HEADER { return Err("DPAPI record too large"); }
    let mut record = Vec::with_capacity(HEADER + ciphertext.len());
    record.extend_from_slice(MAGIC);
    record.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    record.extend_from_slice(ciphertext);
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
    let size = u32::from_be_bytes(record[6..10].try_into().map_err(|_| "invalid DPAPI header")?) as usize;
    if size != record.len() - HEADER { return Err("invalid DPAPI record length"); }
    let mut ciphertext = Zeroizing::new(record[HEADER..].to_vec());
    let mut extra = entropy(instance)?;
    let mut input = Blob::input(&mut ciphertext[..]);
    let mut extra_blob = Blob::input(&mut extra);
    let mut output = Output::new();
    // SAFETY: live blobs, no reserved or prompt pointers; no description requested.
    if unsafe { CryptUnprotectData(&mut input, null_mut(), &mut extra_blob,
        null_mut(), null_mut(), UI_FORBIDDEN, &mut output.0) } == 0 {
        return Err("Windows DPAPI could not recover node identity; no plaintext fallback");
    }
    let plain = output.bytes()?;
    if plain.len() != 64 { return Err("invalid decrypted node identity length"); }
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
    use rand::rngs::OsRng;

    #[test]
    fn user_scoped_record_round_trips_and_is_bound_to_instance() {
        let key = SigningKey::generate(&mut OsRng);
        let record = seal("9001", &key).unwrap();
        assert_eq!(open("9001", &record).unwrap().to_bytes(), key.to_bytes());
        assert!(open("9002", &record).is_err());
        assert!(open("9001", &key.to_bytes()).is_err());
        assert!(seal("../bad", &key).is_err());
    }

    #[test]
    fn malformed_records_are_rejected() {
        let key = SigningKey::generate(&mut OsRng);
        let record = seal("9001", &key).unwrap();
        assert!(open("9001", &record[..record.len()-1]).is_err());
        let mut extra = record.clone();
        extra.push(0);
        assert!(open("9001", &extra).is_err());
        let mut changed = record;
        changed[5] = 2;
        assert!(open("9001", &changed).is_err());
        assert!(open("9001", &vec![0; MAX_RECORD+1]).is_err());
    }
}
