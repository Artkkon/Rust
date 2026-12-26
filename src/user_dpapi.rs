//! User-scoped Windows DPAPI primitive for bounded, purpose-separated
//! local secret records. No machine scope, interactive UI or raw fallback.
use std::ffi::c_void;
use std::ptr::null_mut;
use zeroize::{Zeroize, Zeroizing};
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
        Self {
            len: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        }
    }
}

#[link(name = "Crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        input: *mut Blob,
        description: *const u16,
        entropy: *mut Blob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
    fn CryptUnprotectData(
        input: *mut Blob,
        description: *mut *mut u16,
        entropy: *mut Blob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
}

struct Output(Blob);
impl Output {
    fn new() -> Self {
        Self(Blob {
            len: 0,
            data: null_mut(),
        })
    }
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

pub(super) fn protect(plaintext: &mut [u8], context: &[u8]) -> Result<Vec<u8>, &'static str> {
    if plaintext.is_empty()
        || plaintext.len() > MAX_RECORD
        || context.is_empty()
        || context.len() > 1024
    {
        return Err("invalid DPAPI input bounds");
    }
    let mut extra = context.to_vec();
    let mut input = Blob::input(plaintext);
    let mut extra_blob = Blob::input(&mut extra);
    let mut output = Output::new();
    // SAFETY: all blobs and buffers remain valid during the synchronous call.
    if unsafe {
        CryptProtectData(
            &mut input,
            std::ptr::null(),
            &mut extra_blob,
            null_mut(),
            null_mut(),
            UI_FORBIDDEN,
            &mut output.0,
        )
    } == 0
    {
        return Err("Windows DPAPI could not protect local secret");
    }
    Ok(output.bytes()?.to_vec())
}

pub(super) fn unprotect(
    ciphertext: &[u8],
    context: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if ciphertext.is_empty()
        || ciphertext.len() > MAX_RECORD
        || context.is_empty()
        || context.len() > 1024
    {
        return Err("invalid DPAPI input bounds");
    }
    let mut ciphertext = Zeroizing::new(ciphertext.to_vec());
    let mut extra = context.to_vec();
    let mut input = Blob::input(&mut ciphertext[..]);
    let mut extra_blob = Blob::input(&mut extra);
    let mut output = Output::new();
    // SAFETY: live blobs, no reserved or prompt pointers or description.
    if unsafe {
        CryptUnprotectData(
            &mut input,
            null_mut(),
            &mut extra_blob,
            null_mut(),
            null_mut(),
            UI_FORBIDDEN,
            &mut output.0,
        )
    } == 0
    {
        return Err("Windows DPAPI could not recover local secret; no plaintext fallback");
    }
    Ok(Zeroizing::new(output.bytes()?.to_vec()))
}
