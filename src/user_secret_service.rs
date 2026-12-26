//! Linux owner-only key custody via the desktop Secret Service.
//! The default collection must be a persistent, trusted user keyring.
//! Only a random wrapping key is stored there, under a random opaque slot.
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub(super) const MAX_RECORD: usize = 16 * 1024;
const SLOT: usize = 32;
const PREFIX: usize = SLOT + 24;
const TAG: usize = 16;
const ATTRIBUTE: &str = "decentralhost-owner-device-slot-v1";

fn command() -> Command {
    // The local user's trusted session is part of the custody boundary.
    // Avoid PATH selection and inherited debug/plugin settings.
    let mut command = Command::new("/usr/bin/secret-tool");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
    for name in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.stderr(Stdio::null());
    command
}

fn store(slot: &[u8; 32], key: &[u8; 32]) -> Result<(), &'static str> {
    let encoded = Zeroizing::new(hex::encode(key));
    let mut child = command()
        .args([
            "store",
            "--label=DecentralHost device wrapping key",
            ATTRIBUTE,
            &hex::encode(slot),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start trusted /usr/bin/secret-tool")?;
    let written = child
        .stdin
        .take()
        .ok_or("secret-tool stdin unavailable")
        .and_then(|mut pipe| {
            pipe.write_all(encoded.as_bytes())
                .map_err(|_| "cannot send key to Secret Service")
        });
    if written.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "cannot wait for Secret Service")?;
    written?;
    if !status.success() {
        return Err("Secret Service store failed");
    }
    Ok(())
}

fn parse_key(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if bytes.len() != 64 {
        return Err("invalid Secret Service wrapping key length");
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(bytes, &mut key[..]).map_err(|_| "invalid Secret Service wrapping key")?;
    Ok(key)
}

fn lookup(slot: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut child = command()
        .args(["lookup", ATTRIBUTE, &hex::encode(slot)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "cannot start trusted /usr/bin/secret-tool")?;
    let mut output = Zeroizing::new(Vec::with_capacity(66));
    let read = child
        .stdout
        .take()
        .ok_or("secret-tool stdout unavailable")
        .and_then(|pipe| {
            pipe.take(66)
                .read_to_end(&mut output)
                .map_err(|_| "cannot read Secret Service result")
        });
    if read.is_err() || output.len() > 65 {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "cannot wait for Secret Service")?;
    read?;
    if !status.success() || output.len() > 65 {
        return Err("Secret Service lookup failed; no plaintext fallback");
    }
    parse_key(&output)
}

fn aad(context: &[u8], slot: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    if context.is_empty() || context.len() > 1024 {
        return Err("invalid device context");
    }
    let mut aad = b"DecentralHost/SecretService/Wrap/v1\x00".to_vec();
    aad.extend_from_slice(&(context.len() as u32).to_be_bytes());
    aad.extend_from_slice(context);
    aad.extend_from_slice(slot);
    Ok(aad)
}

fn protect_with(
    plaintext: &mut [u8],
    context: &[u8],
    store_key: impl FnOnce(&[u8; 32], &[u8; 32]) -> Result<(), &'static str>,
) -> Result<Vec<u8>, &'static str> {
    if plaintext.is_empty() || plaintext.len() > MAX_RECORD - PREFIX - TAG {
        return Err("invalid secret length");
    }
    let mut slot = [0u8; 32];
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 24];
    OsRng
        .try_fill_bytes(&mut slot)
        .map_err(|_| "slot entropy unavailable")?;
    OsRng
        .try_fill_bytes(&mut key[..])
        .map_err(|_| "key entropy unavailable")?;
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "nonce entropy unavailable")?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| "invalid wrapping key")?;
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad(context, &slot)?, plaintext)
        .map_err(|_| "device wrapping failed")?;
    // Unique random slot, never a fixed attribute derived from a tenant ID.
    // A failed store or subsequent publication may leave an orphan item.
    store_key(&slot, &key)?;
    let mut out = Vec::with_capacity(PREFIX + plaintext.len() + TAG);
    out.extend_from_slice(&slot);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn unprotect_with(
    ciphertext: &[u8],
    context: &[u8],
    get_key: impl FnOnce(&[u8; 32]) -> Result<Zeroizing<[u8; 32]>, &'static str>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if ciphertext.len() <= PREFIX + TAG || ciphertext.len() > MAX_RECORD {
        return Err("invalid wrapped device record length");
    }
    let slot: &[u8; 32] = ciphertext[..SLOT]
        .try_into()
        .map_err(|_| "invalid keyring slot")?;
    let aad = aad(context, slot)?;
    let key = get_key(slot)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| "invalid wrapping key")?;
    let end = ciphertext.len() - TAG;
    let mut plaintext = Zeroizing::new(ciphertext[PREFIX..end].to_vec());
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&ciphertext[SLOT..PREFIX]),
            &aad,
            &mut plaintext[..],
            Tag::from_slice(&ciphertext[end..]),
        )
        .map_err(|_| "device record authentication failed")?;
    Ok(plaintext)
}

pub(super) fn protect(plaintext: &mut [u8], context: &[u8]) -> Result<Vec<u8>, &'static str> {
    protect_with(plaintext, context, |slot, key| {
        store(slot, key)?;
        let saved = lookup(slot)?;
        if saved[..] != key[..] {
            return Err("stored wrapping key did not verify");
        }
        Ok(())
    })
}

pub(super) fn unprotect(
    ciphertext: &[u8],
    context: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    unprotect_with(ciphertext, context, lookup)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_record_binds_context_slot_and_all_bytes() {
        let mut stored = None;
        let mut secret = Zeroizing::new(b"device secret test".to_vec());
        let wrapped = protect_with(&mut secret[..], b"owner A", |slot, key| {
            stored = Some((*slot, Zeroizing::new(*key)));
            Ok(())
        })
        .unwrap();
        let (slot, key) = stored.unwrap();
        let get = |requested: &[u8; 32]| {
            if requested != &slot {
                return Err("unknown slot");
            }
            Ok(Zeroizing::new(*key))
        };
        assert_eq!(
            unprotect_with(&wrapped, b"owner A", get)
                .unwrap()
                .as_slice(),
            b"device secret test"
        );
        assert!(unprotect_with(&wrapped, b"owner B", get).is_err());
        assert!(unprotect_with(&wrapped, b"owner A", |_| Err("keyring unavailable")).is_err());
        for i in 0..wrapped.len() {
            let mut changed = wrapped.clone();
            changed[i] ^= 1;
            assert!(unprotect_with(&changed, b"owner A", get).is_err());
        }
    }

    #[test]
    fn keyring_failure_and_malformed_output_are_rejected() {
        let mut secret = Zeroizing::new([42u8; 32]);
        assert!(protect_with(&mut secret[..], b"context", |_, _| Err("locked")).is_err());
        let text = "ab".repeat(32);
        assert!(parse_key(text.as_bytes()).is_ok());
        assert!(parse_key(format!("{text}\n").as_bytes()).is_ok());
        assert!(parse_key(format!("{text}\n\n").as_bytes()).is_err());
        assert!(parse_key(b"short").is_err());
        assert!(parse_key("zz".repeat(32).as_bytes()).is_err());
    }
}
