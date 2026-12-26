//! Local owner-only device enrollment and custody, never a workload or
//! host RPC credential. The root is used transiently by authorize_device.
use crate::tenant_identity::DeviceAuthorization;
use crate::tenant_identity_recovery::{TenantRecoveryBundleV2, BUNDLE_LEN};
use crate::tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::user_dpapi as backend;
#[cfg(target_os = "linux")]
use crate::user_secret_service as backend;

#[cfg(windows)]
const MAGIC: &[u8; 6] = b"DHDC\x00\x01";
#[cfg(target_os = "linux")]
const MAGIC: &[u8; 6] = b"DHDS\x00\x01";
const HEADER: usize = 6 + 16 + 32 + 4;
const MAX_RECORD: usize = backend::MAX_RECORD;
const USAGE: &str = "dh-owner enroll-device <descriptor> <new-private-device-file> --expect-fingerprint <32 hex> | dh-owner verify-device <descriptor> <private-device-file> --expect-fingerprint <32 hex> --expect-device-key <64 hex>";

fn context(owner: &TenantRecoveryBundleV2, public: &[u8; 32]) -> Vec<u8> {
    #[cfg(windows)]
    let mut value = b"DecentralHost/OwnerDevice/DPAPI/v1\x00".to_vec();
    #[cfg(target_os = "linux")]
    let mut value = b"DecentralHost/OwnerDevice/SecretService/v1\x00".to_vec();
    value.extend_from_slice(owner.fingerprint());
    value.extend_from_slice(owner.root_public_key());
    value.extend_from_slice(public);
    value
}

fn verify_authorization(
    owner: &TenantRecoveryBundleV2,
    key: &SigningKey,
    authorization: &DeviceAuthorization,
) -> Result<(), &'static str> {
    owner.verify_integrity()?;
    authorization.verify_with_root_public_key(owner.root_public_key())?;
    if authorization.device_signing_public_key() != &key.verifying_key().to_bytes() {
        return Err("device key differs from root authorization");
    }
    Ok(())
}

fn seal(
    owner: &TenantRecoveryBundleV2,
    key: &SigningKey,
    authorization: &DeviceAuthorization,
) -> Result<Vec<u8>, &'static str> {
    verify_authorization(owner, key, authorization)?;
    let public = key.verifying_key().to_bytes();
    let seed = Zeroizing::new(key.to_bytes());
    // The existing authorization schema stays unchanged; it is encrypted
    // together with the device seed in one atomic record.
    let encoded =
        serde_json::to_vec(authorization).map_err(|_| "cannot encode device authorization")?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(32 + encoded.len()));
    plaintext.extend_from_slice(&seed[..]);
    plaintext.extend_from_slice(&encoded);
    let encrypted = backend::protect(&mut plaintext[..], &context(owner, &public))?;
    if encrypted.len() > MAX_RECORD - HEADER {
        return Err("device record too large");
    }
    let mut record = Vec::with_capacity(HEADER + encrypted.len());
    record.extend_from_slice(MAGIC);
    record.extend_from_slice(owner.fingerprint());
    record.extend_from_slice(&public);
    record.extend_from_slice(&(encrypted.len() as u32).to_be_bytes());
    record.extend_from_slice(&encrypted);
    open(owner, &public, &record)?;
    Ok(record)
}

/// Checks local custody and root enrollment only, not current revocation
/// state, operation scope, or permission to operate on a workload.
fn open(
    owner: &TenantRecoveryBundleV2,
    expected: &[u8; 32],
    record: &[u8],
) -> Result<(), &'static str> {
    with_enrolled_key(owner, expected, record, |_, _| Ok(()))
}

fn with_enrolled_key<T>(
    owner: &TenantRecoveryBundleV2,
    expected: &[u8; 32],
    record: &[u8],
    operation: impl FnOnce(&SigningKey, DeviceAuthorization) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    owner.verify_integrity()?;
    if record.len() <= HEADER
        || record.len() > MAX_RECORD
        || !record.starts_with(MAGIC)
        || &record[6..22] != owner.fingerprint()
        || &record[22..54] != expected
    {
        return Err("invalid device record or trusted owner/device mismatch");
    }
    let size = u32::from_be_bytes(
        record[54..58]
            .try_into()
            .map_err(|_| "invalid device header")?,
    ) as usize;
    if size != record.len() - HEADER {
        return Err("invalid device record length");
    }
    let plaintext = backend::unprotect(&record[HEADER..], &context(owner, expected))?;
    if plaintext.len() <= 32 || plaintext.len() > 4096 {
        return Err("invalid decrypted device record length");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plaintext[..32]);
    let key = SigningKey::from_bytes(&seed);
    if &key.verifying_key().to_bytes() != expected {
        return Err("device seed does not match trusted public key");
    }
    let authorization: DeviceAuthorization = serde_json::from_slice(&plaintext[32..])
        .map_err(|_| "invalid decrypted device authorization")?;
    drop(plaintext);
    drop(seed);
    verify_authorization(owner, &key, &authorization)?;
    operation(&key, authorization)
}

pub(crate) fn sign_repair(
    intent: &crate::replica_batch::authorization::Intent<'_>,
    file: &Path,
) -> Result<([u8; 64], [u8; 64]), &'static str> {
    use ed25519_dalek::Signer;
    with_enrolled_key(
        intent.owner(),
        intent.device(),
        &read_record(file)?,
        |key, enrollment| {
            let cert = enrollment.enrollment_signature()?;
            Ok((cert, key.sign(&intent.message(&cert)).to_bytes()))
        },
    )
}

pub(crate) fn sign_transition_intent(
    intent: &crate::replica_batch::authorization::transition_intent::TransitionIntent<'_>,
    file: &Path,
) -> Result<([u8; 64], [u8; 64]), &'static str> {
    use ed25519_dalek::Signer;
    with_enrolled_key(
        intent.owner(),
        intent.device(),
        &read_record(file)?,
        |key, enrollment| {
            let cert = enrollment.enrollment_signature()?;
            Ok((cert, key.sign(&intent.message(&cert)).to_bytes()))
        },
    )
}

fn read_record(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = crate::owner_file_access::open_regular(path, true)?;
    let mut bytes = Vec::new();
    file.take((MAX_RECORD + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read device record")?;
    if bytes.len() > MAX_RECORD {
        return Err("device record too large");
    }
    Ok(bytes)
}

pub(super) fn publish(
    owner: &TenantRecoveryBundleV2,
    path: &Path,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
) -> Result<[u8; 32], &'static str> {
    crate::ensure_destination_is_new(path)?;
    crate::owner_file_access::check_private_parent(path)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut seed[..])
        .map_err(|_| "device entropy unavailable")?;
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key().to_bytes();
    let authorization = owner.authorize_device(phrase, passphrase, public)?;
    let record = seal(owner, &key, &authorization)?;
    crate::owner_file_access::publish_new_private(path, &record)?;
    open(owner, &public, &read_record(path)?)?;
    Ok(public)
}

fn parse_hex<const N: usize>(value: OsString) -> Result<[u8; N], &'static str> {
    let value = value.to_str().ok_or(USAGE)?;
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| USAGE)?;
    Ok(bytes)
}

pub(super) fn run(
    mut args: impl Iterator<Item = OsString>,
    enroll: bool,
) -> Result<(), &'static str> {
    let descriptor_path = args.next().ok_or(USAGE)?;
    let device_path = args.next().ok_or(USAGE)?;
    let device_path = Path::new(&device_path);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-fingerprint")) {
        return Err(USAGE);
    }
    let fingerprint: [u8; 16] = parse_hex(args.next().ok_or(USAGE)?)?;
    let expected = if enroll {
        None
    } else {
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-device-key")) {
            return Err(USAGE);
        }
        Some(parse_hex::<32>(args.next().ok_or(USAGE)?)?)
    };
    if args.next().is_some() {
        return Err(USAGE);
    }
    let file = crate::owner_file_access::open_regular(Path::new(&descriptor_path), false)?;
    let mut bytes = Vec::with_capacity(BUNDLE_LEN + 1);
    file.take((BUNDLE_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read descriptor")?;
    let owner = TenantRecoveryBundleV2::from_bytes(&bytes)?;
    if owner.fingerprint() != &fingerprint {
        return Err("descriptor differs from trusted fingerprint");
    }
    if let Some(expected) = expected {
        open(&owner, &expected, &read_record(device_path)?)?;
        println!("Local device custody and root enrollment verified; revocation freshness and workload authority not checked.");
        return Ok(());
    }
    crate::ensure_destination_is_new(device_path)?;
    crate::owner_file_access::check_private_parent(device_path)?;
    if !std::io::stdin().is_terminal()
        || !std::io::stdout().is_terminal()
        || !std::io::stderr().is_terminal()
    {
        return Err("device enrollment requires a trusted interactive terminal");
    }
    let (phrase, passphrase) = crate::recovery_input()?;
    let public = publish(&owner, device_path, &phrase, &passphrase)?;
    println!(
        "Enrolled local device. Record the trusted device public key separately: {}",
        hex::encode(public)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn owner() -> (TenantRecoveryBundleV2, RecoveryPhrase, RecoveryPassphrase) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        (owner, phrase, passphrase)
    }

    #[cfg(windows)]
    #[test]
    fn enrollment_round_trips_and_never_replaces_record() {
        let (owner, phrase, passphrase) = owner();
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("device.dhdc");
        let public = publish(&owner, &path, &phrase, &passphrase).unwrap();
        let original = read_record(&path).unwrap();
        open(&owner, &public, &original).unwrap();
        assert!(publish(&owner, &path, &phrase, &passphrase).is_err());
        assert_eq!(read_record(&path).unwrap(), original);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_wrong_owner_device_root_authorization_and_malformed_record() {
        let (first, phrase, passphrase) = owner();
        let (second, _, _) = owner();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let other = SigningKey::generate(&mut rand_crypto::rng());
        let public = key.verifying_key().to_bytes();
        let auth = first
            .authorize_device(&phrase, &passphrase, public)
            .unwrap();
        let record = seal(&first, &key, &auth).unwrap();
        assert!(seal(&first, &other, &auth).is_err());
        assert!(seal(&second, &key, &auth).is_err());
        assert!(open(&second, &public, &record).is_err());
        assert!(open(&first, &other.verifying_key().to_bytes(), &record).is_err());
        assert!(open(&first, &public, &record[..record.len() - 1]).is_err());
        let mut changed = record;
        changed[5] ^= 1;
        assert!(open(&first, &public, &changed).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_authorization_and_foreign_format_are_rejected_before_keyring_access() {
        let (first, phrase, passphrase) = owner();
        let (second, _, _) = owner();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let other = SigningKey::generate(&mut rand_crypto::rng());
        let public = key.verifying_key().to_bytes();
        let auth = first
            .authorize_device(&phrase, &passphrase, public)
            .unwrap();
        verify_authorization(&first, &key, &auth).unwrap();
        assert!(verify_authorization(&first, &other, &auth).is_err());
        assert!(verify_authorization(&second, &key, &auth).is_err());
        let mut foreign = vec![0u8; HEADER + 128];
        foreign[..6].copy_from_slice(b"DHDC\x00\x01");
        assert!(open(&first, &public, &foreign).is_err());
    }

    #[test]
    fn incorrect_recovery_never_creates_device_file() {
        let (first, _, _) = owner();
        let (_, wrong, passphrase) = owner();
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("device.dhdc");
        assert!(publish(&first, &path, &wrong, &passphrase).is_err());
        assert!(!path.exists());
    }
}
