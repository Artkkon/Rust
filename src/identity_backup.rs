//! Portable node-key backup, independent of OS custody. Not a tenant
//! recovery phrase, reputation backup, or password-based format.
use crate::identity::{self, NodeIdentity};
use crate::identity_restore_intent::{self as restore_intent, Mode};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::SigningKey;
use libp2p::PeerId;
use rand::{rngs::OsRng, RngCore};
use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error + Send + Sync>;
const MAGIC: &[u8; 6] = b"DHNB\x00\x01";
const HEADER: usize = 6 + 24;
const LENGTH: usize = HEADER + 32 + 16;
const DOMAIN: &str = "DecentralHost Node Identity Portable Backup v1";
pub(super) const EXPORT_USAGE: &str =
    "export-node-identity <instance-id> <backup.dhnb> --expect-peer-id <trusted-peer-id>";
pub(super) const VERIFY_USAGE: &str =
    "verify-node-identity-backup <backup.dhnb> --expect-peer-id <trusted-peer-id>";
pub(super) const RESTORE_USAGE: &str = "restore-node-identity-backup <instance-id> <backup.dhnb> --expect-peer-id <trusted-peer-id> [Linux only: --scope <system|user> --with-key <host|host+tpm2>]";

fn peer(key: &SigningKey) -> Result<PeerId, Error> {
    let identity = NodeIdentity {
        signing_key: key.clone(),
    };
    Ok(PeerId::from(identity.to_libp2p_keypair()?.public()))
}

fn cipher(code: &[u8; 32]) -> Result<XChaCha20Poly1305, Error> {
    let derived = Zeroizing::new(blake3::derive_key(DOMAIN, code));
    XChaCha20Poly1305::new_from_slice(&derived[..]).map_err(|_| "invalid backup key".into())
}

fn seal(key: &SigningKey, code: &[u8; 32]) -> Result<[u8; LENGTH], Error> {
    let mut record = [0u8; LENGTH];
    record[..6].copy_from_slice(MAGIC);
    OsRng
        .try_fill_bytes(&mut record[6..HEADER])
        .map_err(|_| "backup nonce generation failed")?;
    let mut seed = Zeroizing::new(key.to_bytes());
    let tag = cipher(code)?
        .encrypt_in_place_detached(
            XNonce::from_slice(&record[6..HEADER]),
            &record[..HEADER],
            &mut seed[..],
        )
        .map_err(|_| "backup encryption failed")?;
    record[HEADER..HEADER + 32].copy_from_slice(&seed[..]);
    record[HEADER + 32..].copy_from_slice(&tag);
    Ok(record)
}

fn open(record: &[u8], code: &[u8; 32], expected: &PeerId) -> Result<SigningKey, Error> {
    if record.len() != LENGTH || !record.starts_with(MAGIC) {
        return Err("unsupported or malformed node identity backup".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&record[HEADER..HEADER + 32]);
    cipher(code)?
        .decrypt_in_place_detached(
            XNonce::from_slice(&record[6..HEADER]),
            &record[..HEADER],
            &mut seed[..],
            Tag::from_slice(&record[HEADER + 32..]),
        )
        .map_err(|_| "backup authentication failed (wrong recovery code or damaged file)")?;
    let key = SigningKey::from_bytes(&seed);
    if &peer(&key)? != expected {
        return Err("backup identity does not match independently trusted PeerId".into());
    }
    Ok(key)
}

fn parse_code(input: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut code = Zeroizing::new([0u8; 32]);
    if input.len() != 64 || hex::decode_to_slice(input, &mut code[..]).is_err() {
        return Err("recovery code must be exactly 64 hexadecimal characters".into());
    }
    Ok(code)
}

fn require_terminal() -> Result<(), Error> {
    use std::io::{stderr, stdin, stdout};
    if !stdin().is_terminal() || !stdout().is_terminal() || !stderr().is_terminal() {
        return Err("node backup operations require a trusted interactive terminal".into());
    }
    Ok(())
}

fn prompt_code(prompt: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let input = Zeroizing::new(rpassword::prompt_password(prompt)?);
    parse_code(&input)
}

fn generate_confirmed_code() -> Result<Zeroizing<[u8; 32]>, Error> {
    require_terminal()?;
    let mut code = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut code[..])
        .map_err(|_| "backup recovery entropy unavailable")?;
    let display = Zeroizing::new(hex::encode(&code[..]));
    // Sole explicit secret display, not a log. The user must save the code
    // separately before publication. Terminal recording/scrollback is trusted.
    println!("Record this one-time displayed recovery code offline, separately from the backup:");
    println!("{}", display.as_str());
    std::io::stdout().flush()?;
    let confirmed = prompt_code("Re-enter the recovery code (hidden): ")?;
    if confirmed[..] != code[..] {
        return Err("recovery code confirmation failed; no backup created".into());
    }
    Ok(code)
}

fn read_record(path: &Path) -> Result<Vec<u8>, Error> {
    let file = crate::owner_file_access::open_regular(path, true)?;
    let mut record = Vec::new();
    file.take((LENGTH + 1) as u64).read_to_end(&mut record)?;
    if record.len() != LENGTH || !record.starts_with(MAGIC) {
        return Err("unsupported or malformed node identity backup".into());
    }
    Ok(record)
}

pub(super) fn existing(root: &Path, instance: &str) -> Result<SigningKey, Error> {
    identity::validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("node state root must be absolute".into());
    }
    if let Some(intent) = restore_intent::read(root, instance)? {
        return restore_intent::load(root, instance, &intent);
    }
    let directory = root.join(format!("node-{instance}"));
    #[cfg(windows)]
    {
        identity::read_dpapi(instance, &directory.join(identity::DPAPI_FILE))
    }
    #[cfg(target_os = "linux")]
    {
        let backend = std::env::var_os("DH_NODE_IDENTITY_BACKEND");
        let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
        if let Some(key) = crate::identity_systemd::load_if_bound(
            instance,
            &directory,
            backend.as_deref(),
            creds.as_deref().map(Path::new),
        )? {
            return Ok(key);
        }
        // Explicit export of an already-existing private raw Linux identity.
        // Never create a key, import a legacy key, or downgrade a bound key.
        identity::read_signing_key(&directory.join("identity.ed25519"))
    }
}

fn export(path: &Path, key: &SigningKey, expected: &PeerId, code: &[u8; 32]) -> Result<(), Error> {
    if &peer(key)? != expected {
        return Err("existing key differs from trusted PeerId".into());
    }
    let record = seal(key, code)?;
    open(&record, code, expected)?;
    crate::owner_file_access::publish_new_private(path, &record)?;
    open(&read_record(path)?, code, expected)?;
    Ok(())
}

fn take_text(
    args: &mut impl Iterator<Item = OsString>,
    usage: &'static str,
) -> Result<String, Error> {
    Ok(args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or(usage)?)
}
fn take_path(
    args: &mut impl Iterator<Item = OsString>,
    usage: &'static str,
) -> Result<PathBuf, Error> {
    Ok(PathBuf::from(args.next().ok_or(usage)?))
}
fn take_peer(
    args: &mut impl Iterator<Item = OsString>,
    usage: &'static str,
) -> Result<PeerId, Error> {
    if args.next().as_deref() != Some(OsStr::new("--expect-peer-id")) {
        return Err(usage.into());
    }
    Ok(take_text(args, usage)?.parse()?)
}

pub(super) fn run_export(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let instance = take_text(&mut args, EXPORT_USAGE)?;
    identity::validate_instance_id(&instance)?;
    let path = take_path(&mut args, EXPORT_USAGE)?;
    let expected = take_peer(&mut args, EXPORT_USAGE)?;
    if args.next().is_some() {
        return Err(EXPORT_USAGE.into());
    }
    require_terminal()?;
    if identity::exists_checked(&path)? {
        return Err("backup destination already exists".into());
    }
    crate::owner_file_access::check_private_parent(&path)?;
    let key = existing(&crate::host_offer_store::node_state_directory()?, &instance)?;
    if peer(&key)? != expected {
        return Err("existing key differs from trusted PeerId".into());
    }
    let code = generate_confirmed_code()?;
    export(&path, &key, &expected, &code)?;
    println!("Encrypted backup saved and verified for PeerId {expected}");
    Ok(())
}

pub(super) fn run_verify(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let path = take_path(&mut args, VERIFY_USAGE)?;
    let expected = take_peer(&mut args, VERIFY_USAGE)?;
    if args.next().is_some() {
        return Err(VERIFY_USAGE.into());
    }
    require_terminal()?;
    let record = read_record(&path)?;
    let code = prompt_code("Backup recovery code (hidden): ")?;
    open(&record, &code, &expected)?;
    println!("Backup verified for PeerId {expected}; no identity installed.");
    Ok(())
}

fn restore_directory(root: &Path, instance: &str, legacy: &Path) -> Result<PathBuf, Error> {
    identity::validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("node state root must be absolute".into());
    }
    let directory = root.join(format!("node-{instance}"));
    if identity::exists_checked(legacy)? {
        return Err("legacy key exists; restore refused".into());
    }
    let intent = restore_intent::read(root, instance)?;
    if identity::exists_checked(&directory)? && intent.is_none() {
        return Err("restore requires an unused destination or its existing restore intent".into());
    }
    Ok(directory)
}

fn restore_record(
    root: &Path,
    instance: &str,
    legacy: &Path,
    record: &[u8],
    code: &[u8; 32],
    expected: &PeerId,
    mode: Mode,
    install: impl FnOnce(&Path, &SigningKey) -> Result<(), Error>,
) -> Result<(), Error> {
    let directory = restore_directory(root, instance, legacy)?;
    let key = open(record, code, expected)?;
    // Persist the intent before creating or modifying the destination.
    // Retry must authenticate the same backup and match the original mode.
    restore_intent::reserve(root, instance, record, expected, mode, legacy)?;
    if !identity::exists_checked(&directory)? {
        crate::owner_file_access::init_private_directory(&directory)?;
    }
    crate::owner_file_access::check_private_parent(&directory.join("restore-probe"))?;
    if identity::exists_checked(&directory.join("identity.ed25519"))? {
        return Err(
            "unexpected raw identity in restore destination; preserve it for inspection".into(),
        );
    }
    install(&directory, &key)?;
    Ok(())
}

pub(super) fn run_restore(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let instance = take_text(&mut args, RESTORE_USAGE)?;
    identity::validate_instance_id(&instance)?;
    let path = take_path(&mut args, RESTORE_USAGE)?;
    let expected = take_peer(&mut args, RESTORE_USAGE)?;
    #[cfg(target_os = "linux")]
    let (scope, protection) = {
        use crate::identity_systemd_prepare::{Protection, Scope};
        if args.next().as_deref() != Some(OsStr::new("--scope")) {
            return Err(RESTORE_USAGE.into());
        }
        let scope = match take_text(&mut args, RESTORE_USAGE)?.as_str() {
            "system" => Scope::System,
            "user" => Scope::User,
            _ => return Err(RESTORE_USAGE.into()),
        };
        if args.next().as_deref() != Some(OsStr::new("--with-key")) {
            return Err(RESTORE_USAGE.into());
        }
        let protection = match take_text(&mut args, RESTORE_USAGE)?.as_str() {
            "host" => Protection::Host,
            "host+tpm2" => Protection::HostTpm,
            _ => return Err(RESTORE_USAGE.into()),
        };
        (scope, protection)
    };
    if args.next().is_some() {
        return Err(RESTORE_USAGE.into());
    }
    require_terminal()?;
    let root = crate::host_offer_store::node_state_directory()?;
    let legacy = PathBuf::from(format!("node_{instance}.key"));
    restore_directory(&root, &instance, &legacy)?;
    let record = read_record(&path)?;
    let code = prompt_code("Backup recovery code (hidden): ")?;
    #[cfg(windows)]
    let mode = Mode::Dpapi;
    #[cfg(target_os = "linux")]
    let mode = {
        use crate::identity_systemd_prepare::{Protection, Scope};
        match (scope, protection) {
            (Scope::System, Protection::Host) => Mode::SystemHost,
            (Scope::System, Protection::HostTpm) => Mode::SystemTpm,
            (Scope::User, Protection::Host) => Mode::UserHost,
            (Scope::User, Protection::HostTpm) => Mode::UserTpm,
        }
    };
    let result = restore_record(
        &root,
        &instance,
        &legacy,
        &record,
        &code,
        &expected,
        mode,
        |dir, key| {
            #[cfg(windows)]
            {
                let target = dir.join(identity::DPAPI_FILE);
                if identity::exists_checked(&target)? {
                    let saved = identity::read_dpapi(&instance, &target)?;
                    restore_intent::verify_key(&saved, &expected)?;
                    return Ok(());
                }
                identity::publish_dpapi(&instance, &target, key)
            }
            #[cfg(target_os = "linux")]
            {
                let target = dir.join(crate::identity_systemd::PREPARED);
                if identity::exists_checked(&dir.join("identity.systemd-peer"))? {
                    if crate::identity_systemd::read_pin(&instance, dir)? != expected {
                        return Err("existing service binding conflicts with restore PeerId".into());
                    }
                    if !identity::exists_checked(&target)? {
                        return Err(
                            "bound restore credential missing; preserve state for inspection"
                                .into(),
                        );
                    }
                }
                if identity::exists_checked(&target)? {
                    return crate::identity_systemd_prepare::verify_prepared(
                        &instance, scope, protection, &target, key,
                    );
                }
                let encrypted =
                    crate::identity_systemd_prepare::protect(&instance, scope, protection, key)?;
                crate::owner_file_access::publish_new_private(&target, &encrypted)?;
                let mut saved = Vec::new();
                crate::owner_file_access::open_regular(&target, true)?
                    .take((16 * 1024 + 1) as u64)
                    .read_to_end(&mut saved)?;
                if saved != encrypted {
                    return Err("restored credential differs from prepared bytes".into());
                }
                Ok(())
            }
        },
    );
    if let Err(error) = result {
        return Err(format!("Restore failed: {error}; preserve backup and partial state. Resume using the same backup, PeerId and protection mode after inspection.").into());
    }
    println!("Restored PeerId {expected}; original backup preserved.");
    #[cfg(target_os = "linux")]
    println!("Not activated: configure LoadCredentialEncrypted and bind-node-identity-systemd with the trusted PeerId.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn local_mode() -> Mode {
        #[cfg(windows)]
        {
            Mode::Dpapi
        }
        #[cfg(target_os = "linux")]
        {
            Mode::SystemHost
        }
    }

    #[test]
    fn backup_authentication_binds_every_byte_and_peer() {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let expected = peer(&key).unwrap();
        let other = peer(&SigningKey::generate(&mut rand_crypto::rng())).unwrap();
        let mut code = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut code[..]);
        let record = seal(&key, &code).unwrap();
        assert_ne!(record, seal(&key, &code).unwrap());
        assert_eq!(
            open(&record, &code, &expected).unwrap().to_bytes(),
            key.to_bytes()
        );
        assert!(open(&record, &code, &other).is_err());
        let mut wrong = Zeroizing::new(*code);
        wrong[0] ^= 1;
        assert!(open(&record, &wrong, &expected).is_err());
        for index in 0..LENGTH {
            let mut changed = record;
            changed[index] ^= 1;
            assert!(open(&changed, &code, &expected).is_err());
        }
        assert!(open(&record[..LENGTH - 1], &code, &expected).is_err());
        let mut extra = record.to_vec();
        extra.push(0);
        assert!(open(&extra, &code, &expected).is_err());
        assert!(parse_code("short").is_err());
    }

    #[test]
    fn export_never_replaces_existing_backup() {
        let root = crate::owner_file_access::private_test_dir();
        let path = root.path().join("node.dhnb");
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let expected = peer(&key).unwrap();
        let code = Zeroizing::new([71u8; 32]);
        export(&path, &key, &expected, &code).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(export(&path, &key, &expected, &code).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn restore_checks_peer_before_creating_state_and_resumes_after_failure() {
        let root = crate::owner_file_access::private_test_dir();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let expected = peer(&key).unwrap();
        let other = peer(&SigningKey::generate(&mut rand_crypto::rng())).unwrap();
        let code = Zeroizing::new([72u8; 32]);
        let record = seal(&key, &code).unwrap();
        let legacy = root.path().join("legacy.key");
        let directory = root.path().join("node-9002");
        assert!(restore_record(
            root.path(),
            "9002",
            &legacy,
            &record,
            &code,
            &other,
            local_mode(),
            |_, _| panic!("must not install")
        )
        .is_err());
        assert!(!directory.exists());
        assert!(restore_intent::read(root.path(), "9002").unwrap().is_none());
        assert!(restore_record(
            root.path(),
            "9002",
            &legacy,
            &record,
            &code,
            &expected,
            local_mode(),
            |_, _| Err("injected interruption after directory creation".into())
        )
        .is_err());
        assert!(directory.exists());
        assert!(
            NodeIdentity::load_or_generate_in_state_directory("9002", &legacy, root.path())
                .is_err()
        );
        assert!(!directory.join("identity.ed25519").exists());
        #[cfg(windows)]
        assert!(!directory.join(identity::DPAPI_FILE).exists());
        restore_record(
            root.path(),
            "9002",
            &legacy,
            &record,
            &code,
            &expected,
            local_mode(),
            |dir, recovered| {
                assert_eq!(peer(recovered)?, expected);
                crate::owner_file_access::publish_new_private(&dir.join("marker"), b"preserve")?;
                Ok(())
            },
        )
        .unwrap();
        let different_record = seal(&key, &code).unwrap();
        assert!(restore_record(
            root.path(),
            "9002",
            &legacy,
            &different_record,
            &code,
            &expected,
            local_mode(),
            |_, _| panic!("must not install")
        )
        .is_err());
        restore_record(
            root.path(),
            "9002",
            &legacy,
            &record,
            &code,
            &expected,
            local_mode(),
            |dir, _| {
                assert_eq!(fs::read(dir.join("marker")).unwrap(), b"preserve");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(fs::read(directory.join("marker")).unwrap(), b"preserve");
    }

    #[cfg(windows)]
    #[test]
    fn restored_identity_is_wrapped_with_dpapi_for_new_instance() {
        let root = crate::owner_file_access::private_test_dir();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let expected = peer(&key).unwrap();
        let code = Zeroizing::new([73u8; 32]);
        let record = seal(&key, &code).unwrap();
        restore_record(
            root.path(),
            "9002",
            &root.path().join("legacy.key"),
            &record,
            &code,
            &expected,
            Mode::Dpapi,
            |dir, recovered| {
                identity::publish_dpapi("9002", &dir.join(identity::DPAPI_FILE), recovered)
            },
        )
        .unwrap();
        let directory = root.path().join("node-9002");
        assert!(!directory.join("identity.ed25519").exists());
        let loaded = identity::read_dpapi("9002", &directory.join(identity::DPAPI_FILE)).unwrap();
        assert_eq!(peer(&loaded).unwrap(), expected);
        let running = NodeIdentity::load_or_generate_in_state_directory(
            "9002",
            &root.path().join("legacy.key"),
            root.path(),
        )
        .unwrap();
        assert_eq!(peer(&running.signing_key).unwrap(), expected);
        // Even total loss of the destination directory cannot rekey the
        // restored instance while its durable intent remains.
        fs::remove_dir_all(&directory).unwrap();
        assert!(NodeIdentity::load_or_generate_in_state_directory(
            "9002",
            &root.path().join("legacy.key"),
            root.path()
        )
        .is_err());
        assert!(!directory.exists());
    }
}
