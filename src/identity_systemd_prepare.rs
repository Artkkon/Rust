//! Offline systemd credential preparation. No service is started here.
//! The system's trusted systemd-creds program performs cryptography.
//! The seed travels through anonymous pipes, never argv or a plaintext file.
use crate::{identity, identity_systemd};
use ed25519_dalek::SigningKey;
use libp2p::PeerId;
use rand::rngs::OsRng;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error + Send + Sync>;
const MAX_ENCRYPTED: usize = 16 * 1024;
pub(super) const USAGE: &str =
    "prepare-node-identity-systemd <instance-id> --scope <system|user> --with-key <host|host+tpm2> (--new | --expect-peer-id <trusted-peer-id>)";

#[derive(Clone, Copy)]
pub(super) enum Scope {
    System,
    User,
}

#[derive(Clone, Copy)]
pub(super) enum Protection {
    Host,
    HostTpm,
}

enum Source {
    New,
    Existing(PeerId),
}

fn parse(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(String, Scope, Protection, Source), Error> {
    let instance = args
        .next()
        .and_then(|a| a.into_string().ok())
        .ok_or(USAGE)?;
    identity::validate_instance_id(&instance)?;
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--scope")) {
        return Err(USAGE.into());
    }
    let scope = match args.next().and_then(|a| a.into_string().ok()).as_deref() {
        Some("system") => Scope::System,
        Some("user") => Scope::User,
        _ => return Err(USAGE.into()),
    };
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--with-key")) {
        return Err(USAGE.into());
    }
    let protection = match args.next().and_then(|a| a.into_string().ok()).as_deref() {
        Some("host") => Protection::Host,
        Some("host+tpm2") => Protection::HostTpm,
        _ => return Err(USAGE.into()),
    };
    let source = match args.next().and_then(|a| a.into_string().ok()).as_deref() {
        Some("--new") => Source::New,
        Some("--expect-peer-id") => Source::Existing(
            args.next()
                .and_then(|a| a.into_string().ok())
                .ok_or(USAGE)?
                .parse()?,
        ),
        _ => return Err(USAGE.into()),
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    Ok((instance, scope, protection, source))
}

/// Invoke only the trusted distro binary, not a PATH-selected program.
/// A clean environment prevents optional environment-controlled crypto
/// policies and debug logging from being inherited. Some distro user
/// credential configurations may need further IPC integration.
fn transform(
    instance: &str,
    scope: Scope,
    protection: Protection,
    encrypt: bool,
    input: &[u8],
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut command = Command::new("/usr/bin/systemd-creds");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
    if matches!(scope, Scope::User) {
        command.arg("--user");
    }
    command.arg(format!("--name=decentralhost-node-{instance}"));
    if encrypt {
        command.arg(match protection {
            Protection::Host => "--with-key=host",
            Protection::HostTpm => "--with-key=host+tpm2",
        });
    } else {
        command.arg("--newline=no");
    }
    command
        .arg(if encrypt { "encrypt" } else { "decrypt" })
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|_| "cannot start trusted /usr/bin/systemd-creds")?;
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("systemd-creds pipe setup failed".into());
    };
    std::thread::scope(|scope| {
        // Read and write concurrently so a full pipe cannot deadlock the
        // normal transformation. Output is bounded and wiped on drop.
        let writer = scope.spawn(move || stdin.write_all(input));
        let mut output = Zeroizing::new(Vec::with_capacity(limit + 1));
        let read = stdout.take((limit + 1) as u64).read_to_end(&mut output);
        let invalid = read.is_err() || output.len() > limit;
        if invalid {
            let _ = child.kill();
        }
        let status = child.wait();
        let written = writer.join().map_err(|_| "credential pipe writer failed")?;
        if invalid || written.is_err() || !status?.success() || output.is_empty() {
            return Err("systemd-creds transformation failed; no credential published".into());
        }
        Ok(output)
    })
}

pub(super) fn protect(
    instance: &str,
    scope: Scope,
    protection: Protection,
    key: &SigningKey,
) -> Result<Vec<u8>, Error> {
    let seed = Zeroizing::new(key.to_bytes());
    let encrypted = transform(instance, scope, protection, true, &seed[..], MAX_ENCRYPTED)?;
    // systemd-creds encrypt emits Base64, optionally with line breaks.
    if encrypted.len() <= 64
        || !encrypted
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'/' | b'=' | b'\r' | b'\n'))
    {
        return Err("unexpected encrypted credential representation".into());
    }
    let decoded = transform(instance, scope, protection, false, &encrypted[..], 32)?;
    if decoded.as_slice() != &seed[..] {
        return Err("systemd credential round trip did not preserve the seed".into());
    }
    Ok(encrypted.to_vec())
}

/// Revalidate an already-published credential on restore retry. Never
/// overwrite it or regenerate ciphertext merely to complete the retry.
pub(super) fn verify_prepared(
    instance: &str,
    scope: Scope,
    protection: Protection,
    path: &Path,
    key: &SigningKey,
) -> Result<(), Error> {
    let file = crate::owner_file_access::open_regular(path, true)?;
    let mut encrypted = Vec::new();
    file.take((MAX_ENCRYPTED + 1) as u64)
        .read_to_end(&mut encrypted)?;
    if encrypted.is_empty() || encrypted.len() > MAX_ENCRYPTED {
        return Err("invalid prepared credential length".into());
    }
    let decoded = transform(instance, scope, protection, false, &encrypted, 32)?;
    let seed = Zeroizing::new(key.to_bytes());
    if decoded.as_slice() != &seed[..] {
        return Err("existing prepared credential conflicts with recovered key".into());
    }
    Ok(())
}

fn prepare(
    root: &Path,
    instance: &str,
    legacy: &Path,
    source: Source,
    seal: impl FnOnce(&SigningKey) -> Result<Vec<u8>, Error>,
) -> Result<PeerId, Error> {
    identity::validate_instance_id(instance)?;
    if !root.is_absolute() {
        return Err("node state root must be absolute".into());
    }
    if crate::identity_restore_intent::read(root, instance)?.is_some() {
        return Err("restore intent exists; resume the backup restore command instead".into());
    }
    let directory = root.join(format!("node-{instance}"));
    let destination = directory.join(identity_systemd::PREPARED);
    let raw = directory.join("identity.ed25519");
    if identity::exists_checked(&destination)?
        || identity::exists_checked(&directory.join("identity.systemd-peer"))?
    {
        return Err("existing prepared or bound identity; preserve it, do not overwrite".into());
    }
    let key = match source {
        Source::New => {
            if identity::exists_checked(&directory)? || identity::exists_checked(legacy)? {
                return Err("new identity requires an unused instance and no legacy key".into());
            }
            SigningKey::generate(&mut rand_crypto::rng())
        }
        Source::Existing(expected) => {
            let path = if identity::exists_checked(&raw)? {
                raw.as_path()
            } else {
                legacy
            };
            let key = identity::read_signing_key(path)?;
            if identity_systemd::peer(&key)? != expected {
                return Err("raw identity does not match independently trusted PeerId".into());
            }
            if identity::exists_checked(legacy)?
                && identity_systemd::peer(&identity::read_signing_key(legacy)?)? != expected
            {
                return Err("legacy identity conflicts with trusted PeerId".into());
            }
            key
        }
    };
    let expected = identity_systemd::peer(&key)?;
    let encrypted = seal(&key)?;
    if encrypted.is_empty() || encrypted.len() > MAX_ENCRYPTED {
        return Err("invalid encrypted credential length".into());
    }
    identity::ensure_state_root(root)?;
    if !identity::exists_checked(&directory)? {
        crate::owner_file_access::init_private_directory(&directory)?;
    }
    crate::owner_file_access::publish_new_private(&destination, &encrypted)?;
    let file = crate::owner_file_access::open_regular(&destination, true)?;
    let mut saved = Vec::new();
    file.take((MAX_ENCRYPTED + 1) as u64)
        .read_to_end(&mut saved)?;
    if saved != encrypted {
        return Err("published credential differs; preserve it for inspection".into());
    }
    Ok(expected)
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let (instance, scope, protection, source) = parse(&mut args)?;
    let root = crate::host_offer_store::node_state_directory()?;
    let legacy = std::path::PathBuf::from(format!("node_{instance}.key"));
    let expected = prepare(&root, &instance, &legacy, source, |key| {
        protect(&instance, scope, protection, key)
    })?;
    println!("Prepared encrypted credential for PeerId {expected}");
    println!(
        "Credential: {:?}",
        root.join(format!("node-{instance}"))
            .join(identity_systemd::PREPARED)
    );
    println!("Not activated: configure LoadCredentialEncrypted and bind with this trusted PeerId.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn new_preparation_never_publishes_raw_key_or_overwrites() {
        let root = crate::owner_file_access::private_test_dir();
        let legacy = root.path().join("legacy.key");
        let fake = vec![b'X'; 128];
        let peer = prepare(root.path(), "9001", &legacy, Source::New, |_| {
            Ok(fake.clone())
        })
        .unwrap();
        let directory = root.path().join("node-9001");
        assert!(!directory.join("identity.ed25519").exists());
        assert_eq!(
            fs::read(directory.join(identity_systemd::PREPARED)).unwrap(),
            fake
        );
        assert!(identity_systemd::load_if_bound("9001", &directory, None, None).is_err());
        assert!(
            prepare(root.path(), "9001", &legacy, Source::New, |_| panic!(
                "must not seal"
            ))
            .is_err()
        );
        assert!(!peer.to_string().is_empty());
    }

    #[test]
    fn migration_requires_pin_and_preserves_source_on_failure() {
        let root = crate::owner_file_access::private_test_dir();
        let legacy = root.path().join("legacy.key");
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let seed = Zeroizing::new(key.to_bytes());
        crate::owner_file_access::publish_new_private(&legacy, &seed[..]).unwrap();
        let expected = identity_systemd::peer(&key).unwrap();
        let wrong = identity_systemd::peer(&SigningKey::generate(&mut rand_crypto::rng())).unwrap();
        assert!(prepare(
            root.path(),
            "9001",
            &legacy,
            Source::Existing(wrong),
            |_| panic!("must not seal")
        )
        .is_err());
        assert!(prepare(
            root.path(),
            "9001",
            &legacy,
            Source::Existing(expected.clone()),
            |_| Err("injected encryption failure".into())
        )
        .is_err());
        assert!(!root.path().join("node-9001").exists());
        let actual = prepare(
            root.path(),
            "9001",
            &legacy,
            Source::Existing(expected.clone()),
            |candidate| {
                assert_eq!(candidate.verifying_key(), key.verifying_key());
                Ok(vec![b'X'; 128])
            },
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(fs::read(&legacy).unwrap().as_slice(), &seed[..]);
    }

    #[test]
    fn only_explicit_safe_encryption_modes_are_accepted() {
        for mode in ["null", "auto", "auto-initrd", "tpm2", "invalid"] {
            let args = ["9001", "--scope", "system", "--with-key", mode, "--new"];
            assert!(parse(args.into_iter().map(OsString::from)).is_err());
        }
        let args = ["9001", "--scope", "user", "--with-key", "host", "--new"];
        assert!(parse(args.into_iter().map(OsString::from)).is_ok());
    }
}
