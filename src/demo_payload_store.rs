//! Explicit offline demo storage. No network listener, tenant keys, runtime,
//! DHT, production namespace, or automatic admission. The local operator
//! supplies an independently trusted exact record hash for each operation.
use crate::demo_payload_auth::{AuthorizedRequest, Operation};
use crate::dhdr_format::{validate_payload, HEADER_LEN, MAX_RECORD};
use crate::owner_file_access::{init_private_directory, open_regular, publish_new_private};
use crate::process_lock::ProcessLock;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

const MARKER_NAME: &str = "demo-payload-store.marker";
const LOCK_NAME: &str = "demo-payload-store.lock";
// Experimental, per-directory limits on committed logical file bytes.
// Not disk block accounting or a production storage tariff.
const MAX_RECORDS: usize = 16;
const MAX_STORE_BYTES: u64 = 4 * MAX_RECORD as u64;
const MARKER: &[u8] = b"DecentralHost/offline-demo-payload-store/v1\n";
pub(super) const USAGE: &str = "init-demo-payload-store <new-private-directory>\n\
    demo-store-payload <private-demo-directory> <private-source> --expect-record-hash <64 hex>\n\
    demo-fetch-payload <private-demo-directory> <new-private-output> --expect-record-hash <64 hex>";

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    open_regular(path, true)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read private demo file")?;
    if bytes.len() > max {
        return Err("demo file exceeds size limit");
    }
    Ok(bytes)
}

pub(super) fn init(root: &Path) -> Result<(), &'static str> {
    // Existing directories are never adopted or repaired.
    init_private_directory(root)?;
    publish_new_private(&root.join(MARKER_NAME), MARKER)?;
    Ok(())
}

fn record_path(root: &Path, pin: &[u8; 32]) -> Result<PathBuf, &'static str> {
    if read_bounded(&root.join(MARKER_NAME), MARKER.len())?.as_slice() != MARKER {
        return Err("invalid offline demo store marker");
    }
    // A caller cannot supply a path component, only a fixed-size digest.
    Ok(root.join(format!("{}.dhdr", hex::encode(pin))))
}

fn load_record(path: &Path, pin: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    let bytes = read_bounded(path, MAX_RECORD)?;
    if blake3::hash(&bytes).as_bytes() != pin {
        return Err("demo payload differs from independently trusted hash");
    }
    validate_payload(&bytes)?;
    Ok(bytes)
}

#[derive(Default)]
struct Usage {
    records: usize,
    bytes: u64,
}

impl Usage {
    fn check_add(&self, len: u64) -> Result<(), &'static str> {
        if self.records >= MAX_RECORDS
            || self
                .bytes
                .checked_add(len)
                .filter(|n| *n <= MAX_STORE_BYTES)
                .is_none()
        {
            return Err("offline demo store quota exceeded");
        }
        Ok(())
    }

    fn add(&mut self, len: u64) -> Result<(), &'static str> {
        self.check_add(len)?;
        self.records += 1;
        self.bytes += len;
        Ok(())
    }
}

// Call only under the store's exclusive process lock. Fail closed on
// unrecognized entries, including abandoned publication temporaries.
// Never delete, repair or silently omit unknown files.
fn measure(root: &Path) -> Result<Usage, &'static str> {
    let mut usage = Usage::default();
    let mut entries = 0usize;
    for entry in std::fs::read_dir(root).map_err(|_| "cannot enumerate demo store")? {
        entries += 1;
        if entries > MAX_RECORDS + 2 {
            return Err("offline demo store contains too many entries");
        }
        let entry = entry.map_err(|_| "cannot inspect demo store entry")?;
        let name = entry.file_name();
        if name == OsStr::new(MARKER_NAME) || name == OsStr::new(LOCK_NAME) {
            continue;
        }
        let name = name.to_str().ok_or("invalid demo store filename")?;
        let digest = name
            .strip_suffix(".dhdr")
            .ok_or("unexpected demo store entry")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid demo store record filename");
        }
        let file = open_regular(&entry.path(), true)?;
        let len = file
            .metadata()
            .map_err(|_| "cannot inspect demo record size")?
            .len();
        if !(HEADER_LEN as u64 + 16..=MAX_RECORD as u64).contains(&len) {
            return Err("invalid stored demo record size");
        }
        usage.add(len)?;
    }
    Ok(usage)
}

// Both local CLI copies and the authorization adapter use the same lock
// and quota. The root must be selected by trusted local configuration.
fn lock_store(root: &Path, pin: &[u8; 32]) -> Result<(ProcessLock, PathBuf, Usage), &'static str> {
    record_path(root, pin)?;
    let lock = ProcessLock::acquire(&root.join(LOCK_NAME))
        .map_err(|_| "cannot acquire exclusive demo store lock")?;
    let slot = record_path(root, pin)?;
    let usage = measure(root)?;
    Ok((lock, slot, usage))
}

/// The future remote adapter can pass only a verified one-shot token and
/// bounded record bytes, never a remote-selected filesystem path.
/// This consumes the token even if publication fails.
pub(super) fn authorized_store(
    root: &Path,
    token: AuthorizedRequest,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let pin = token.record_hash(Operation::Store)?;
    if bytes.len() > MAX_RECORD {
        return Err("demo file exceeds size limit");
    }
    let (_lock, slot, usage) = lock_store(root, &pin)?;
    usage.check_add(bytes.len() as u64)?;
    token.check(Operation::Store, bytes)?;
    publish_new_private(&slot, bytes)
}

/// Read an exact pinned record only under a valid fetch token. The returned
/// bytes are the same buffer checked against the signature scope.
pub(super) fn authorized_fetch(
    root: &Path,
    token: AuthorizedRequest,
) -> Result<Vec<u8>, &'static str> {
    let pin = token.record_hash(Operation::Fetch)?;
    let (_lock, slot, _usage) = lock_store(root, &pin)?;
    let bytes = load_record(&slot, &pin)?;
    token.check(Operation::Fetch, &bytes)?;
    Ok(bytes)
}

fn transfer(root: &Path, file: &Path, pin: &[u8; 32], store: bool) -> Result<(), &'static str> {
    let (_lock, slot, usage) = lock_store(root, pin)?;
    let (source, output) = if store {
        (file, slot.as_path())
    } else {
        (slot.as_path(), file)
    };
    if !store {
        let _parent = crate::owner_file_access::check_private_parent(output)?;
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent =
            std::fs::canonicalize(parent).map_err(|_| "cannot resolve demo output directory")?;
        let root =
            std::fs::canonicalize(root).map_err(|_| "cannot resolve demo store directory")?;
        if parent.starts_with(&root) {
            return Err("demo fetch output must be outside the store");
        }
    }
    let bytes = load_record(source, pin)?;
    if store {
        usage.check_add(bytes.len() as u64)?;
    }
    // The existing private publication primitive never replaces a name.
    // No implicit adoption, overwrite, deletion, or key material.
    publish_new_private(output, &bytes)?;
    Ok(())
}

pub(super) fn run(
    command: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    let root = args.next().ok_or(USAGE)?;
    let root = Path::new(&root);
    if command == "init-demo-payload-store" {
        if args.next().is_some() {
            return Err(USAGE);
        }
        init(root)?;
        println!("Offline demo payload store initialized.");
        return Ok(());
    }
    let store = match command {
        "demo-store-payload" => true,
        "demo-fetch-payload" => false,
        _ => return Err(USAGE),
    };
    let file = args.next().ok_or(USAGE)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-record-hash")) {
        return Err(USAGE);
    }
    let raw = args.next().ok_or(USAGE)?;
    let mut pin = [0; 32];
    hex::decode_to_slice(raw.to_str().ok_or("invalid record hash")?, &mut pin)
        .map_err(|_| "expected 64 hex characters")?;
    if args.next().is_some() {
        return Err(USAGE);
    }
    transfer(root, Path::new(&file), &pin, store)?;
    println!("Pinned DHDR payload copied to new private file. No execution or key release.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhdr_format::MAGIC;

    // Synthetic framing only: a storage host cannot authenticate the tag.
    fn framed() -> Vec<u8> {
        let mut bytes = vec![0; HEADER_LEN + 16 + 3];
        bytes[..6].copy_from_slice(MAGIC);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[79] = 1;
        bytes[88..120].fill(3);
        bytes[120..152].fill(4);
        bytes[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&3u32.to_be_bytes());
        bytes
    }

    #[test]
    fn offline_store_round_trip_and_no_overwrite() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        let source = dir.path().join("source.dhdr");
        let output = dir.path().join("returned.dhdr");
        let bytes = framed();
        let pin = *blake3::hash(&bytes).as_bytes();
        publish_new_private(&source, &bytes).unwrap();
        init(&root).unwrap();
        assert!(init(&root).is_err());
        transfer(&root, &source, &pin, true).unwrap();
        assert!(transfer(&root, &source, &pin, true).is_err());
        transfer(&root, &output, &pin, false).unwrap();
        assert!(transfer(&root, &output, &pin, false).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        assert_eq!(
            std::fs::read(record_path(&root, &pin).unwrap()).unwrap(),
            bytes
        );
        assert_eq!(std::fs::read(source).unwrap(), bytes);
    }

    #[test]
    fn rejects_wrong_hash_wrong_store_and_corrupt_record() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        let source = dir.path().join("source.dhdr");
        let output = dir.path().join("returned.dhdr");
        let bytes = framed();
        let pin = *blake3::hash(&bytes).as_bytes();
        publish_new_private(&source, &bytes).unwrap();
        assert!(transfer(dir.path(), &source, &pin, true).is_err());
        init(&root).unwrap();
        assert!(transfer(&root, &source, &[0; 32], true).is_err());
        assert!(transfer(&root, &output, &pin, false).is_err());
        transfer(&root, &source, &pin, true).unwrap();
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        std::fs::write(record_path(&root, &pin).unwrap(), bad).unwrap();
        assert!(transfer(&root, &output, &pin, false).is_err());
        assert!(!output.exists());
    }

    #[test]
    fn rejects_malformed_payload_even_when_hash_matches() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let original = framed();
        for (i, offset) in [0, 5, 38, 46, 79, 87, HEADER_LEN - 1]
            .into_iter()
            .enumerate()
        {
            let mut bad = original.clone();
            bad[offset] ^= 0xff;
            let file = dir.path().join(format!("{i}.dhdr"));
            publish_new_private(&file, &bad).unwrap();
            let pin = *blake3::hash(&bad).as_bytes();
            assert!(transfer(&root, &file, &pin, true).is_err());
            assert!(!record_path(&root, &pin).unwrap().exists());
        }
        let mut trailing = original;
        trailing.push(0);
        assert!(validate_payload(&trailing).is_err());
        assert!(validate_payload(&trailing[..HEADER_LEN - 1]).is_err());
        assert_eq!(root.read_dir().unwrap().count(), 2);
    }

    #[test]
    fn bounded_read_rejects_excess_and_cli_requires_pin() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("bytes.dhdr");
        publish_new_private(&path, b"123").unwrap();
        assert_eq!(read_bounded(&path, 3).unwrap(), b"123");
        assert!(read_bounded(&path, 2).is_err());
        assert_eq!(
            run(
                "demo-store-payload",
                ["missing", "missing"].into_iter().map(OsString::from)
            ),
            Err(USAGE)
        );
    }

    #[test]
    fn quota_arithmetic_rejects_excess_and_overflow() {
        let mut usage = Usage::default();
        for _ in 0..4 {
            usage.add(MAX_RECORD as u64).unwrap();
        }
        assert_eq!(usage.bytes, MAX_STORE_BYTES);
        assert!(usage.check_add(1).is_err());
        assert!(Usage::default().check_add(u64::MAX).is_err());
        let usage = Usage {
            records: MAX_RECORDS,
            bytes: 0,
        };
        assert!(usage.check_add(1).is_err());
    }

    #[test]
    fn record_count_quota_survives_reopen_and_fetch_stays_available() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let mut first = None;
        for i in 0..=MAX_RECORDS {
            let mut bytes = framed();
            *bytes.last_mut().unwrap() = i as u8;
            let source = dir.path().join(format!("source-{i}.dhdr"));
            publish_new_private(&source, &bytes).unwrap();
            let pin = *blake3::hash(&bytes).as_bytes();
            if i == 0 {
                first = Some(pin);
            }
            let result = transfer(&root, &source, &pin, true);
            if i < MAX_RECORDS {
                result.unwrap();
            } else {
                assert_eq!(result, Err("offline demo store quota exceeded"));
                assert!(!record_path(&root, &pin).unwrap().exists());
            }
        }
        let output = dir.path().join("returned.dhdr");
        transfer(&root, &output, &first.unwrap(), false).unwrap();
        assert_eq!(measure(&root).unwrap().records, MAX_RECORDS);
    }

    #[test]
    fn store_lock_and_unexpected_entries_fail_closed() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let source = dir.path().join("source.dhdr");
        let bytes = framed();
        let pin = *blake3::hash(&bytes).as_bytes();
        publish_new_private(&source, &bytes).unwrap();
        let lock = ProcessLock::acquire(&root.join(LOCK_NAME)).unwrap();
        assert!(transfer(&root, &source, &pin, true).is_err());
        drop(lock);
        transfer(&root, &source, &pin, true).unwrap();
        let inside = root.join("copy.dhdr");
        assert!(transfer(&root, &inside, &pin, false).is_err());
        assert!(!inside.exists());
        let orphan = root.join(".owner-test.pending.dhwe");
        publish_new_private(&orphan, b"partial").unwrap();
        let output = dir.path().join("output.dhdr");
        assert!(transfer(&root, &output, &pin, false).is_err());
        assert!(!output.exists());
        assert!(orphan.exists());
    }

    // These fixtures exercise signed authorization plus actual filesystem I/O.
    // They intentionally do not claim that synthetic DHDR tags authenticate.
    fn authorized(bytes: &[u8], operation: Operation) -> AuthorizedRequest {
        use crate::demo_payload_auth::{PendingRequest, Scope};
        use ed25519_dalek::{Signer, SigningKey};
        use libp2p::{identity::Keypair, PeerId};

        let key = SigningKey::generate(&mut rand_crypto::rng());
        let scope = Scope {
            operation,
            workload_id: [1; 32],
            key_epoch: 1,
            record_hash: *blake3::hash(bytes).as_bytes(),
            record_len: bytes.len() as u32,
            client: PeerId::from(Keypair::generate_ed25519().public()),
            host: PeerId::from(Keypair::generate_ed25519().public()),
            challenge: [0; 32],
        };
        let mut pending = PendingRequest::issue(scope, key.verifying_key().as_bytes()).unwrap();
        let scope = pending.scope().clone();
        let signature = key.sign(&scope.transcript().unwrap()).to_bytes();
        pending
            .authorize(&scope.client, &scope.host, &scope, &signature)
            .unwrap()
    }

    fn scoped_record() -> Vec<u8> {
        let mut bytes = framed();
        bytes[6..38].fill(1);
        bytes
    }

    #[test]
    fn signed_store_and_fetch_preserve_exact_bytes_and_no_clobber() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let bytes = scoped_record();
        authorized_store(&root, authorized(&bytes, Operation::Store), &bytes).unwrap();
        assert!(authorized_store(&root, authorized(&bytes, Operation::Store), &bytes).is_err());
        let returned = authorized_fetch(&root, authorized(&bytes, Operation::Fetch)).unwrap();
        assert_eq!(returned, bytes);
    }

    #[test]
    fn signed_adapter_rejects_wrong_operation_and_tampered_bytes() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let bytes = scoped_record();
        assert!(authorized_store(&root, authorized(&bytes, Operation::Fetch), &bytes).is_err());
        let mut altered = bytes.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(authorized_store(&root, authorized(&bytes, Operation::Store), &altered).is_err());
        let wrong_scope = framed(); // zero workload ID differs from approved scope
        assert!(authorized_store(
            &root,
            authorized(&wrong_scope, Operation::Store),
            &wrong_scope
        )
        .is_err());
        let pin = *blake3::hash(&bytes).as_bytes();
        let slot = record_path(&root, &pin).unwrap();
        assert!(!slot.exists());
        authorized_store(&root, authorized(&bytes, Operation::Store), &bytes).unwrap();
        assert!(authorized_fetch(&root, authorized(&bytes, Operation::Store)).is_err());
        std::fs::write(&slot, altered).unwrap();
        assert!(authorized_fetch(&root, authorized(&bytes, Operation::Fetch)).is_err());
    }

    #[test]
    fn signed_adapter_obeys_same_lock_and_quota_as_local_cli() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        init(&root).unwrap();
        let bytes = scoped_record();
        let lock = ProcessLock::acquire(&root.join(LOCK_NAME)).unwrap();
        assert!(authorized_store(&root, authorized(&bytes, Operation::Store), &bytes).is_err());
        drop(lock);
        for i in 0..MAX_RECORDS {
            let mut item = bytes.clone();
            *item.last_mut().unwrap() = i as u8;
            let source = dir.path().join(format!("local-{i}.dhdr"));
            publish_new_private(&source, &item).unwrap();
            let pin = *blake3::hash(&item).as_bytes();
            transfer(&root, &source, &pin, true).unwrap();
        }
        let mut extra = bytes.clone();
        *extra.last_mut().unwrap() = 0xff;
        assert_eq!(
            authorized_store(&root, authorized(&extra, Operation::Store), &extra),
            Err("offline demo store quota exceeded")
        );
        let mut first = bytes;
        *first.last_mut().unwrap() = 0;
        assert_eq!(
            authorized_fetch(&root, authorized(&first, Operation::Fetch)).unwrap(),
            first
        );
    }
}
