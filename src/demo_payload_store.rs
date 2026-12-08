//! Explicit offline demo storage. No network listener, tenant keys, runtime,
//! DHT, production namespace, or automatic admission. The local operator
//! supplies an independently trusted exact record hash for each operation.
use crate::dhdr_format::{validate_payload, MAX_RECORD};
use crate::owner_file_access::{init_private_directory, open_regular, publish_new_private};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

const MARKER_NAME: &str = "demo-payload-store.marker";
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

fn init(root: &Path) -> Result<(), &'static str> {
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

fn transfer(root: &Path, file: &Path, pin: &[u8; 32], store: bool) -> Result<(), &'static str> {
    let slot = record_path(root, pin)?;
    let (source, output) = if store { (file, slot.as_path()) } else { (slot.as_path(), file) };
    let bytes = load_record(source, pin)?;
    // The existing private publication primitive never replaces a name.
    // No implicit adoption, overwrite, deletion, or key material.
    publish_new_private(output, &bytes)?;
    Ok(())
}

pub(super) fn run(command: &str, mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let root = args.next().ok_or(USAGE)?;
    let root = Path::new(&root);
    if command == "init-demo-payload-store" {
        if args.next().is_some() { return Err(USAGE); }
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
    if args.next().is_some() { return Err(USAGE); }
    transfer(root, Path::new(&file), &pin, store)?;
    println!("Pinned DHDR payload copied to new private file. No execution or key release.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhdr_format::{HEADER_LEN, MAGIC};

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
        assert_eq!(std::fs::read(record_path(&root, &pin).unwrap()).unwrap(), bytes);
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
        assert!(transfer(&root, &source, &[0;32], true).is_err());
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
        for (i, offset) in [0, 5, 38, 46, 79, 87, HEADER_LEN-1].into_iter().enumerate() {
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
        assert!(validate_payload(&trailing[..HEADER_LEN-1]).is_err());
        assert_eq!(root.read_dir().unwrap().count(), 1);
    }

    #[test]
    fn bounded_read_rejects_excess_and_cli_requires_pin() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("bytes.dhdr");
        publish_new_private(&path, b"123").unwrap();
        assert_eq!(read_bounded(&path, 3).unwrap(), b"123");
        assert!(read_bounded(&path, 2).is_err());
        assert_eq!(run("demo-store-payload", ["missing", "missing"].into_iter().map(OsString::from)), Err(USAGE));
    }
}
