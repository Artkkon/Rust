//! Fresh lab validators. Rust never opens a private key file.
use super::{command, engine, handshake};
use crate::{pins, Id, Machine, LABELS, X, Y};
use std::{fs, path::Path};

// Accept only the exact compact show-validator output of the pinned CLI.
// 32 bytes use 43 base64 digits, two zero padding bits and one '='.
fn public_key(json: &str) -> Option<Id> {
    let encoded = json
        .strip_prefix(r#"{"type":"tendermint/PubKeyEd25519","value":""#)?
        .strip_suffix(r#"="}"#)?;
    if encoded.len() != 43 {
        return None;
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut key = [0; 32];
    let mut bits = 0u16;
    let mut remaining = 0;
    let mut index = 0;
    for digit in encoded.bytes() {
        let n = ALPHABET.iter().position(|b| *b == digit)?;
        bits = (bits << 6) | n as u16;
        remaining += 6;
        if remaining >= 8 {
            remaining -= 8;
            key[index] = (bits >> remaining) as u8;
            index += 1;
        }
    }
    (bits & 3 == 0).then_some(key)
}

fn prepare(exe: &Path, root: &Path) -> ([Id; 5], String) {
    let mut keys = [[0; 32]; 5];
    let mut members = Vec::new();
    for (i, key) in keys.iter_mut().enumerate() {
        let home = root.join(format!("node{i}"));
        fs::create_dir(&home).unwrap();
        assert!(
            command(exe, &home, "init")
                .output()
                .unwrap()
                .status
                .success(),
            "init failed for node{i}"
        );
        let output = command(exe, &home, "show-validator").output().unwrap();
        assert!(output.status.success(), "show-validator failed for node{i}");
        let json = std::str::from_utf8(&output.stdout).unwrap().trim_end();
        *key = public_key(json).expect("unexpected validator public key format");
        members.push(format!(r#"{{"pub_key":{json},"power":"1"}}"#));
    }
    let entries = [(pins(X), LABELS), (pins(Y), LABELS)];
    // Machine validates distinct keys and binds the entire set to the slots.
    let hash: String = Machine::new(&keys, &entries)
        .unwrap()
        .app_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let members = members.join(",");
    let genesis = format!(
        r#"{{"genesis_time":"2023-11-14T22:13:20Z","chain_id":"dh-state","initial_height":"1","validators":[{members}],"app_state":{{"dhas_v1":"{hash}"}}}}"#
    );
    for i in 0..5 {
        let path = root.join(format!("node{i}/config/genesis.json"));
        fs::write(&path, &genesis).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), genesis);
    }
    (keys, hash.to_ascii_uppercase())
}

#[test]
fn validator_lab_key_format() {
    let json = r#"{"type":"tendermint/PubKeyEd25519","value":"6yzxO/euOl9hQWih+wknLTl3HsS4UjcngV5GbK+O4WM="}"#;
    assert!(crate::validators().contains(&public_key(json).unwrap()));
    for invalid in [
        json.replace("WM=", "WN="),
        json.replace("WM=", "W="),
        json.replace("WM=", "W!="),
        json.replace("Ed25519", "Other"),
        format!("{json}x"),
    ] {
        assert!(public_key(&invalid).is_none());
    }
}

#[test]
#[ignore = "requires Go on PATH and DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn validator_lab_handshakes() {
    let exe = engine();
    let dir = tempfile::tempdir().unwrap();
    let (keys, expected) = prepare(&exe, dir.path());
    for i in 0..5 {
        let home = dir.path().join(format!("node{i}"));
        assert_eq!(
            handshake(&exe, &home, &keys, "This node is a validator"),
            expected
        );
        println!("node{i}: validator, height 0, AppHash {expected}");
    }
    dir.close().unwrap();
    println!("PASS: five isolated validator handshakes, shared genesis");
}

#[path = "network.rs"]
mod network;
