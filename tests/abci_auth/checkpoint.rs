use super::{
    fixture, pins_text,
    preview::{config, KEYS, LABELS},
    signed, unsigned,
};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

// Independent one-slot DHAS vectors shared with the preview tests.
const REPLACE: &str = "f437a3d4674ede3bce35066107b4115b386c1942a71548c31993433bc85ca9e9";
const CANCEL: &str = "9c595ddb6662b32bee628ad99ee369a61ef839ea528671e82d3281a27c8420cc";
const STATE: &str = "store/state.dhac";

fn setup(replace: bool) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let p = fixture();
    fs::write(dir.path().join("pins"), pins_text(&p)).unwrap();
    fs::write(dir.path().join("config"), config(KEYS, LABELS)).unwrap();
    fs::write(dir.path().join("tx"), signed(unsigned(&p, replace))).unwrap();
    dir
}

fn invoke(root: &Path, mode: &str, block: u8, hash: &str, ok: bool) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust"));
    cmd.current_dir(root)
        .args(["demo-dhax-checkpoint", mode, "pins", "config", "store"])
        .arg(format!("{block:02x}").repeat(32))
        .arg(hash);
    if mode == "save" {
        cmd.arg("tx");
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(if ok { 0 } else { 1 }), "{out:?}");
    if ok {
        assert!(out.stderr.is_empty());
        assert!(std::str::from_utf8(&out.stdout)
            .unwrap()
            .contains("height 1. No activation."));
    } else {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
}

#[test]
fn separate_process_reopens_both_actions_without_transaction() {
    for (replace, hash) in [(true, REPLACE), (false, CANCEL)] {
        let dir = setup(replace);
        let root = dir.path();
        invoke(root, "save", 12, hash, true);
        let saved = fs::read(root.join(STATE)).unwrap();
        assert_eq!(saved.len(), 384);
        assert_eq!(&saved[..5], b"DHAC\x01");
        assert_eq!(&saved[5..37], &[12; 32]);
        fs::remove_file(root.join("tx")).unwrap();
        invoke(root, "check", 12, hash, true);
        assert_eq!(fs::read(root.join(STATE)).unwrap(), saved);
    }
}

#[test]
fn invalid_operation_or_head_never_creates_store() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "check", 12, REPLACE, false);
    invoke(root, "save", 0, REPLACE, false);
    invoke(root, "save", 12, CANCEL, false);
    let mut tx = fs::read(root.join("tx")).unwrap();
    *tx.last_mut().unwrap() ^= 1;
    fs::write(root.join("tx"), tx).unwrap();
    invoke(root, "save", 12, REPLACE, false);
    assert!(!root.join("store").exists());
}

#[test]
fn conflicting_pins_or_second_save_preserve_checkpoint() {
    let dir = setup(true);
    let root = dir.path();
    invoke(root, "save", 12, REPLACE, true);
    let saved = fs::read(root.join(STATE)).unwrap();
    invoke(root, "save", 13, REPLACE, false);
    invoke(root, "check", 13, REPLACE, false);
    invoke(root, "check", 12, CANCEL, false);
    fs::write(root.join("config"), config([60, 51, 52, 53, 54], LABELS)).unwrap();
    invoke(root, "check", 12, REPLACE, false);
    assert_eq!(fs::read(root.join(STATE)).unwrap(), saved);
}

#[test]
fn locked_or_torn_state_cannot_be_reset() {
    let dir = setup(false);
    let root = dir.path();
    invoke(root, "save", 12, CANCEL, true);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("store/writer.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    invoke(root, "check", 12, CANCEL, false);
    drop(lock);
    invoke(root, "check", 12, CANCEL, true);
    fs::write(root.join(STATE), b"DHAC").unwrap();
    invoke(root, "check", 12, CANCEL, false);
    invoke(root, "save", 12, CANCEL, false);
    assert_eq!(fs::read(root.join(STATE)).unwrap(), b"DHAC");
}

#[path = "sequence.rs"]
mod dhac_sequence;

#[path = "info.rs"]
mod abci_info;

#[path = "genesis.rs"]
mod abci_init;

#[path = "admission.rs"]
mod abci_admission;

#[path = "server.rs"]
mod abci_server;

#[path = "observer.rs"]
mod managed_observer;

#[path = "validators.rs"]
mod managed_validators;
