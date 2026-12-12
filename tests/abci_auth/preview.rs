use super::{fixture, pins_text, signed, unsigned};
use crate::public;
use std::{
    fs,
    process::{Command, Output},
};

pub(super) fn config(keys: [u8; 5], labels: [u8; 5]) -> String {
    let mut s = String::new();
    for key in keys {
        let hex: String = public(key).iter().map(|b| format!("{b:02x}")).collect();
        s.push_str(&format!("validator={hex}\r\n"));
    }
    for label in labels {
        s.push_str(&format!("label={}\r\n", format!("{label:02x}").repeat(32)));
    }
    s
}
pub(super) const KEYS: [u8; 5] = [50, 51, 52, 53, 54];
pub(super) const LABELS: [u8; 5] = [1, 2, 3, 4, 5];

fn run(config: &str, tx: &[u8]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let pins = pins_text(&fixture());
    let files = [
        ("pins.txt", pins.as_bytes()),
        ("genesis.txt", config.as_bytes()),
        ("tx.dhax", tx),
    ];
    for (name, data) in files {
        fs::write(dir.path().join(name), data).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(dir.path())
        .args(["demo-dhax-preview", "pins.txt", "genesis.txt", "tx.dhax"])
        .output()
        .unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    for (name, data) in files {
        assert_eq!(fs::read(dir.path().join(name)).unwrap(), data);
    }
    out
}
fn denied(out: Output) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(matches!(
        std::str::from_utf8(&out.stderr).unwrap().trim(),
        "invalid DHAX genesis or pins" | "DHAX proposal rejected at height 1"
    ));
}

#[test]
fn preview_matches_independent_go_vectors() {
    // SHA-256 over independently assembled fixture and DHAS bytes.
    for (replace, action, hash) in [
        (
            true,
            "replaced",
            "f437a3d4674ede3bce35066107b4115b386c1942a71548c31993433bc85ca9e9",
        ),
        (
            false,
            "cancelled",
            "9c595ddb6662b32bee628ad99ee369a61ef839ea528671e82d3281a27c8420cc",
        ),
    ] {
        let tx = signed(unsigned(&fixture(), replace));
        let out = run(&config(KEYS, LABELS), &tx);
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        assert_eq!(
            std::str::from_utf8(&out.stdout).unwrap().trim(),
            format!("DHAX lab preview height=1 outcome={action} AppHash={hash} (uncommitted)")
        );
    }
}

#[test]
fn preview_rejects_signed_but_inapplicable_requests() {
    let mut future = unsigned(&fixture(), true);
    future.first = 2;
    denied(run(&config(KEYS, LABELS), &signed(future)));
    let mut tx = signed(unsigned(&fixture(), false));
    denied(run(&config(KEYS, [1, 2, 3, 4, 7]), &tx));
    *tx.last_mut().unwrap() ^= 1;
    denied(run(&config(KEYS, LABELS), &tx));
}

#[test]
fn preview_rejects_ambiguous_genesis() {
    let tx = signed(unsigned(&fixture(), true));
    for malformed in [
        config([1, 51, 52, 53, 54], LABELS),
        config([50, 50, 52, 53, 54], LABELS),
        config(KEYS, [1, 3, 2, 4, 5]),
        config(KEYS, LABELS) + "extra=1\n",
    ] {
        denied(run(&malformed, &tx));
    }
}
