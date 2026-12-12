use super::{setup, STATE};
use std::{fs, path::Path, process::Command};

// Independent Go SHA-256 vectors for genesis, empty, replacement, empty.
const HASHES: [&str; 4] = [
    "c205348b36369403bf0a129bbd4ce1ee178638f12b57e5b1a77b4ff7a134c18d",
    "2108cf36e3f8021b61ea8d91101b5725b317d4b02da7437cc080ff477aff4c0c",
    "a9b35eb21daa36a73f558ce53d790813b313f5da82e31378d057774bd6816678",
    "02ef590623c69dbe6a084d5ce60b842f417946954b1af4bfbb77ebf39ff7539d",
];
pub(super) fn head(n: usize) -> [String; 3] {
    [
        n.to_string(),
        format!("{n:02x}").repeat(32),
        HASHES[n].to_owned(),
    ]
}
pub(super) fn call(
    root: &Path,
    mode: &str,
    args: impl IntoIterator<Item = String>,
    expected: Option<usize>,
) {
    let before = fs::read(root.join(STATE)).ok();
    let out = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .args(["demo-dhax-checkpoint", mode, "pins", "config", "store"])
        .args(args)
        .output()
        .unwrap();
    if let Some(n) = expected {
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty());
        assert!(String::from_utf8(out.stdout)
            .unwrap()
            .contains(&format!("height={n} AppHash={}", HASHES[n])));
    } else {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    if expected.is_none() || matches!(mode, "check-at" | "preview-next") {
        assert_eq!(fs::read(root.join(STATE)).ok(), before);
    }
}
pub(super) fn advance(
    root: &Path,
    old: usize,
    new: [String; 3],
    payload: &str,
    expected: Option<usize>,
) {
    call(
        root,
        "advance",
        head(old).into_iter().chain(new).chain([payload.to_owned()]),
        expected,
    );
}

#[test]
fn preview_then_publish_across_processes() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    for (i, payload) in ["--empty", "tx", "--empty"].into_iter().enumerate() {
        let next = head(i + 1);
        call(
            root,
            "preview-next",
            head(i)
                .into_iter()
                .chain([next[1].clone(), payload.to_owned()]),
            Some(i + 1),
        );
        advance(root, i, next, payload, Some(i + 1));
        call(root, "check-at", head(i + 1), Some(i + 1));
    }
}

#[test]
fn replay_cannot_advance_even_with_matching_empty_block_hash() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    advance(root, 0, head(1), "--empty", Some(1));
    advance(root, 1, head(2), "tx", Some(2));
    advance(root, 2, head(3), "tx", None);
    call(root, "check-at", head(2), Some(2));
}

#[test]
fn rejects_stale_skipped_or_conflicting_heads() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    let genesis = fs::read(root.join(STATE)).unwrap();
    advance(root, 0, head(2), "tx", None);
    advance(root, 0, head(1), "tx", None);
    advance(root, 0, head(1), "--empty", Some(1));
    call(root, "init", [], None);
    advance(root, 0, head(1), "--empty", None);
    let mut repeated = head(2);
    repeated[1] = head(1)[1].clone();
    advance(root, 1, repeated, "tx", None);
    fs::write(root.join(STATE), genesis).unwrap();
    call(root, "check-at", head(1), None);
    advance(root, 1, head(2), "tx", None);
}
