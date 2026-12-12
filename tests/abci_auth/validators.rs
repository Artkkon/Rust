use super::setup;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn lab(root: &Path, exe: &Path, hash: &str) -> Output {
    run(root, exe, hash, false)
}
fn run(root: &Path, exe: &Path, hash: &str, signed: bool) -> Output {
    let temp = root.join("private-temp");
    fs::create_dir_all(&temp).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .env("TMPDIR", &temp)
        .args([
            "demo-dhax-checkpoint",
            "abci-validator-lab",
            "pins",
            "labels",
        ])
        .arg(exe)
        .arg(hash)
        .args(signed.then_some("tx"))
        .output()
        .unwrap();
    assert!(fs::read_dir(temp).unwrap().next().is_none());
    assert!(!root.join("store").exists());
    out
}

fn labels(root: &Path) {
    let config = fs::read_to_string(root.join("config")).unwrap();
    let labels = config.lines().skip(5).collect::<Vec<_>>().join("\n");
    fs::write(root.join("labels"), labels).unwrap();
}
fn digest(exe: &Path) -> String {
    let mut hash = Sha256::new();
    std::io::copy(&mut fs::File::open(exe).unwrap(), &mut hash).unwrap();
    format!("{:x}", hash.finalize())
}

#[test]
fn rejects_supplied_roster_and_wrong_digest() {
    let dir = setup(true);
    let root = dir.path();
    fs::copy(root.join("config"), root.join("labels")).unwrap();
    let exe = std::env::current_exe().unwrap();
    let out = lab(root, &exe, &"00".repeat(32));
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("executable digest"));
    labels(root);
    let out = lab(root, &exe, &"00".repeat(32));
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("executable digest"));
}

#[test]
fn failed_initialization_cleans_private_homes() {
    let dir = setup(true);
    labels(dir.path());
    let exe = std::env::current_exe().unwrap();
    let out = lab(dir.path(), &exe, &digest(&exe));
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("five-validator lab failed"));
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn five_processes_commit_reopen_and_exit() {
    let dir = setup(true);
    labels(dir.path());
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = lab(dir.path(), &exe, &digest(&exe));
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab five-validators-reopened height=1 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn managed_replacement_rejects_bad_signatures_actions_and_windows_before_spawn() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let mut damaged = fs::read(root.join("tx")).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    let pins = crate::fixture();
    let mut expired = crate::unsigned(&pins, true);
    expired.last = 1;
    for bytes in [
        damaged,
        crate::signed(crate::unsigned(&pins, false)),
        crate::signed(expired),
    ] {
        fs::write(root.join("tx"), bytes).unwrap();
        let out = run(root, Path::new("absent"), &"00".repeat(32), true);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signed replacement"));
    }
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn managed_replacement_commits_on_all_five_and_rejects_replay() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let before = fs::read(root.join("tx")).unwrap();
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = run(root, &exe, &digest(&exe), true);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("DHAC lab five-validators-reopened height=2 AppHash="));
    assert_eq!(fs::read(root.join("tx")).unwrap(), before);
}
