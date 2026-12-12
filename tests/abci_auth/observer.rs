use super::{
    dhac_sequence::{call, head},
    setup, STATE,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, exe: &Path, digest: &str, n: usize) -> Output {
    let before = fs::read(root.join(STATE)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .args([
            "demo-dhax-checkpoint",
            "abci-observe",
            "pins",
            "config",
            "store",
        ])
        .args(head(n))
        .arg(exe)
        .arg(digest)
        .output()
        .unwrap();
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    out
}

#[test]
fn refuses_unpinned_engine_or_non_genesis() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    let exe = Path::new(env!("CARGO_BIN_EXE_rust"));
    let bad = run(root, exe, &"00".repeat(32), 0);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("executable digest"));
    let dir = super::abci_admission::ready();
    let bad = run(dir.path(), exe, &"00".repeat(32), 1);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("executable digest"));
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn launches_real_engine_and_releases_lock() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let mut sha = Sha256::new();
    std::io::copy(&mut fs::File::open(&exe).unwrap(), &mut sha).unwrap();
    let out = run(root, &exe, &format!("{:x}", sha.finalize()), 0);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim_end(),
        format!(
            "DHAC lab observer-handshake height=0 AppHash={}. No activation.",
            head(0)[2]
        )
    );
    call(root, "check-at", head(0), Some(0));
}

#[test]
fn early_exit_releases_checkpoint_without_accept_timeout() {
    let dir = setup(true);
    let root = dir.path();
    call(root, "init", [], Some(0));
    // The test harness rejects the engine's --home option immediately.
    let exe = std::env::current_exe().unwrap();
    let mut sha = Sha256::new();
    std::io::copy(&mut fs::File::open(&exe).unwrap(), &mut sha).unwrap();
    let begin = std::time::Instant::now();
    let out = run(root, &exe, &format!("{:x}", sha.finalize()), 0);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("observer handshake failed"));
    assert!(begin.elapsed() < std::time::Duration::from_secs(9));
    call(root, "check-at", head(0), Some(0));
}
