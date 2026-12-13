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
    launch(root, exe, hash, if signed { &["tx"] } else { &[] })
}
fn launch(root: &Path, exe: &Path, hash: &str, args: &[&str]) -> Output {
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
        .args(args)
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

#[test]
fn managed_cancel_rejects_bad_signer_action_or_window() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let pins = crate::fixture();
    let mut expired = crate::unsigned(&pins, false);
    expired.last = 1;
    let mut damaged = fs::read(root.join("tx")).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    for bytes in [
        damaged,
        crate::signed(expired),
        crate::signed(crate::unsigned(&pins, true)),
    ] {
        fs::write(root.join("tx"), bytes).unwrap();
        let out = launch(
            root,
            Path::new("absent"),
            &"00".repeat(32),
            &["--cancel", "tx"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signed cancellation"));
    }
}

#[test]
fn managed_cancel_never_counts_a_bad_probe_as_proof() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let pins = crate::fixture();
    let mut expired = crate::unsigned(&pins, true);
    expired.last = 2;
    let mut damaged = crate::signed(crate::unsigned(&pins, true));
    *damaged.last_mut().unwrap() ^= 1;
    for bytes in [
        damaged,
        crate::signed(expired),
        fs::read(root.join("tx")).unwrap(),
    ] {
        fs::write(root.join("probe"), bytes).unwrap();
        let out = launch(
            root,
            Path::new("absent"),
            &"00".repeat(32),
            &["--cancel", "tx", "probe"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signed replacement probe"));
    }
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn managed_cancel_blocks_valid_replacement_after_five_reopens() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let pins = crate::fixture();
    let mut candidate = crate::unsigned(&pins, true);
    candidate.first = 3;
    candidate.last = 3;
    candidate.operation = [21; 32];
    let probe = crate::signed(candidate);
    fs::write(root.join("probe"), &probe).unwrap();
    let cancel = fs::read(root.join("tx")).unwrap();
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = launch(root, &exe, &digest(&exe), &["--cancel", "tx", "probe"]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("DHAC lab five-validators-cancelled-probe-rejected height=2 AppHash="));
    assert_eq!(fs::read(root.join("tx")).unwrap(), cancel);
    assert_eq!(fs::read(root.join("probe")).unwrap(), probe);
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn managed_offline_cancel_leaves_fifth_at_verified_first_block() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let pins = crate::fixture();
    let mut candidate = crate::unsigned(&pins, true);
    candidate.first = 3;
    candidate.last = 3;
    candidate.operation = [31; 32];
    fs::write(root.join("probe"), crate::signed(candidate)).unwrap();
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &["--offline-cancel", "tx", "probe"],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("DHAC lab four-cancelled-probe-rejected-node4-at-1 height=2 AppHash="));
}

#[test]
fn managed_offline_cancel_requires_cancellation_before_spawn() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let bad = launch(
        root,
        Path::new("absent"),
        &"00".repeat(32),
        &["--offline-cancel", "tx"],
    );
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid signed cancellation"));
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn managed_catch_up_receives_missing_cancellation_from_peers() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let pins = crate::fixture();
    let mut candidate = crate::unsigned(&pins, true);
    candidate.first = 3;
    candidate.last = 3;
    candidate.operation = [33; 32];
    fs::write(root.join("probe"), crate::signed(candidate)).unwrap();
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &["--catch-up-cancel", "tx", "probe"],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .starts_with("DHAC lab node4-caught-up-five-cancelled height=2 AppHash="));
}

fn stale_cancel(root: &Path) {
    let pins = crate::fixture();
    let mut candidate = crate::unsigned(&pins, false);
    candidate.operation = [44; 32];
    candidate.first = 3;
    candidate.last = 3;
    fs::write(root.join("probe"), crate::signed(candidate)).unwrap();
}

#[test]
#[ignore = "requires DH_COMETBFT pointing to a trusted v0.38.27 binary"]
fn managed_rejoin_replace_recovers_authority_and_rejects_stale_cancel() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    stale_cancel(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &["--catch-up-replace", "tx", "probe"],
    );
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let hash = stdout
        .trim_end()
        .strip_prefix(
            "DHAC lab node4-caught-up-five-replaced-stale-cancel-rejected height=2 AppHash=",
        )
        .unwrap();
    let hash = hash.strip_suffix(". No activation.").unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn managed_rejoin_replace_requires_two_independently_valid_operations() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    stale_cancel(root);
    let pins = crate::fixture();
    let mut invalid = fs::read(root.join("probe")).unwrap();
    *invalid.last_mut().unwrap() ^= 1;
    let mut expired = crate::unsigned(&pins, false);
    expired.last = 2;
    let mut short = crate::unsigned(&pins, true);
    short.last = 2;
    let tx = fs::read(root.join("tx")).unwrap();
    let probe = fs::read(root.join("probe")).unwrap();
    let check = |replacement: &[u8], cancellation: &[u8], reason: &str| {
        fs::write(root.join("tx"), replacement).unwrap();
        fs::write(root.join("probe"), cancellation).unwrap();
        let out = launch(
            root,
            Path::new("absent"),
            &"00".repeat(32),
            &["--catch-up-replace", "tx", "probe"],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    };
    check(&probe, &tx, "invalid signed replacement");
    for bad in [&invalid, &tx, &crate::signed(expired)] {
        check(&tx, bad, "invalid signed cancellation probe");
    }
    check(
        &tx,
        &crate::signed(crate::unsigned(&pins, false)),
        "distinct probe ID",
    );
    check(&crate::signed(short), &probe, "remain valid at height 3");
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_proof_authenticates_replacement_at_two_with_block_three() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &[
            "--prove-replace",
            "tx",
            helper.to_str().unwrap(),
            &digest(&helper),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab five-replaced-verified-by-height-3 height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn managed_proof_rejects_bad_helper_pin_and_wrong_action_before_launch() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let path = std::env::current_exe().unwrap();
    let check = |reason: &str| {
        let out = launch(
            root,
            Path::new("absent"),
            &"00".repeat(32),
            &[
                "--prove-replace",
                "tx",
                path.to_str().unwrap(),
                &"00".repeat(32),
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    };
    check("invalid head verifier");
    fs::write(
        root.join("tx"),
        crate::signed(crate::unsigned(&crate::fixture(), false)),
    )
    .unwrap();
    check("invalid signed replacement");
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_four_proof_stopped_fifth_never_signs_successor() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &[
            "--prove-offline-replace",
            "tx",
            helper.to_str().unwrap(),
            &digest(&helper),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab four-replaced-verified-by-height-3-node4-at-1 height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_verified_replay_reopens_fifth_at_authenticated_height() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &[
            "--prove-replay-replace",
            "tx",
            helper.to_str().unwrap(),
            &digest(&helper),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab four-verified-node4-app-replayed height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_aligned_rejoin_checks_engine_before_and_after_network_sync() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    stale_cancel(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &[
            "--checked-rejoin",
            "tx",
            "probe",
            helper.to_str().unwrap(),
            &digest(&helper),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let hash = stdout
        .trim_end()
        .strip_prefix("DHAC lab node4-engine-app-aligned-after-rejoin height=2 AppHash=")
        .unwrap();
    let hash = hash.strip_suffix(". No activation.").unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_rejoin_proof_checks_all_five_stopped_stores() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let out = launch(
        root,
        &exe,
        &digest(&exe),
        &[
            "--prove-rejoin-replace",
            "tx",
            helper.to_str().unwrap(),
            &digest(&helper),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab node4-rejoined-five-verified-by-height-3 height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_anchor_survives_five_home_cleanup() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let anchor = root.join("independent");
    let run = || {
        launch(
            root,
            &exe,
            &digest(&exe),
            &[
                "--anchor-rejoin-replace",
                "tx",
                helper.to_str().unwrap(),
                &digest(&helper),
                anchor.to_str().unwrap(),
            ],
        )
    };
    let out = run();
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab node4-rejoined-five-anchor-checked height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    let path = anchor.join("head.bin");
    let record = fs::read(&path).unwrap();
    assert_eq!(record.len(), 204);
    assert_eq!(&record[..4], b"DHA1");
    assert_eq!(&record[68..76], &2_i64.to_be_bytes());
    assert_eq!(
        record[108..140]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        hash.to_ascii_lowercase()
    );
    assert_eq!(&record[172..], &Sha256::digest(&record[..172])[..]);
    assert_eq!(fs::read_dir(&anchor).unwrap().count(), 1);
    let retry = run();
    assert!(!retry.status.success());
    assert!(String::from_utf8_lossy(&retry.stderr).contains("anchor requires"));
    assert_eq!(fs::read(path).unwrap(), record);
}

#[test]
fn managed_anchor_rejects_unsafe_destinations_before_spawn() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = std::env::current_exe().unwrap();
    let occupied = root.join("occupied");
    fs::write(&occupied, b"preserve").unwrap();
    for path in [
        Path::new("relative"),
        root,
        &occupied,
        &root.join("missing").join("anchor"),
    ] {
        let out = launch(
            root,
            &exe,
            &"00".repeat(32),
            &[
                "--anchor-rejoin-replace",
                "tx",
                exe.to_str().unwrap(),
                &"00".repeat(32),
                path.to_str().unwrap(),
            ],
        );
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("anchor requires"),
            "{out:?}"
        );
    }
    assert_eq!(fs::read(occupied).unwrap(), b"preserve");
    assert!(!root.join("relative").exists());
    assert!(!root.join("missing").exists());
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_restart_five_advances_same_anchor() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let anchor = root.join("independent");
    let run = || {
        launch(
            root,
            &exe,
            &digest(&exe),
            &[
                "--restart-five",
                "tx",
                helper.to_str().unwrap(),
                &digest(&helper),
                anchor.to_str().unwrap(),
            ],
        )
    };
    let out = run();
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab five-restarted-verified-by-height-4 height=3 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    let path = anchor.join("head.bin");
    let record = fs::read(&path).unwrap();
    assert_eq!(record.len(), 204);
    assert_eq!(&record[..4], b"DHA1");
    assert_eq!(&record[68..76], &3_i64.to_be_bytes());
    assert_eq!(
        record[108..140]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        hash.to_ascii_lowercase()
    );
    assert_eq!(&record[172..], &Sha256::digest(&record[..172])[..]);
    assert_eq!(fs::read_dir(&anchor).unwrap().count(), 1);
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_crash_five_recovers_published_third_without_ack() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let anchor = root.join("independent");
    let run = || {
        launch(
            root,
            &exe,
            &digest(&exe),
            &[
                "--crash-five",
                "tx",
                helper.to_str().unwrap(),
                &digest(&helper),
                anchor.to_str().unwrap(),
            ],
        )
    };
    let out = run();
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab five-recovered-lost-ack-verified-by-height-4 height=3 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    let path = anchor.join("head.bin");
    let record = fs::read(&path).unwrap();
    assert_eq!(record.len(), 204);
    assert_eq!(&record[..4], b"DHA1");
    assert_eq!(&record[68..76], &3_i64.to_be_bytes());
    assert_eq!(
        record[108..140]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        hash.to_ascii_lowercase()
    );
    assert_eq!(&record[172..], &Sha256::digest(&record[..172])[..]);
    assert_eq!(fs::read_dir(&anchor).unwrap().count(), 1);
}

#[test]
#[ignore = "requires trusted DH_COMETBFT and DH_DHRE_EXPORT executables"]
fn managed_crash_replace_recovers_authority_without_reexecution() {
    let dir = setup(true);
    let root = dir.path();
    labels(root);
    let exe = fs::canonicalize(std::env::var_os("DH_COMETBFT").unwrap()).unwrap();
    let helper = fs::canonicalize(std::env::var_os("DH_DHRE_EXPORT").unwrap()).unwrap();
    let anchor = root.join("independent");
    let run = || {
        launch(
            root,
            &exe,
            &digest(&exe),
            &[
                "--crash-replace",
                "tx",
                helper.to_str().unwrap(),
                &digest(&helper),
                anchor.to_str().unwrap(),
            ],
        )
    };
    let out = run();
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let hash = line
        .trim_end()
        .strip_prefix("DHAC lab replacement-recovered-verified-by-height-3 height=2 AppHash=")
        .unwrap()
        .strip_suffix(". No activation.")
        .unwrap();
    let path = anchor.join("head.bin");
    let record = fs::read(&path).unwrap();
    assert_eq!(record.len(), 204);
    assert_eq!(&record[..4], b"DHA1");
    assert_eq!(&record[68..76], &2_i64.to_be_bytes());
    assert_eq!(
        record[108..140]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        hash.to_ascii_lowercase()
    );
    assert_eq!(&record[172..], &Sha256::digest(&record[..172])[..]);
    assert_eq!(fs::read_dir(&anchor).unwrap().count(), 1);
}

#[test]
fn managed_crash_replace_rejects_cancellation_before_spawn() {
    let dir = setup(false);
    let root = dir.path();
    labels(root);
    let exe = std::env::current_exe().unwrap();
    let anchor = root.join("independent");
    let out = launch(
        root,
        &exe,
        &"00".repeat(32),
        &[
            "--crash-replace",
            "tx",
            exe.to_str().unwrap(),
            &"00".repeat(32),
            anchor.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signed replacement"));
    assert!(!anchor.exists());
}
