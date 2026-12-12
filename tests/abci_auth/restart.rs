use super::{clients, exchange, head, info, pending, ready, start, STATE};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::Path,
    process::{Command, Stdio},
};

fn snapshot(state: usize, saved: bool) -> String {
    let [h, b, a] = head(state);
    let response = if saved {
        format!("2,{}", head(2)[2])
    } else {
        "none".to_owned()
    };
    format!("DHRE1\nbase=2\nstored=2\ntip={}\nstate-height={h}\nstate-block={b}\nstate-apphash={a}\nresponse={response}\n",head(2)[1])
}
fn command(root: &Path, summary: &str) -> Command {
    fs::write(root.join("engine"), summary).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust"));
    cmd.current_dir(root)
        .args([
            "demo-dhax-checkpoint",
            "abci-resume",
            "pins",
            "config",
            "store",
        ])
        .args(head(1))
        .args(head(2))
        .arg("engine")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn closed(root: &Path, summary: &str, label: Option<&str>) {
    let before = fs::read(root.join(STATE)).unwrap();
    let out = command(root, summary).output().unwrap();
    assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    if let Some(label) = label {
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim_end(),
            format!(
                "DHAC lab {label} height=2 AppHash={}. No activation.",
                head(2)[2]
            )
        );
    } else {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
}

fn replay(root: &Path, state: usize) {
    let mut child = command(root, &snapshot(state, false)).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr: SocketAddr = line
        .trim_end()
        .strip_prefix("ABCI_SERVER ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());
    {
        let [mut q, _m, mut c, _spare] = clients(addr);
        info(&mut q, 1);
        pending(&mut c, &fs::read(root.join("tx")).unwrap());
        info(&mut q, 1);
        exchange(&mut c, &[90, 0], &[98, 0]);
        info(&mut q, 2);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn killed_after_finalize_resumes_only_missing_block() {
    let dir = ready();
    let root = dir.path();
    let (mut child, addr) = start(root, head(2));
    {
        let [_q, _m, mut c, _spare] = clients(addr);
        pending(&mut c, &fs::read(root.join("tx")).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
    }
    replay(root, 1);
    closed(root, &snapshot(2, false), Some("already-aligned"));
}

#[test]
fn one_historical_block_reaches_engine_state() {
    let dir = ready();
    replay(dir.path(), 2);
    closed(dir.path(), &snapshot(2, true), Some("already-aligned"));
}

#[test]
fn committed_before_engine_state_requires_retained_result() {
    let dir = ready();
    let root = dir.path();
    let (child, addr) = start(root, head(2));
    let [q, m, mut c, spare] = clients(addr);
    pending(&mut c, &fs::read(root.join("tx")).unwrap());
    c.write_all(&[2, 90, 0, 1, 0]).unwrap();
    drop((q, m, spare));
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));
    drop(c);
    closed(root, &snapshot(1, false), None);
    closed(
        root,
        &snapshot(1, true).replace("response=2,", "response=1,"),
        None,
    );
    closed(
        root,
        &snapshot(1, true).replace(&head(2)[2], &head(1)[2]),
        None,
    );
    closed(
        root,
        &snapshot(1, true),
        Some("engine-needs-saved-response"),
    );
}

#[test]
fn conflicting_or_ambiguous_snapshot_never_binds() {
    let dir = ready();
    let data = snapshot(1, false);
    for bad in [
        data.replace("base=2", "base=3"),
        data.replace("stored=2", "stored=02"),
        data.replace(&head(2)[1], &head(3)[1]),
        data.replace(&head(1)[2], &head(2)[2]),
        data.replace("response=none", ""),
        format!("{data}base=1\n"),
        "x".repeat(513),
    ] {
        closed(dir.path(), &bad, None);
    }
    let out = command(dir.path(), &data).arg("extra").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn dhac_db_rejects_bad_exporter_and_extra_arguments() {
    let dir = ready();
    let root = dir.path();
    let before = fs::read(root.join(STATE)).unwrap();
    // A valid but stale file must never be used as a fallback.
    fs::write(root.join("engine"), snapshot(1, false)).unwrap();
    for (exe, extra) in [
        ("engine", false),
        ("missing.exe", false),
        (env!("CARGO_BIN_EXE_rust"), true),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust"));
        cmd.current_dir(root)
            .args([
                "demo-dhax-checkpoint",
                "abci-resume-db",
                "pins",
                "config",
                "store",
            ])
            .args(head(1))
            .args(head(2))
            .arg(exe)
            .arg(root);
        if extra {
            cmd.arg("unexpected");
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read(root.join(STATE)).unwrap(), before);
    }
}

// Keep Go and its module downloads out of default Rust test runs.
#[test]
#[ignore = "requires Go 1.25+ and cached modules or access to the Go proxy"]
fn combined_db_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let helper = dir
        .path()
        .join(format!("dhre-export{}", std::env::consts::EXE_SUFFIX));
    let go = || {
        let mut cmd = Command::new("go");
        cmd.current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/dhre-export"))
            .env("GOWORK", "off");
        cmd
    };
    let build = go()
        .args(["build", "-mod=readonly", "-o"])
        .arg(&helper)
        .arg(".")
        .status()
        .unwrap();
    assert!(build.success(), "could not build the DHRE1 helper");
    let test = go()
        .args(["test", "-mod=readonly", "-count=1", "-v", "."])
        .env("DH_LAB_NODE", env!("CARGO_BIN_EXE_rust"))
        .env("DH_DHRE_EXPORT", &helper)
        .status()
        .unwrap();
    assert!(test.success(), "DHRE1 integration failed");
}
