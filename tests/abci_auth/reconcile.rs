use super::{clients, head, pending, ready, start, Command, Path, Write, STATE};
use std::fs;

fn inspect(root: &Path, prior: [String; 3], next: [String; 3], expected: Option<(&str, usize)>) {
    let before = fs::read(root.join(STATE)).ok();
    let output = Command::new(env!("CARGO_BIN_EXE_rust"))
        .current_dir(root)
        .args([
            "demo-dhax-checkpoint",
            "reconcile",
            "pins",
            "config",
            "store",
        ])
        .args(prior)
        .args(next)
        .output()
        .unwrap();
    assert_eq!(fs::read(root.join(STATE)).ok(), before);
    if let Some((label, n)) = expected {
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim_end(),
            format!(
                "DHAC lab matches-{label} height={n} AppHash={}. No activation.",
                head(n)[2]
            )
        );
    } else {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn lost_receipt_after_publication_never_replays() {
    let dir = ready();
    let root = dir.path();
    let (child, addr) = start(root, head(2));
    let [q, m, mut c, spare] = clients(addr);
    pending(&mut c, &fs::read(root.join("tx")).unwrap());
    inspect(root, head(1), head(2), None);
    // Pipeline Commit and a malformed frame. Ignore all replies. Even
    // though the process fails, the first complete frame must take effect.
    c.write_all(&[2, 90, 0, 1, 0]).unwrap();
    drop((q, m, spare));
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));
    drop(c);
    inspect(root, head(1), head(2), Some(("next", 2)));
    for index in [1, 2] {
        let mut wrong = head(2);
        wrong[index] = "ab".repeat(32);
        inspect(root, head(1), wrong, None);
    }
}

#[test]
fn interrupted_before_commit_matches_prior() {
    let dir = ready();
    let root = dir.path();
    let (child, addr) = start(root, head(2));
    {
        let [_q, _m, mut c, _spare] = clients(addr);
        pending(&mut c, &fs::read(root.join("tx")).unwrap());
    }
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(1));
    inspect(root, head(1), head(2), Some(("prior", 1)));
}

#[test]
fn ambiguous_pairs_and_damaged_images_fail_closed() {
    let dir = ready();
    let root = dir.path();
    inspect(root, head(1), head(3), None);
    inspect(root, head(1), head(1), None);
    let mut same = head(2);
    same[1] = head(1)[1].clone();
    inspect(root, head(1), same, None);
    inspect(root, head(2), head(3), None);
    let path = root.join(STATE);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, bytes).unwrap();
    inspect(root, head(1), head(2), None);
    fs::remove_file(path).unwrap();
    inspect(root, head(1), head(2), None);
}
