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

#[test]
fn recover_five_checks_last_store_before_writing_and_retries_without_changes() {
    let dir = ready();
    let root = dir.path();
    let group = root.join("five");
    fs::create_dir(&group).unwrap();
    let node = |i| group.join(format!("node{i}"));
    let image = |i| node(i).join("state.dhac");
    for i in 0..5 {
        fs::create_dir(node(i)).unwrap();
        fs::write(node(i).join("writer.lock"), []).unwrap();
        fs::copy(root.join(STATE), image(i)).unwrap();
    }
    let snapshot = || {
        (0..5)
            .map(|i| fs::read(image(i)).unwrap())
            .collect::<Vec<_>>()
    };
    let run = |next: [String; 3], expected: Option<usize>| {
        let before = snapshot();
        let out = Command::new(env!("CARGO_BIN_EXE_rust"))
            .current_dir(root)
            .args([
                "demo-dhax-checkpoint",
                "recover-five",
                "pins",
                "config",
                "five",
            ])
            .args(head(1))
            .args(next)
            .arg("tx")
            .output()
            .unwrap();
        if let Some(count) = expected {
            assert!(out.status.success(), "{out:?}");
            assert_eq!(
                String::from_utf8(out.stdout).unwrap().trim_end(),
                format!(
                    "DHAC lab five-recovered writes={count} height=2 AppHash={}. No activation.",
                    head(2)[2]
                )
            );
        } else {
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
        }
        if expected.unwrap_or(0) == 0 {
            assert_eq!(snapshot(), before);
        }
    };
    fs::write(image(4), b"broken").unwrap();
    run(head(2), None);
    fs::copy(root.join(STATE), image(4)).unwrap();
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(node(4).join("writer.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    run(head(2), None);
    drop(lock);
    let mut wrong = head(2);
    wrong[2] = "ab".repeat(32);
    run(wrong, None);
    run(head(2), Some(5));
    run(head(2), Some(0));
    // Non-contiguous prior images. The first store is already current.
    for i in [1, 4] {
        fs::copy(root.join(STATE), image(i)).unwrap();
    }
    run(head(2), Some(2));
    let mut invalid = fs::read(root.join("tx")).unwrap();
    *invalid.last_mut().unwrap() ^= 1;
    fs::write(root.join("tx"), invalid).unwrap();
    run(head(2), None);
}
