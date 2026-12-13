//! Disposable process boundary for the synthetic five-observer lab.
use super::observer_fixture;
use crate::freshness::{Decision, Observer};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SLOT: &str = "DH_TEST_OBSERVER_SLOT";
const TEST: &str = "observer::validator_lab::network::observer_process::observer_process_quorum";

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Round {
    Bootstrap,
    Read,
    Veto,
    StallOne,
    StallTwo,
    SlowFourth,
    SlowVeto,
}

fn worker(slot: u8) {
    assert!(slot < 5);
    let mut input = std::io::stdin().lock();
    // Trusted provisioning data precedes the independently signed query.
    let mut setup = [0; 173];
    input.read_exact(&mut setup).unwrap();
    let (trust, head) = observer_fixture(&setup[..172]);
    let key = crate::key(81 + slot);
    let observer = match setup[172] {
        0 => Observer::create(Path::new("state"), &trust, &key, head),
        1 | 3 | 4 => Observer::reopen(Path::new("state"), &trust, &key),
        2 | 5 if slot == 4 => Observer::reopen(Path::new("later"), &trust, &key),
        _ => panic!("unknown observer fixture"),
    }
    .unwrap();
    // Announce readiness only after acquiring the exclusive state lock.
    fs::create_dir("exchange/ready").unwrap();
    let mut query = [0; 232];
    input.read_exact(&mut query).unwrap();
    match setup[172] {
        3 => {
            // Hold the state lock without replying, even after the parent closes stdin.
            fs::create_dir("exchange/stalled").unwrap();
            thread::sleep(Duration::from_secs(60));
            panic!("stalled observer was not reaped");
        }
        4 | 5 => {
            // Make the ordering deterministic even on a busy runner.
            while !Path::new("exchange/release").is_dir() {
                thread::sleep(Duration::from_millis(5));
            }
            thread::sleep(Duration::from_millis(100));
        }
        _ => {}
    }
    let frame = if setup[172] == 0 {
        observer.receipt(&query)
    } else {
        observer.answer(&query)
    }
    .unwrap();
    fs::write("exchange/reply", frame).unwrap();
}

struct Workers(Vec<Child>);
impl Drop for Workers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn collect(
    root: &Path,
    original: &[u8],
    round: Round,
    offline: &[u8],
    query: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(query.len(), 232);
    let mut workers = Workers(Vec::new());
    let deadline = Instant::now() + Duration::from_secs(15);
    let dir = |slot| root.join(format!("observer{slot}"));
    for slot in 0..5 {
        let home = dir(slot);
        if round == Round::Bootstrap {
            fs::create_dir(&home).unwrap();
        }
        let exchange = home.join("exchange");
        fs::create_dir(&exchange).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .current_dir(home)
            .env(SLOT, slot.to_string())
            .env_remove("DH_TEST_HISTORY_EXIT")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        workers.0.push(child);
        let input = workers.0.last_mut().unwrap().stdin.as_mut().unwrap();
        input.write_all(&original[..172]).unwrap();
        input
            .write_all(&[match round {
                Round::Bootstrap => 0,
                Round::Veto if slot == 4 => 2,
                Round::StallOne | Round::StallTwo if slot == 0 => 3,
                Round::StallTwo if slot == 3 => 3,
                Round::SlowFourth if slot == 4 => 4,
                Round::SlowVeto if slot == 4 => 5,
                _ => 1,
            }])
            .unwrap();
    }
    for (slot, child) in workers.0.iter_mut().enumerate() {
        while !dir(slot).join("exchange/ready").is_dir() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "observer {slot} exited during startup"
            );
            assert!(Instant::now() < deadline, "observer startup timeout");
            thread::sleep(Duration::from_millis(5));
        }
    }
    for &slot in offline {
        let child = &mut workers.0[slot as usize];
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }
    for (slot, child) in workers.0.iter_mut().enumerate() {
        if !offline.contains(&(slot as u8)) {
            child.stdin.take().unwrap().write_all(query).unwrap();
        }
    }
    // One window for the whole batch. Never wait on a single slot or
    // return early at four matches: a final signed reply can veto them.
    let cutoff = Instant::now() + Duration::from_secs(2);
    let mut pending = [true; 5];
    for &slot in offline {
        pending[slot as usize] = false;
    }
    let mut replies = Vec::new();
    let release_after = match round {
        Round::SlowFourth => Some(3),
        Round::SlowVeto => Some(4),
        _ => None,
    };
    while pending.contains(&true) && Instant::now() < cutoff {
        for (slot, child) in workers.0.iter_mut().enumerate() {
            if !pending[slot] {
                continue;
            }
            let Some(status) = child.try_wait().unwrap() else {
                continue;
            };
            assert!(status.success(), "observer {slot}: {status}");
            let frame = fs::read(dir(slot).join("exchange/reply")).unwrap();
            if Instant::now() >= cutoff {
                break;
            }
            assert_eq!(frame.len(), 201);
            assert_eq!(frame[32] as usize, slot);
            pending[slot] = false;
            replies.push(frame);
            if Some(replies.len()) == release_after {
                fs::create_dir(dir(4).join("exchange/release")).unwrap();
            }
        }
        if pending.contains(&true) {
            thread::sleep(Duration::from_millis(5));
        }
    }
    // Reap every child before removing its private exchange directory.
    drop(workers);
    let mut timed_out = Vec::new();
    for (slot, missing) in pending.into_iter().enumerate() {
        let exchange = dir(slot).join("exchange");
        if missing {
            timed_out.push(slot);
            assert!(
                exchange.join("stalled").is_dir(),
                "unexpected timeout at slot {slot}"
            );
        }
        if missing || offline.contains(&(slot as u8)) {
            assert!(!exchange.join("reply").exists());
        } else {
            fs::remove_file(exchange.join("reply")).unwrap();
        }
        for marker in ["ready", "stalled", "release"] {
            let path = exchange.join(marker);
            if path.is_dir() {
                fs::remove_dir(path).unwrap();
            }
        }
        fs::remove_dir(exchange).unwrap();
    }
    let expected: &[usize] = match round {
        Round::StallOne => &[0],
        Round::StallTwo => &[0, 3],
        _ => &[],
    };
    assert_eq!(timed_out, expected);
    replies
}

#[test]
fn observer_process_quorum() {
    if let Ok(slot) = std::env::var(SLOT) {
        return worker(slot.parse().unwrap());
    }
    let root = tempfile::tempdir().unwrap();
    let mut fixture = [1; 172];
    fixture[140..].fill(2);
    let (trust, head) = observer_fixture(&fixture);
    let client = crate::key(80);
    let storage = trust
        .begin_storage(&client, head, Duration::from_secs(30))
        .unwrap();
    let receipts = collect(
        root.path(),
        &fixture,
        Round::Bootstrap,
        &[4],
        storage.query(),
    );
    storage.finish(&receipts).unwrap();
    for missing in [&[0u8][..], &[1], &[2], &[3], &[4], &[0, 4], &[]] {
        let read = trust.begin(&client, head, Duration::from_secs(30)).unwrap();
        let frames = collect(root.path(), &fixture, Round::Read, missing, read.query());
        assert_eq!(frames.len(), 5 - missing.len());
        assert_eq!(
            read.finish(&frames),
            if missing.len() > 1 {
                Decision::Insufficient
            } else {
                Decision::Confirmed
            }
        );
    }
    for (round, missing, expected) in [
        (Round::StallOne, &[][..], Decision::Confirmed),
        (Round::StallTwo, &[][..], Decision::Insufficient),
        (Round::SlowFourth, &[1][..], Decision::Confirmed),
        (Round::Read, &[][..], Decision::Confirmed),
    ] {
        let read = trust.begin(&client, head, Duration::from_secs(30)).unwrap();
        let frames = collect(root.path(), &fixture, round, missing, read.query());
        assert_eq!(read.finish(&frames), expected);
    }
}
