//! Local fixed-demo supervisor reports. A digest detects accidental changes,
//! but cannot authenticate a host or prove execution to a remote client.
use super::super::worker_lab::{Outcome, RESPONSE};
use super::{LocalEvidence, Scope, VerifyingKey, consumption_id, inspect_local};
use crate::owner_file_access::{init_private_directory, open_regular, publish_new_private};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"DHOR\x00\x01";
const SIZE: usize = MAGIC.len() + 32 + 1 + 32 + 32;

fn directory(root: &Path, id: [u8; 32]) -> PathBuf {
    root.join(format!("outcome-{}", hex::encode(id)))
}

// The replay ID deliberately omits some scope fields. Bind the report to
// the entire canonical scope as well as the independently pinned authority.
fn binding(scope: &Scope, authority: &VerifyingKey) -> Result<[u8; 32], &'static str> {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/LocalOutcome/v1\0");
    hash.update(authority.as_bytes());
    hash.update(scope.transcript()?);
    Ok(hash.finalize().into())
}

fn encode(bound: &[u8; 32], outcome: &Outcome) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SIZE);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(bound);
    bytes.push(match outcome {
        Outcome::Completed => 1,
        Outcome::Failed => 2,
        Outcome::Timeout => 3,
        Outcome::Cancelled => 4,
    });
    // Completed already requires byte-for-byte comparison by the supervisor.
    // Never reopen a mutable reply file to compute the reported digest.
    if matches!(outcome, Outcome::Completed) {
        bytes.extend_from_slice(&Sha256::digest(RESPONSE));
    } else {
        bytes.extend_from_slice(&[0; 32]);
    }
    let checksum = Sha256::digest(&bytes);
    bytes.extend_from_slice(&checksum);
    bytes
}

pub(super) struct Pending {
    path: PathBuf,
    bound: [u8; 32],
}

impl Pending {
    // Reserve before the final clock check. A stale directory, including
    // one left by a crash, must never be reused for another worker.
    pub(super) fn reserve(
        root: &Path,
        scope: &Scope,
        authority: &VerifyingKey,
    ) -> Result<Self, &'static str> {
        let bound = binding(scope, authority)?;
        let dir = directory(root, consumption_id(scope, authority));
        init_private_directory(&dir)?;
        Ok(Self {
            path: dir.join("report"),
            bound,
        })
    }

    pub(super) fn publish(self, outcome: &Outcome) -> Result<(), &'static str> {
        publish_new_private(&self.path, &encode(&self.bound, outcome))
            .map_err(|_| "outcome publication uncertain")
    }
}

// Historical query using locally retained expected scope, never a new start
// authorization. None includes incomplete, mismatched and unreadable evidence.
pub(super) fn lookup(root: &Path, expected: &Scope, authority: &VerifyingKey) -> Option<Outcome> {
    let id = consumption_id(expected, authority);
    if inspect_local(root, id) != LocalEvidence::BothMarkersPresent {
        return None;
    }
    let bound = binding(expected, authority).ok()?;
    let file = open_regular(&directory(root, id).join("report"), true).ok()?;
    let mut bytes = Vec::with_capacity(SIZE + 1);
    file.take((SIZE + 1) as u64).read_to_end(&mut bytes).ok()?;
    if bytes.len() != SIZE {
        return None;
    }
    [
        Outcome::Completed,
        Outcome::Failed,
        Outcome::Timeout,
        Outcome::Cancelled,
    ]
    .into_iter()
    .find(|candidate| encode(&bound, candidate) == bytes)
}

#[cfg(test)]
mod independent_outcome {
    use super::super::{LabHostPolicy, consume, replay_fixture, restart_fixture, run_fixed_demo};
    use super::*;
    use crate::owner_file_access::private_test_dir;
    use ed25519_dalek::{Signature, Signer, SigningKey};
    use std::{fs, process::Command, time::Duration};

    fn fixture() -> (Scope, VerifyingKey, Signature, LabHostPolicy) {
        let (mut scope, authority, _) = restart_fixture();
        scope.wasm = Sha256::digest(crate::runtime::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
        let policy = LabHostPolicy {
            approved: true,
            backend_supported: true,
            privacy_satisfied: true,
            maximum_resources: scope.resources,
        };
        (scope, authority, sig, policy)
    }

    fn demo(
        root: &Path,
        worker: &Path,
        clock: impl Fn() -> Result<u64, &'static str>,
        claim: impl FnOnce([u8; 32]) -> Result<(), &'static str>,
    ) -> Result<Outcome, &'static str> {
        let (scope, authority, sig, policy) = fixture();
        run_fixed_demo(
            root, worker, &scope, &scope, &authority, &sig, clock, &policy, claim,
        )
    }

    #[test]
    #[ignore = "independent subprocess helper"]
    fn child() {
        let root = PathBuf::from(std::env::var_os("DH_OUTCOME_FIXTURE").unwrap());
        let worker = PathBuf::from(std::env::var_os("DH_OUTCOME_WORKER").unwrap());
        let (s, a, sig, _) = fixture();
        match std::env::var("DH_OUTCOME_CASE").unwrap().as_str() {
            "completed" => {
                assert_eq!(
                    demo(&root, &worker, || Ok(100), |_| Ok(())).unwrap(),
                    Outcome::Completed
                );
            }
            "read" => {
                for _ in 0..2 {
                    assert_eq!(lookup(&root, &s, &a), Some(Outcome::Completed));
                }
            }
            "before" | "after" => {
                consume(&root, &s, &s, &a, &sig, 100).unwrap();
                let _pending = Pending::reserve(&root, &s, &a).unwrap();
                if std::env::var("DH_OUTCOME_CASE").unwrap() == "after" {
                    assert_eq!(
                        crate::runtime::worker_lab::supervise(
                            &worker,
                            "demo",
                            Duration::from_secs(15),
                            || false
                        )
                        .unwrap(),
                        Outcome::Completed
                    );
                }
            }
            _ => panic!("unknown fixture mode"),
        }
        std::process::exit(73);
    }

    #[test]
    fn subprocess_recovery_and_interruption() {
        for case in ["completed", "before", "after"] {
            let root = replay_fixture();
            let worker = private_test_dir();
            let invoke = |mode: &str| {
                let status = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "runtime::execution_permission_lab::outcome::independent_outcome::child",
                        "--ignored",
                    ])
                    .env("DH_OUTCOME_FIXTURE", root.path())
                    .env("DH_OUTCOME_WORKER", worker.path())
                    .env("DH_OUTCOME_CASE", mode)
                    .status()
                    .unwrap();
                assert_eq!(status.code(), Some(73));
            };
            invoke(case);
            let (s, a, _, _) = fixture();
            let id = consumption_id(&s, &a);
            assert_eq!(
                inspect_local(root.path(), id),
                LocalEvidence::BothMarkersPresent
            );
            let report = directory(root.path(), id).join("report");
            if case == "completed" {
                let before = fs::read(&report).unwrap();
                let mtime = fs::metadata(&report).unwrap().modified().unwrap();
                invoke("read");
                assert_eq!(fs::read(&report).unwrap(), before);
                assert_eq!(fs::metadata(&report).unwrap().modified().unwrap(), mtime);
                assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
            } else {
                assert_eq!(lookup(root.path(), &s, &a), None);
                assert!(!report.exists());
            }
            assert_eq!(worker.path().join("ready").exists(), case != "before");
            let second = private_test_dir();
            assert!(
                demo(
                    root.path(),
                    second.path(),
                    || Ok(100),
                    |_| panic!("repeat claim")
                )
                .is_err()
            );
            assert!(
                demo(
                    root.path(),
                    second.path(),
                    || Ok(s.expiry),
                    |_| panic!("expired claim")
                )
                .is_err()
            );
            assert_eq!(fs::read_dir(second.path()).unwrap().count(), 0);
            assert_eq!(
                lookup(root.path(), &s, &a),
                if case == "completed" {
                    Some(Outcome::Completed)
                } else {
                    None
                }
            );
        }
    }

    #[test]
    fn codec_and_corruption() {
        for outcome in [
            Outcome::Completed,
            Outcome::Failed,
            Outcome::Timeout,
            Outcome::Cancelled,
        ] {
            let root = replay_fixture();
            let (s, a, sig, _) = fixture();
            let id = consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
            Pending::reserve(root.path(), &s, &a)
                .unwrap()
                .publish(&outcome)
                .unwrap();
            assert_eq!(lookup(root.path(), &s, &a).as_ref(), Some(&outcome));
            let report = directory(root.path(), id).join("report");
            let good = fs::read(&report).unwrap();
            if outcome != Outcome::Completed {
                assert_eq!(&good[MAGIC.len() + 33..SIZE - 32], &[0; 32]);
            }
            let mut cases = vec![good[..SIZE - 1].to_vec(), [good.as_slice(), &[0]].concat()];
            for pos in [
                MAGIC.len() - 1,
                MAGIC.len() + 32,
                MAGIC.len() + 33,
                MAGIC.len(),
                SIZE - 1,
            ] {
                let mut bad = good.clone();
                bad[pos] ^= 0x80;
                if pos != SIZE - 1 {
                    let sum = Sha256::digest(&bad[..SIZE - 32]);
                    bad[SIZE - 32..].copy_from_slice(&sum);
                }
                cases.push(bad);
            }
            for bad in cases {
                fs::write(&report, &bad).unwrap();
                assert_eq!(lookup(root.path(), &s, &a), None);
                assert_eq!(fs::read(&report).unwrap(), bad);
            }
            fs::write(&report, &good).unwrap();
            let mut other = s.clone();
            other.manifest[0] ^= 1;
            assert_eq!(consumption_id(&other, &a), id);
            assert_eq!(lookup(root.path(), &other, &a), None);
            other = s.clone();
            other.peer = libp2p::PeerId::random();
            assert_eq!(consumption_id(&other, &a), id);
            assert_eq!(lookup(root.path(), &other, &a), None);
            for role in ["witness", "primary"] {
                let path = root.path().join(role).join(hex::encode(id));
                let marker = fs::read(&path).unwrap();
                fs::remove_file(&path).unwrap();
                assert_eq!(lookup(root.path(), &s, &a), None);
                publish_new_private(&path, &marker).unwrap();
            }
            assert_eq!(lookup(root.path(), &s, &a).as_ref(), Some(&outcome));
        }
    }

    #[test]
    fn reserve_conflict_and_no_outcome_on_early_error() {
        let (s, a, sig, _) = fixture();
        for case in 0..3 {
            let root = replay_fixture();
            let worker = private_test_dir();
            let dir = directory(root.path(), consumption_id(&s, &a));
            let calls = std::cell::Cell::new(0);
            if case == 0 {
                let _pending = Pending::reserve(root.path(), &s, &a).unwrap();
            }
            assert!(
                demo(
                    root.path(),
                    worker.path(),
                    || {
                        let n = calls.get();
                        calls.set(n + 1);
                        if case == 2 && n > 0 {
                            Err("clock")
                        } else {
                            Ok(100)
                        }
                    },
                    |_| if case == 1 { Err("lost ack") } else { Ok(()) }
                )
                .is_err()
            );
            assert_eq!(lookup(root.path(), &s, &a), None);
            assert!(!dir.join("report").exists());
            assert_eq!(fs::read_dir(worker.path()).unwrap().count(), 0);
            assert!(
                demo(
                    root.path(),
                    worker.path(),
                    || Ok(100),
                    |_| panic!("repeat claim")
                )
                .is_err()
            );
        }
        let root = replay_fixture();
        let id = consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
        let pending = Pending::reserve(root.path(), &s, &a).unwrap();
        let report = directory(root.path(), id).join("report");
        publish_new_private(&report, b"occupied").unwrap();
        assert!(pending.publish(&Outcome::Completed).is_err());
        assert_eq!(fs::read(&report).unwrap(), b"occupied");
        assert_eq!(lookup(root.path(), &s, &a), None);
    }

    #[test]
    fn concurrent_lookup_never_returns_partial_outcome() {
        let root = replay_fixture();
        let (s, a, sig, _) = fixture();
        consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
        let pending = Pending::reserve(root.path(), &s, &a).unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|t| {
            let reader = t.spawn(|| {
                assert_eq!(lookup(root.path(), &s, &a), None);
                barrier.wait();
                for _ in 0..40 {
                    assert!(matches!(
                        lookup(root.path(), &s, &a),
                        None | Some(Outcome::Completed)
                    ));
                    std::thread::yield_now();
                }
            });
            barrier.wait();
            pending.publish(&Outcome::Completed).unwrap();
            reader.join().unwrap();
        });
        assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
    }
}

#[cfg(test)]
mod foreign_outcome_check {
    use super::super::{consume, replay_fixture, restart_fixture};
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn foreign_canonical_report_is_rejected_even_with_same_consumption_id() {
        let local = replay_fixture();
        let foreign = replay_fixture();
        let (s, a, sig) = restart_fixture();
        let mut other = s.clone();
        other.manifest[0] ^= 1;
        let other_sig = SigningKey::from_bytes(&[12; 32]).sign(&other.transcript().unwrap());
        let id = consume(local.path(), &s, &s, &a, &sig, 100).unwrap();
        assert_eq!(
            consume(foreign.path(), &other, &other, &a, &other_sig, 100).unwrap(),
            id
        );
        Pending::reserve(local.path(), &s, &a)
            .unwrap()
            .publish(&Outcome::Completed)
            .unwrap();
        Pending::reserve(foreign.path(), &other, &a)
            .unwrap()
            .publish(&Outcome::Completed)
            .unwrap();
        assert_eq!(lookup(foreign.path(), &other, &a), Some(Outcome::Completed));
        let report = directory(local.path(), id).join("report");
        let replacement = std::fs::read(directory(foreign.path(), id).join("report")).unwrap();
        std::fs::write(&report, &replacement).unwrap();
        assert_eq!(lookup(local.path(), &s, &a), None);
        assert_eq!(std::fs::read(&report).unwrap(), replacement);
    }
}
