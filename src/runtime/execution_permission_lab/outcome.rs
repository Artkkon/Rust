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
    dir: PathBuf,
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
        Ok(Self { dir, bound })
    }

    pub(super) fn publish(
        self,
        outcome: &Outcome,
        reply: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        match (outcome, reply) {
            (Outcome::Completed, Some(bytes)) if bytes == RESPONSE => {
                publish_new_private(&self.dir.join("response"), bytes)
                    .map_err(|_| "response publication uncertain")?;
            }
            (Outcome::Completed, _) | (_, Some(_)) => {
                return Err("inconsistent supervisor response");
            }
            (_, None) => {}
        }
        // Publish the report last. Never expose an orphan response as a result.
        publish_new_private(&self.dir.join("report"), &encode(&self.bound, outcome))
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

// Status-only reports remain readable via lookup. Never synthesize missing
// output from the demo constant, even when a legacy report says Completed.
pub(super) fn lookup_reply(
    root: &Path,
    expected: &Scope,
    authority: &VerifyingKey,
) -> Option<Vec<u8>> {
    if lookup(root, expected, authority)? != Outcome::Completed {
        return None;
    }
    let path = directory(root, consumption_id(expected, authority)).join("response");
    let file = open_regular(&path, true).ok()?;
    let mut bytes = Vec::with_capacity(RESPONSE.len() + 1);
    file.take((RESPONSE.len() + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    // lookup matched the canonical Completed digest of exactly RESPONSE.
    (bytes == RESPONSE).then_some(bytes)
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
                    assert_eq!(lookup_reply(&root, &s, &a).as_deref(), Some(RESPONSE));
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
            "orphan" => {
                let id = consume(&root, &s, &s, &a, &sig, 100).unwrap();
                let _pending = Pending::reserve(&root, &s, &a).unwrap();
                publish_new_private(&directory(&root, id).join("response"), RESPONSE).unwrap();
            }
            _ => panic!("unknown fixture mode"),
        }
        std::process::exit(73);
    }

    #[test]
    fn subprocess_recovery_and_interruption() {
        for case in ["completed", "before", "after", "orphan"] {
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
                let response = report.with_file_name("response");
                let bytes = fs::read(&response).unwrap();
                let response_time = fs::metadata(&response).unwrap().modified().unwrap();
                fs::remove_dir_all(worker.path()).unwrap();
                invoke("read");
                assert_eq!(fs::read(&response).unwrap(), bytes);
                assert_eq!(
                    fs::metadata(&response).unwrap().modified().unwrap(),
                    response_time
                );
                assert_eq!(fs::read(&report).unwrap(), before);
                assert_eq!(fs::metadata(&report).unwrap().modified().unwrap(), mtime);
                assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
            } else {
                assert_eq!(lookup(root.path(), &s, &a), None);
                assert!(!report.exists());
                assert_eq!(lookup_reply(root.path(), &s, &a), None);
            }
            assert_eq!(worker.path().join("ready").exists(), case == "after");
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
    fn retained_buffer_and_corruption() {
        let root = replay_fixture();
        let worker = private_test_dir();
        let (s, a, sig, _) = fixture();
        let id = consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
        let pending = Pending::reserve(root.path(), &s, &a).unwrap();
        let (status, reply) = crate::runtime::worker_lab::supervise_with_reply(
            worker.path(),
            "demo",
            Duration::from_secs(15),
            || false,
        )
        .unwrap();
        assert_eq!(status, Outcome::Completed);
        let reply = reply.unwrap();
        assert_eq!(reply, RESPONSE);
        fs::write(worker.path().join("reply"), b"mutated after return").unwrap();
        pending.publish(&status, Some(&reply)).unwrap();
        let dir = directory(root.path(), id);
        let response = dir.join("response");
        assert_eq!(fs::read(&response).unwrap(), reply);
        let mut bad = reply.clone();
        bad[0] ^= 1;
        for data in [
            reply[..reply.len() - 1].to_vec(),
            [reply.as_slice(), &[0]].concat(),
            bad,
        ] {
            fs::write(&response, &data).unwrap();
            assert_eq!(lookup_reply(root.path(), &s, &a), None);
            assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
            assert_eq!(fs::read(&response).unwrap(), data);
        }
        fs::write(&response, &reply).unwrap();
        for role in ["witness", "primary"] {
            let marker = root.path().join(role).join(hex::encode(id));
            let bytes = fs::read(&marker).unwrap();
            fs::remove_file(&marker).unwrap();
            assert_eq!(lookup_reply(root.path(), &s, &a), None);
            assert_eq!(lookup(root.path(), &s, &a), None);
            publish_new_private(&marker, &bytes).unwrap();
        }
        let mut other = s.clone();
        other.manifest[0] ^= 1;
        assert_eq!(consumption_id(&other, &a), id);
        assert_eq!(lookup_reply(root.path(), &other, &a), None);
        other = s.clone();
        other.peer = libp2p::PeerId::random();
        assert_eq!(consumption_id(&other, &a), id);
        assert_eq!(lookup_reply(root.path(), &other, &a), None);
        fs::remove_file(&response).unwrap();
        assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
        assert_eq!(lookup_reply(root.path(), &s, &a), None);
        assert!(!response.exists());
        let next = private_test_dir();
        assert!(
            demo(
                root.path(),
                next.path(),
                || Ok(100),
                |_| panic!("replay claim")
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(next.path()).unwrap().count(), 0);
    }

    #[test]
    fn legacy_status_and_exclusive_publication() {
        let (s, a, sig, _) = fixture();
        for case in 0..7 {
            let root = replay_fixture();
            let id = consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
            let pending = Pending::reserve(root.path(), &s, &a).unwrap();
            let dir = directory(root.path(), id);
            let report = dir.join("report");
            let response = dir.join("response");
            match case {
                0 => {
                    publish_new_private(
                        &report,
                        &encode(&binding(&s, &a).unwrap(), &Outcome::Completed),
                    )
                    .unwrap();
                    assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
                }
                1 => {
                    assert!(pending.publish(&Outcome::Completed, None).is_err());
                }
                2 => {
                    assert!(
                        pending
                            .publish(&Outcome::Completed, Some(b"wrong"))
                            .is_err()
                    );
                }
                3 => {
                    assert!(pending.publish(&Outcome::Failed, Some(RESPONSE)).is_err());
                }
                4 => {
                    publish_new_private(&response, b"occupied").unwrap();
                    assert!(
                        pending
                            .publish(&Outcome::Completed, Some(RESPONSE))
                            .is_err()
                    );
                    assert_eq!(fs::read(&response).unwrap(), b"occupied");
                }
                5 => {
                    publish_new_private(&report, b"occupied").unwrap();
                    assert!(
                        pending
                            .publish(&Outcome::Completed, Some(RESPONSE))
                            .is_err()
                    );
                    assert_eq!(fs::read(&report).unwrap(), b"occupied");
                    assert_eq!(fs::read(&response).unwrap(), RESPONSE);
                }
                _ => {
                    assert!(
                        pending
                            .publish(&Outcome::Cancelled, Some(RESPONSE))
                            .is_err()
                    );
                }
            }
            assert_eq!(lookup_reply(root.path(), &s, &a), None);
            if case != 0 {
                assert_eq!(lookup(root.path(), &s, &a), None);
            }
            let worker = private_test_dir();
            assert!(
                demo(
                    root.path(),
                    worker.path(),
                    || Ok(100),
                    |_| panic!("repeated claim")
                )
                .is_err()
            );
            assert_eq!(fs::read_dir(worker.path()).unwrap().count(), 0);
        }
        for status in [Outcome::Failed, Outcome::Timeout, Outcome::Cancelled] {
            let root = replay_fixture();
            let id = consume(root.path(), &s, &s, &a, &sig, 100).unwrap();
            Pending::reserve(root.path(), &s, &a)
                .unwrap()
                .publish(&status, None)
                .unwrap();
            assert_eq!(lookup(root.path(), &s, &a).as_ref(), Some(&status));
            assert_eq!(lookup_reply(root.path(), &s, &a), None);
            assert!(!directory(root.path(), id).join("response").exists());
        }
    }

    #[test]
    fn supervisor_does_not_return_uncommitted_bytes() {
        for mode in ["failed", "oversize", "uncommitted"] {
            let worker = private_test_dir();
            assert_eq!(
                crate::runtime::worker_lab::supervise_with_reply(
                    worker.path(),
                    mode,
                    Duration::from_secs(15),
                    || false
                )
                .unwrap(),
                (Outcome::Failed, None)
            );
        }
        let worker = private_test_dir();
        assert_eq!(
            crate::runtime::worker_lab::supervise_with_reply(
                worker.path(),
                "demo",
                Duration::ZERO,
                || false
            )
            .unwrap(),
            (Outcome::Timeout, None)
        );
        assert_eq!(
            crate::runtime::worker_lab::supervise_with_reply(
                worker.path(),
                "demo",
                Duration::from_secs(15),
                || true
            )
            .unwrap(),
            (Outcome::Cancelled, None)
        );
        assert_eq!(fs::read_dir(worker.path()).unwrap().count(), 0);
        let worker = private_test_dir();
        assert_eq!(
            crate::runtime::worker_lab::supervise_with_reply(
                worker.path(),
                "after",
                Duration::from_secs(15),
                || worker.path().join("waiting").is_file()
            )
            .unwrap(),
            (Outcome::Cancelled, None)
        );
        assert_eq!(fs::read(worker.path().join("reply")).unwrap(), RESPONSE);
    }
}

#[cfg(test)]
mod cross_revision_check {
    use super::super::{replay_fixture, restart_fixture};
    use super::*;
    #[test]
    #[ignore = "requires separately built OUTCOME-01 test executable"]
    fn actual_previous_binary_report_has_status_but_no_reply() {
        let old = std::env::var_os("DH_GPT_OUTCOME01_EXE").expect("old test executable");
        let root = replay_fixture();
        let worker = crate::owner_file_access::private_test_dir();
        let status = std::process::Command::new(old)
            .args([
                "--exact",
                "runtime::execution_permission_lab::outcome::independent_outcome::child",
                "--ignored",
            ])
            .env("DH_OUTCOME_FIXTURE", root.path())
            .env("DH_OUTCOME_WORKER", worker.path())
            .env("DH_OUTCOME_CASE", "completed")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let (mut s, a, _) = restart_fixture();
        s.wasm = Sha256::digest(crate::runtime::build_demo_wasm_app()).into();
        s.resources = [1000, 512, 0, 0];
        let dir = directory(root.path(), consumption_id(&s, &a));
        let before = std::fs::read(dir.join("report")).unwrap();
        assert!(!dir.join("response").exists());
        for _ in 0..2 {
            assert_eq!(lookup(root.path(), &s, &a), Some(Outcome::Completed));
            assert_eq!(lookup_reply(root.path(), &s, &a), None);
        }
        assert_eq!(std::fs::read(dir.join("report")).unwrap(), before);
        assert!(!dir.join("response").exists());
    }
}
