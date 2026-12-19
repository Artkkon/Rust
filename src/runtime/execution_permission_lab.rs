//! Test-only DHEX codec; no execution authority or production entry point.
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::PeerId;
const MAGIC: &[u8; 6] = b"DHEX\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/ExecutionPermission/v1\0";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Scope {
    workload: [u8; 32],
    epoch: u32,
    peer: PeerId,
    manifest: [u8; 32],
    wasm: [u8; 32],
    profile: u8,
    resources: [u64; 4],
    issued: u64,
    expiry: u64,
    nonce: [u8; 32],
}
impl Scope {
    fn body(&self) -> Result<Vec<u8>, &'static str> {
        let peer = self.peer.to_bytes();
        if self.workload == [0; 32]
            || self.manifest == [0; 32]
            || self.wasm == [0; 32]
            || self.nonce == [0; 32]
            || !(1..=0x7fff_ffff).contains(&self.epoch)
            || !(1..=64).contains(&peer.len())
            || !(1..=3).contains(&self.profile)
            || self.resources[0] == 0
            || self.resources[1] == 0
            || self.issued == 0
            || !matches!(self.expiry.checked_sub(self.issued), Some(1..=300))
        {
            return Err("invalid execution scope");
        }
        let mut b = MAGIC.to_vec();
        b.extend(self.workload);
        b.extend(self.epoch.to_be_bytes());
        b.push(peer.len() as u8);
        b.extend(peer);
        b.extend(self.manifest);
        b.extend(self.wasm);
        b.push(self.profile);
        for r in self.resources {
            b.extend(r.to_be_bytes());
        }
        b.extend(self.issued.to_be_bytes());
        b.extend(self.expiry.to_be_bytes());
        b.extend(self.nonce);
        Ok(b)
    }
    fn decode(bytes: &[u8]) -> Result<(Self, Signature), &'static str> {
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
            let (a, b) = r
                .split_at_checked(n)
                .ok_or("truncated execution permission")?;
            *r = b;
            Ok(a)
        }
        fn arr<const N: usize>(r: &mut &[u8]) -> Result<[u8; N], &'static str> {
            take(r, N)?.try_into().map_err(|_| "invalid field")
        }
        if !(253..=316).contains(&bytes.len()) {
            return Err("invalid permission length");
        }
        let mut r = bytes
            .strip_prefix(MAGIC)
            .ok_or("invalid permission version")?;
        let workload = arr(&mut r)?;
        let epoch = u32::from_be_bytes(arr(&mut r)?);
        let n = usize::from(arr::<1>(&mut r)?[0]);
        if !(1..=64).contains(&n) {
            return Err("invalid peer length");
        }
        let raw = take(&mut r, n)?;
        let peer = PeerId::from_bytes(raw).map_err(|_| "invalid peer")?;
        if peer.to_bytes() != raw {
            return Err("noncanonical peer");
        }
        let manifest = arr(&mut r)?;
        let wasm = arr(&mut r)?;
        let profile = arr::<1>(&mut r)?[0];
        let mut resources = [0; 4];
        for v in &mut resources {
            *v = u64::from_be_bytes(arr(&mut r)?);
        }
        let issued = u64::from_be_bytes(arr(&mut r)?);
        let expiry = u64::from_be_bytes(arr(&mut r)?);
        let nonce = arr(&mut r)?;
        let signature = Signature::from_bytes(&arr(&mut r)?);
        let scope = Self {
            workload,
            epoch,
            peer,
            manifest,
            wasm,
            profile,
            resources,
            issued,
            expiry,
            nonce,
        };
        if !r.is_empty() || scope.body()?.as_slice() != &bytes[..bytes.len() - 64] {
            return Err("noncanonical permission");
        }
        Ok((scope, signature))
    }

    // Expected scope must come from independent local configuration, never the ticket.
    fn verify_expected(
        &self,
        expected: &Self,
        authority: &VerifyingKey,
        signature: &Signature,
        now: u64,
    ) -> Result<(), &'static str> {
        self.verify(authority, signature, now)?;
        if self != expected {
            return Err("execution scope differs from local approval");
        }
        Ok(())
    }

    fn transcript(&self) -> Result<Vec<u8>, &'static str> {
        Ok([DOMAIN, &self.body()?].concat())
    }
    fn verify(
        &self,
        authority: &VerifyingKey,
        signature: &Signature,
        now: u64,
    ) -> Result<(), &'static str> {
        if authority.is_weak() || now < self.issued || now >= self.expiry {
            return Err("invalid authority or time");
        }
        authority
            .verify_strict(&self.transcript()?, signature)
            .map_err(|_| "invalid execution signature")
    }
}

#[test]
fn signature_domain_and_time() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[7; 32]); // test fixture only
    let mut scope = Scope {
        workload: [1; 32],
        epoch: 1,
        peer: PeerId::random(),
        manifest: [2; 32],
        wasm: [3; 32],
        profile: 1,
        resources: [100, 64, 0, 0],
        issued: 100,
        expiry: 400,
        nonce: [4; 32],
    };
    let sig = key.sign(&scope.transcript().unwrap());
    assert!(scope.verify(&key.verifying_key(), &sig, 100).is_ok());
    assert!(scope.verify(&key.verifying_key(), &sig, 400).is_err());
    assert!(scope.verify(&key.verifying_key(), &sig, 99).is_err());
    assert!(
        scope
            .verify(&key.verifying_key(), &key.sign(&scope.body().unwrap()), 100)
            .is_err()
    );
    scope.resources[0] += 1;
    assert!(scope.verify(&key.verifying_key(), &sig, 100).is_err());
}

#[test]
fn codec_rejects_mutations_and_truncations() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[8; 32]);
    let scope = Scope {
        workload: [1; 32],
        epoch: 1,
        peer: PeerId::random(),
        manifest: [2; 32],
        wasm: [3; 32],
        profile: 2,
        resources: [100, 64, 0, 0],
        issued: 100,
        expiry: 400,
        nonce: [4; 32],
    };
    let sig = key.sign(&scope.transcript().unwrap());
    let mut bytes = scope.body().unwrap();
    bytes.extend(sig.to_bytes());
    let (decoded, signature) = Scope::decode(&bytes).unwrap();
    assert_eq!(decoded, scope);
    assert!(
        decoded
            .verify(&key.verifying_key(), &signature, 100)
            .is_ok()
    );
    for n in 0..bytes.len() {
        assert!(Scope::decode(&bytes[..n]).is_err());
    }
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(
            Scope::decode(&bad)
                .and_then(|(s, sig)| s.verify(&key.verifying_key(), &sig, 100))
                .is_err()
        );
    }
    bytes.push(0);
    assert!(Scope::decode(&bytes).is_err());
}

#[test]
fn valid_signature_cannot_override_local_scope() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[9; 32]);
    let expected = Scope {
        workload: [1; 32],
        epoch: 1,
        peer: PeerId::random(),
        manifest: [2; 32],
        wasm: [3; 32],
        profile: 3,
        resources: [100, 64, 0, 0],
        issued: 100,
        expiry: 400,
        nonce: [4; 32],
    };
    let sign = |s: &Scope| key.sign(&s.transcript().unwrap());
    assert!(
        expected
            .verify_expected(&expected, &key.verifying_key(), &sign(&expected), 100)
            .is_ok()
    );
    for i in 0..9 {
        let mut altered = expected.clone();
        match i {
            0 => altered.workload[0] ^= 1,
            1 => altered.epoch += 1,
            2 => altered.peer = PeerId::random(),
            3 => altered.manifest[0] ^= 1,
            4 => altered.wasm[0] ^= 1,
            5 => altered.profile = 1,
            6 => altered.resources[0] += 1,
            7 => altered.nonce[0] ^= 1,
            _ => altered.expiry -= 1,
        }
        let sig = sign(&altered);
        assert!(altered.verify(&key.verifying_key(), &sig, 100).is_ok());
        assert!(
            altered
                .verify_expected(&expected, &key.verifying_key(), &sig, 100)
                .is_err()
        );
    }
    let other = SigningKey::from_bytes(&[10; 32]);
    assert!(
        expected
            .verify_expected(&expected, &other.verifying_key(), &sign(&expected), 100)
            .is_err()
    );
}

#[cfg(any(windows, target_os = "linux"))]
fn replay_fixture() -> crate::owner_file_access::PrivateTestDir {
    let dir = crate::owner_file_access::private_test_dir();
    for name in ["witness", "primary"] {
        crate::owner_file_access::init_private_directory(&dir.path().join(name)).unwrap();
    }
    dir
}

#[cfg(any(windows, target_os = "linux"))]
fn assert_records(root: &std::path::Path, count: usize) {
    for name in ["witness", "primary"] {
        assert_eq!(std::fs::read_dir(root.join(name)).unwrap().count(), count);
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn consumption_id(scope: &Scope, authority: &VerifyingKey) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/ExecutionPermission/consumed/v1\0");
    hash.update(authority.as_bytes());
    hash.update(scope.workload);
    hash.update(scope.epoch.to_be_bytes());
    hash.update(scope.nonce);
    hash.finalize().into()
}

#[cfg(any(windows, target_os = "linux"))]
fn marker(role: &str, id: &[u8; 32]) -> Vec<u8> {
    [b"DHEX consumed v2\0".as_slice(), role.as_bytes(), b"\0", id].concat()
}

#[cfg(any(windows, target_os = "linux"))]
#[derive(Debug, PartialEq)]
enum LocalEvidence {
    BothMarkersPresent,
    Indeterminate,
}

// Diagnostic only. Neither state authorizes execution or reports a worker outcome.
#[cfg(any(windows, target_os = "linux"))]
fn inspect_local(root: &std::path::Path, id: [u8; 32]) -> LocalEvidence {
    use std::io::Read;
    for role in ["witness", "primary"] {
        let path = root.join(role).join(hex::encode(id));
        let Ok(file) = crate::owner_file_access::open_regular(&path, true) else {
            return LocalEvidence::Indeterminate;
        };
        let expected = marker(role, &id);
        let mut bytes = Vec::new();
        if file
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes != expected
        {
            return LocalEvidence::Indeterminate;
        }
    }
    LocalEvidence::BothMarkersPresent
}

// Lab only: caller provisions and protects the state directory. No automatic
// recreation, pruning or rollback recovery. Publication failure denies use.
#[cfg(any(windows, target_os = "linux"))]
fn consume(
    root: &std::path::Path,
    scope: &Scope,
    expected: &Scope,
    authority: &VerifyingKey,
    signature: &Signature,
    now: u64,
) -> Result<[u8; 32], &'static str> {
    scope.verify_expected(expected, authority, signature, now)?;
    let id = consumption_id(scope, authority);
    let leaf = hex::encode(id);
    // Never undo a successful first publication on a second-write failure.
    // Either surviving name blocks replay. Both directories share a failure domain.
    for name in ["witness", "primary"] {
        crate::owner_file_access::publish_new_private(
            &root.join(name).join(&leaf),
            &marker(name, &id),
        )?;
    }
    Ok(id)
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn consumption_is_exclusive_and_persists_on_reopen() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[11; 32]);
    let scope = Scope {
        workload: [1; 32],
        epoch: 1,
        peer: PeerId::random(),
        manifest: [2; 32],
        wasm: [3; 32],
        profile: 1,
        resources: [100, 64, 0, 0],
        issued: 100,
        expiry: 400,
        nonce: [4; 32],
    };
    let sig = key.sign(&scope.transcript().unwrap());
    let authority = key.verifying_key();
    let dir = replay_fixture();
    let root = dir.path();
    assert!(consume(&root.join("missing"), &scope, &scope, &authority, &sig, 100).is_err());
    let barrier = std::sync::Barrier::new(2);
    let wins = std::thread::scope(|t| {
        let attempt = || {
            barrier.wait();
            consume(root, &scope, &scope, &authority, &sig, 100).is_ok()
        };
        let a = t.spawn(attempt);
        let b = t.spawn(attempt);
        usize::from(a.join().unwrap()) + usize::from(b.join().unwrap())
    });
    assert_eq!(wins, 1);
    assert!(consume(root, &scope, &scope, &authority, &sig, 100).is_err());
    assert_records(root, 1);
}

#[cfg(any(windows, target_os = "linux"))]
fn restart_fixture() -> (Scope, VerifyingKey, Signature) {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[12; 32]);
    let peer = PeerId::from_bytes(
        &[0x12, 0x20]
            .into_iter()
            .chain([13u8; 32])
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let scope = Scope {
        workload: [1; 32],
        epoch: 1,
        peer,
        manifest: [2; 32],
        wasm: [3; 32],
        profile: 1,
        resources: [100, 64, 0, 0],
        issued: 100,
        expiry: 400,
        nonce: [4; 32],
    };
    let sig = key.sign(&scope.transcript().unwrap());
    (scope, key.verifying_key(), sig)
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
#[ignore = "subprocess helper"]
fn consume_then_exit_child() {
    let root = std::env::var_os("DH_DHEX_RESTART_TEST_DIR").expect("test directory required");
    let (scope, authority, sig) = restart_fixture();
    let id = consume(
        std::path::Path::new(&root),
        &scope,
        &scope,
        &authority,
        &sig,
        100,
    )
    .unwrap();
    if std::env::var_os("DH_DHEX_LOST_ACK").is_some() {
        LabRegistry::default().claim(id).unwrap();
        // Process lost after insertion but before the caller receives a reply.
        std::process::exit(74);
    }
    // Exit without unwinding, after publication and before any worker spawn.
    std::process::exit(73);
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn consumed_permission_survives_process_exit_before_spawn() {
    for lost_ack in [false, true] {
        let dir = replay_fixture();
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.env_remove("DH_DHEX_LOST_ACK");
        if lost_ack {
            cmd.env("DH_DHEX_LOST_ACK", "1");
        }
        let status = cmd
            .args([
                "--exact",
                "runtime::execution_permission_lab::consume_then_exit_child",
                "--ignored",
            ])
            .env("DH_DHEX_RESTART_TEST_DIR", dir.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(if lost_ack { 74 } else { 73 }));
        let (scope, authority, sig) = restart_fixture();
        let id = consumption_id(&scope, &authority);
        assert_eq!(
            inspect_local(dir.path(), id),
            LocalEvidence::BothMarkersPresent
        );
        assert!(consume(dir.path(), &scope, &scope, &authority, &sig, 100).is_err());
        assert_records(dir.path(), 1);
    }
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn single_record_loss_or_corruption_cannot_reopen_permission() {
    let (scope, authority, sig) = restart_fixture();
    for name in ["primary", "witness"] {
        for remove in [true, false] {
            let dir = replay_fixture();
            let attempt = || consume(dir.path(), &scope, &scope, &authority, &sig, 100);
            attempt().unwrap();
            assert_records(dir.path(), 1);
            let record = std::fs::read_dir(dir.path().join(name))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            if remove {
                std::fs::remove_file(record).unwrap();
            } else {
                std::fs::write(record, b"invalid").unwrap();
            }
            assert!(attempt().is_err());
            assert!(attempt().is_err());
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn failure_between_publications_burns_permission() {
    let (scope, authority, sig) = restart_fixture();
    let dir = replay_fixture();
    let primary = dir.path().join("primary");
    std::fs::remove_dir(&primary).unwrap();
    let attempt = || consume(dir.path(), &scope, &scope, &authority, &sig, 100);
    assert!(attempt().is_err());
    assert!(!primary.exists());
    assert_eq!(
        std::fs::read_dir(dir.path().join("witness"))
            .unwrap()
            .count(),
        1
    );
    crate::owner_file_access::init_private_directory(&primary).unwrap();
    assert!(attempt().is_err());
    assert_eq!(std::fs::read_dir(primary).unwrap().count(), 0);
}

// Simulated independent host policy inputs; never evidence of real admission.
#[cfg(any(windows, target_os = "linux"))]
struct LabHostPolicy {
    approved: bool,
    backend_supported: bool,
    privacy_satisfied: bool,
    maximum_resources: [u64; 4],
}

#[cfg(any(windows, target_os = "linux"))]
fn consume_with_lab_policy(
    root: &std::path::Path,
    scope: &Scope,
    expected: &Scope,
    authority: &VerifyingKey,
    signature: &Signature,
    now: u64,
    policy: &LabHostPolicy,
) -> Result<[u8; 32], &'static str> {
    scope.verify_expected(expected, authority, signature, now)?;
    if !policy.approved
        || !policy.backend_supported
        || !policy.privacy_satisfied
        || scope
            .resources
            .iter()
            .zip(policy.maximum_resources)
            .any(|(requested, limit)| *requested > limit)
    {
        return Err("lab host policy denied execution");
    }
    consume(root, scope, expected, authority, signature, now)
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn host_policy_veto_precedes_consumption() {
    let (scope, authority, sig) = restart_fixture();
    let dir = replay_fixture();
    for veto in 0..7 {
        let mut policy = LabHostPolicy {
            approved: true,
            backend_supported: true,
            privacy_satisfied: true,
            maximum_resources: scope.resources,
        };
        match veto {
            0 => policy.approved = false,
            1 => policy.backend_supported = false,
            2 => policy.privacy_satisfied = false,
            3 => policy.maximum_resources[0] -= 1,
            4 => policy.maximum_resources[1] -= 1,
            5 => {
                let mut altered = scope.clone();
                altered.resources[2] = 1;
                use ed25519_dalek::{Signer, SigningKey};
                let signed = SigningKey::from_bytes(&[12; 32]).sign(&altered.transcript().unwrap());
                assert!(
                    consume_with_lab_policy(
                        dir.path(),
                        &altered,
                        &altered,
                        &authority,
                        &signed,
                        100,
                        &policy
                    )
                    .is_err()
                );
                continue;
            }
            _ => {
                let mut altered = scope.clone();
                altered.resources[3] = 1;
                use ed25519_dalek::{Signer, SigningKey};
                let signed = SigningKey::from_bytes(&[12; 32]).sign(&altered.transcript().unwrap());
                assert!(
                    consume_with_lab_policy(
                        dir.path(),
                        &altered,
                        &altered,
                        &authority,
                        &signed,
                        100,
                        &policy
                    )
                    .is_err()
                );
                continue;
            }
        }
        assert!(
            consume_with_lab_policy(dir.path(), &scope, &scope, &authority, &sig, 100, &policy)
                .is_err()
        );
    }
    assert_records(dir.path(), 0);
    let policy = LabHostPolicy {
        approved: true,
        backend_supported: true,
        privacy_satisfied: true,
        maximum_resources: scope.resources,
    };
    assert!(
        consume_with_lab_policy(dir.path(), &scope, &scope, &authority, &sig, 100, &policy).is_ok()
    );
    assert!(
        consume_with_lab_policy(dir.path(), &scope, &scope, &authority, &sig, 100, &policy)
            .is_err()
    );
}

// A per-experiment model outside the local snapshot. Volatile, no network,
// no production trust role. Sharing the same instance is an explicit assumption.
#[cfg(any(windows, target_os = "linux"))]
#[derive(Default)]
struct LabRegistry(std::sync::Mutex<std::collections::HashSet<[u8; 32]>>);

#[cfg(any(windows, target_os = "linux"))]
impl LabRegistry {
    fn claim(&self, id: [u8; 32]) -> Result<(), &'static str> {
        let mut used = self.0.lock().map_err(|_| "registry unavailable")?;
        if !used.insert(id) {
            return Err("registry replay");
        }
        Ok(())
    }
}

#[cfg(any(windows, target_os = "linux"))]
mod outcome;

#[cfg(any(windows, target_os = "linux"))]
mod delivery;

// Fixed embedded demo only. CPU millicores are NOT enforced by the existing
// CPU-time quota; this fixture is not a general resource contract.
#[cfg(any(windows, target_os = "linux"))]
fn run_fixed_demo(
    root: &std::path::Path,
    worker: &std::path::Path,
    scope: &Scope,
    expected: &Scope,
    authority: &VerifyingKey,
    signature: &Signature,
    clock: impl Fn() -> Result<u64, &'static str>,
    policy: &LabHostPolicy,
    claim: impl FnOnce([u8; 32]) -> Result<(), &'static str>,
) -> Result<super::worker_lab::Outcome, &'static str> {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(super::build_demo_wasm_app()).into();
    if scope.wasm != digest || scope.profile != 1 || scope.resources != [1000, 512, 0, 0] {
        return Err("unsupported fixed demo scope");
    }
    let now = clock()?;
    let id = consume_with_lab_policy(root, scope, expected, authority, signature, now, policy)?;
    claim(id)?;
    let pending = outcome::Pending::reserve(root, expected, authority)?;
    let after = clock()?;
    if after < now {
        return Err("lab clock moved backwards");
    }
    scope.verify_expected(expected, authority, signature, after)?;
    let (observed, reply) = super::worker_lab::supervise_with_reply(
        worker,
        "demo",
        std::time::Duration::from_secs(15),
        || false,
    )
    .map_err(|_| "worker outcome unknown")?;
    pending.publish(&observed, reply.as_deref())?;
    if let Some(bytes) = reply {
        if outcome::lookup_reply(root, expected, authority) != Some(bytes) {
            return Err("response readback uncertain");
        }
    } else if outcome::lookup(root, expected, authority).as_ref() != Some(&observed) {
        return Err("outcome readback uncertain");
    }
    Ok(observed)
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn fixed_demo_requires_one_use_permission() {
    let registry = LabRegistry::default();
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let (mut scope, authority, _) = restart_fixture();
    scope.wasm = Sha256::digest(super::build_demo_wasm_app()).into();
    scope.resources = [1000, 512, 0, 0];
    let key = SigningKey::from_bytes(&[12; 32]);
    let sig = key.sign(&scope.transcript().unwrap());
    let root = replay_fixture();
    let worker = crate::owner_file_access::private_test_dir();
    let mut policy = LabHostPolicy {
        approved: false,
        backend_supported: true,
        privacy_satisfied: true,
        maximum_resources: scope.resources,
    };
    assert!(
        run_fixed_demo(
            root.path(),
            worker.path(),
            &scope,
            &scope,
            &authority,
            &sig,
            || Ok(100),
            &policy,
            |id| registry.claim(id),
        )
        .is_err()
    );
    assert_eq!(std::fs::read_dir(worker.path()).unwrap().count(), 0);
    assert_records(root.path(), 0);
    policy.approved = true;
    let mut wrong = scope.clone();
    wrong.wasm[0] ^= 1;
    let wrong_sig = key.sign(&wrong.transcript().unwrap());
    assert!(
        run_fixed_demo(
            root.path(),
            worker.path(),
            &wrong,
            &wrong,
            &authority,
            &wrong_sig,
            || Ok(100),
            &policy,
            |id| registry.claim(id),
        )
        .is_err()
    );
    assert_records(root.path(), 0);
    assert_eq!(
        run_fixed_demo(
            root.path(),
            worker.path(),
            &scope,
            &scope,
            &authority,
            &sig,
            || Ok(100),
            &policy,
            |id| registry.claim(id),
        )
        .unwrap(),
        super::worker_lab::Outcome::Completed
    );
    // Lose the witness after a real demo. The primary must still veto a new worker.
    let witness = root.path().join("witness");
    let record = std::fs::read_dir(witness)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(record).unwrap();
    let second = crate::owner_file_access::private_test_dir();
    assert!(
        run_fixed_demo(
            root.path(),
            second.path(),
            &scope,
            &scope,
            &authority,
            &sig,
            || Ok(100),
            &policy,
            |id| registry.claim(id),
        )
        .is_err()
    );
    assert_eq!(std::fs::read_dir(second.path()).unwrap().count(), 0);
    assert_records(root.path(), 1);
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn fixed_demo_burns_permission_when_clock_fails_after_consumption() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let (mut scope, authority, _) = restart_fixture();
    scope.wasm = Sha256::digest(super::build_demo_wasm_app()).into();
    scope.resources = [1000, 512, 0, 0];
    let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
    let policy = LabHostPolicy {
        approved: true,
        backend_supported: true,
        privacy_satisfied: true,
        maximum_resources: scope.resources,
    };
    for next in [Ok(scope.expiry), Ok(99), Err("clock unavailable")] {
        let registry = LabRegistry::default();
        let root = replay_fixture();
        let worker = crate::owner_file_access::private_test_dir();
        let calls = std::cell::Cell::new(0);
        let clock = || {
            let n = calls.get();
            calls.set(n + 1);
            if n == 0 { Ok(100) } else { next }
        };
        assert!(
            run_fixed_demo(
                root.path(),
                worker.path(),
                &scope,
                &scope,
                &authority,
                &sig,
                clock,
                &policy,
                |id| registry.claim(id),
            )
            .is_err()
        );
        assert_eq!(calls.get(), 2);
        assert_records(root.path(), 1);
        assert_eq!(std::fs::read_dir(worker.path()).unwrap().count(), 0);
        assert!(
            run_fixed_demo(
                root.path(),
                worker.path(),
                &scope,
                &scope,
                &authority,
                &sig,
                || Ok(100),
                &policy,
                |id| registry.claim(id),
            )
            .is_err()
        );
    }
}

#[cfg(any(windows, target_os = "linux"))]
mod rollback {
    use super::super::worker_lab::Outcome;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    // Each call starts from the same empty local snapshot, with a new worker dir.
    fn attempt(
        nonce: u8,
        claim: impl FnOnce([u8; 32]) -> Result<(), &'static str>,
    ) -> Result<Outcome, &'static str> {
        let (mut scope, authority, _) = restart_fixture();
        scope.nonce = [nonce; 32];
        scope.wasm = Sha256::digest(super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
        let policy = LabHostPolicy {
            approved: true,
            backend_supported: true,
            privacy_satisfied: true,
            maximum_resources: scope.resources,
        };
        let root = replay_fixture();
        let worker = crate::owner_file_access::private_test_dir();
        let result = run_fixed_demo(
            root.path(),
            worker.path(),
            &scope,
            &scope,
            &authority,
            &sig,
            || Ok(100),
            &policy,
            claim,
        );
        assert_records(root.path(), 1);
        // Successful execution and lost responses leave identical local evidence.
        assert_eq!(
            inspect_local(root.path(), consumption_id(&scope, &authority)),
            LocalEvidence::BothMarkersPresent
        );
        if result.is_err() {
            assert_eq!(std::fs::read_dir(worker.path()).unwrap().count(), 0);
        }
        result
    }

    #[test]
    fn restored_copies_share_one_winner() {
        let registry = LabRegistry::default();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            let run = || {
                barrier.wait();
                attempt(4, |id| registry.claim(id))
            };
            let a = threads.spawn(run);
            let b = threads.spawn(run);
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert!(results.contains(&Ok(Outcome::Completed)), "{results:?}");
            assert!(results.contains(&Err("registry replay")), "{results:?}");
        });
        assert_eq!(attempt(4, |id| registry.claim(id)), Err("registry replay"));
        assert_eq!(attempt(5, |id| registry.claim(id)), Ok(Outcome::Completed));
    }

    #[test]
    fn losing_registry_and_local_history_allows_replay_in_this_model() {
        // Negative control: the model cannot distinguish two fresh histories.
        for _ in 0..2 {
            let empty = LabRegistry::default();
            assert_eq!(attempt(4, |id| empty.claim(id)), Ok(Outcome::Completed));
        }
    }

    #[test]
    fn missing_acknowledgement_never_starts_guest() {
        let registry = LabRegistry::default();
        assert_eq!(attempt(4, |_| Err("offline")), Err("offline"));
        assert_eq!(
            attempt(4, |id| {
                registry.claim(id)?;
                Err("reply lost")
            }),
            Err("reply lost")
        );
        assert_eq!(attempt(4, |id| registry.claim(id)), Err("registry replay"));
    }
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn recovery_is_read_only_and_rejects_ambiguous_evidence() {
    use LocalEvidence::{BothMarkersPresent, Indeterminate};
    let (scope, authority, sig) = restart_fixture();
    let id = consumption_id(&scope, &authority);
    let mut other = id;
    other[0] ^= 1;
    for (role, opposite) in [("primary", "witness"), ("witness", "primary")] {
        let dir = replay_fixture();
        let root = dir.path();
        assert_eq!(inspect_local(root, id), Indeterminate);
        assert_records(root, 0);
        consume(root, &scope, &scope, &authority, &sig, 100).unwrap();
        assert_eq!(inspect_local(root, id), BothMarkersPresent);
        assert_eq!(inspect_local(root, other), Indeterminate);
        assert_records(root, 1);
        let path = root.join(role).join(hex::encode(id));
        let good = marker(role, &id);
        for bad in [
            b"DHEX consumed v1\n".to_vec(),
            marker(opposite, &id),
            marker(role, &other),
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), &[0]].concat(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            for _ in 0..2 {
                assert_eq!(inspect_local(root, id), Indeterminate);
                assert_eq!(std::fs::read(&path).unwrap(), bad);
            }
            assert!(consume(root, &scope, &scope, &authority, &sig, 100).is_err());
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(inspect_local(root, id), Indeterminate);
        assert!(!path.exists());
        std::fs::remove_dir(root.join(role)).unwrap();
        assert_eq!(inspect_local(root, id), Indeterminate);
        assert!(!root.join(role).exists());
    }
}
