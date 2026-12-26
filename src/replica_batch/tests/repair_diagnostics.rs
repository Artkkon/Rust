use super::*;
use crate::{
    owner_data::{self, DataContext, DataKind},
    owner_file_access::{
        init_private_directory, private_test_dir, publish_new_private, PrivateTestDir,
    },
    owner_key_registry::KeyCheckpoint,
    privacy_profile::PrivacyProfile,
    tenant_identity::WorkloadId,
    tenant_identity_recovery::TenantRecoveryBundleV2,
    workload_keys::WorkloadKeyMaterial,
};
use std::collections::BTreeMap;

pub(in crate::replica_batch) struct Case {
    pub(in crate::replica_batch) dir: PrivateTestDir,
    batch: Fixture,
    pub(in crate::replica_batch) args: Vec<OsString>,
    candidate: PeerId,
    checkpoint: KeyCheckpoint,
}

impl Case {
    fn new(count: usize) -> Self {
        let owner =
            hex::decode(include_str!("../../../tests/fixtures/dhti-v2.hex").trim()).unwrap();
        Self::with_owner(count, &owner, None, [1; 32])
    }

    pub(in crate::replica_batch) fn with_owner(
        count: usize,
        owner: &[u8],
        authority: Option<SigningKey>,
        workload: [u8; 32],
    ) -> Self {
        let dir = private_test_dir();
        let root = dir.path();
        let descriptor = TenantRecoveryBundleV2::from_bytes(owner).unwrap();
        publish_new_private(&root.join("owner.dhti"), owner).unwrap();
        let mut batch = Fixture::new(count);
        if let Some(key) = authority {
            batch.key = key;
        }
        let ctx = Context {
            workload,
            ..batch.membership.context()
        };
        let id = WorkloadId::from_bytes(ctx.workload);
        let mut members = batch.membership.members().to_vec();
        members
            .iter_mut()
            .find(|m| m.peer == batch.approvals[0].receiver)
            .unwrap()
            .catch_up = true;
        let roster = replica_membership::issue(&ctx, &members, &batch.key).unwrap();
        batch.membership = VerifiedMembership::verify(
            &roster,
            ctx,
            blake3::hash(&roster).as_bytes(),
            batch.key.verifying_key().as_bytes(),
        )
        .unwrap();
        batch.record = owner_data::seal(
            &WorkloadKeyMaterial::generate(id).unwrap(),
            DataContext {
                workload_id: id,
                epoch: 1,
                profile: PrivacyProfile::Standard,
                manifest_hash: batch.policy.manifest,
                kind: DataKind::Payload,
                sequence: 0,
                record_id: [4; 32],
                envelope_hash: batch.policy.envelope,
            },
            b"immutable test payload",
        )
        .unwrap();
        for i in 0..count {
            let (approval, op, grant) = batch.transfer(i, 100, 200);
            batch.approvals[i] = approval;
            batch.operations[i] = op;
            batch.grants[i] = grant;
        }
        let pins = save_fixture(&batch, &root.join("batch"), count);
        publish_new_private(&root.join("record.dhdr"), &batch.record).unwrap();
        init_private_directory(&root.join("membership-log")).unwrap();
        init_private_directory(&root.join("freshness")).unwrap();
        let checkpoint =
            KeyCheckpoint::initial(*descriptor.fingerprint(), id, batch.policy.envelope).unwrap();
        checkpoint
            .enroll_freshness(&root.join("freshness"))
            .unwrap();
        let candidate = Keypair::generate_ed25519().public().to_peer_id();
        let mut args: Vec<OsString> = vec![
            root.join("batch/replica-01").into(),
            hex::encode(pins[0]).into(),
            hex::encode(batch.membership.hash()).into(),
            root.join("record.dhdr").into(),
            blake3::hash(&batch.record).to_hex().to_string().into(),
            batch.record.len().to_string().into(),
            batch.approvals[1].receiver.to_string().into(),
            candidate.to_string().into(),
        ];
        let plan = load_repair_plan(args.clone().into_iter()).unwrap();
        args.extend([
            "--expect-plan".into(),
            plan.pin().to_string().into(),
            "--membership".into(),
            root.join("batch/membership.dhrm").into(),
            "--membership-journal".into(),
            root.join("membership-log").into(),
            "--expect-current-membership".into(),
            hex::encode(batch.membership.hash()).into(),
            "--descriptor".into(),
            root.join("owner.dhti").into(),
            "--expect-fingerprint".into(),
            hex::encode(descriptor.fingerprint()).into(),
            "--freshness".into(),
            root.join("freshness").into(),
            "--expect-checkpoint-hash".into(),
            hex::encode(checkpoint.hash()).into(),
        ]);
        Self {
            dir,
            batch,
            args,
            candidate,
            checkpoint,
        }
    }

    pub(in crate::replica_batch) fn voter_keys(&self) -> &[Keypair] {
        &self.batch.nodes
    }

    fn call(&self, args: Vec<OsString>) -> Result<String, &'static str> {
        let before = snapshot(self.dir.path());
        let mut output = Vec::new();
        let result = repair::diagnose(args.into_iter(), &mut output);
        assert_eq!(snapshot(self.dir.path()), before);
        if result.is_err() {
            assert!(output.is_empty());
        }
        result.map(|()| String::from_utf8(output).unwrap())
    }

    fn verify_args(&self, path: &Path) -> Vec<OsString> {
        let mut args = self.args.clone();
        args.extend(["--verify".into(), path.into()]);
        args
    }
}

// Compare the entire owner fixture including receipts, both journals, empty
// directories and the original ciphertext on every success and rejection.
pub(in crate::replica_batch) fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.insert(path.clone(), None);
            files.extend(snapshot(&path));
        } else {
            files.insert(path.clone(), Some(std::fs::read(path).unwrap()));
        }
    }
    files
}

fn replace(args: &mut [OsString], flag: &str, value: impl Into<OsString>) {
    let i = args.iter().position(|v| v == flag).unwrap();
    args[i + 1] = value.into();
}

#[test]
fn exact_unsigned_draft_and_private_verification_preserve_all_evidence() {
    for count in [2, 5] {
        let case = Case::new(count);
        let draft = case.call(case.args.clone()).unwrap();
        assert!(draft.starts_with("DHRP-REPAIR-DRAFT-1\n"));
        assert!(draft.contains("replica-epoch 1\n"));
        assert!(draft.contains("next-replica-epoch 2\n"));
        assert_eq!(
            draft.lines().filter(|l| l.starts_with("member ")).count(),
            count
        );
        for m in case.batch.membership.members() {
            let entry = format!(
                "member {} store={} catch_up={}",
                m.peer, m.store, m.catch_up
            );
            assert_eq!(
                draft.lines().any(|l| l == entry),
                m.peer != case.batch.approvals[1].receiver
            );
        }
        assert!(draft.contains(&format!(
            "member {} store=true catch_up=false\n",
            case.candidate
        )));
        assert!(case
            .batch
            .membership
            .grant_scope(&case.candidate, Permission::Store)
            .is_err());
        let path = case.dir.path().join("draft.txt");
        publish_new_private(&path, draft.as_bytes()).unwrap();
        assert!(case
            .call(case.verify_args(&path))
            .unwrap()
            .starts_with("Verified exact"));
        assert_eq!(case.call(case.args.clone()).unwrap(), draft);
    }
}

#[test]
fn saved_draft_requires_exact_roster_roles_context_and_framing() {
    let case = Case::new(3);
    let draft = case.call(case.args.clone()).unwrap();
    let path = case.dir.path().join("draft.txt");
    publish_new_private(&path, draft.as_bytes()).unwrap();
    for changed in [
        draft.replace("catch_up=false", "catch_up=true"),
        draft.replace(
            &case.candidate.to_string(),
            &case.batch.approvals[0].receiver.to_string(),
        ),
        draft.replace("key-epoch 1", "key-epoch 2"),
        draft.replace("profile 0", "profile 2"),
        draft.replace("owner-fingerprint ", "owner-fingerprint 00"),
        draft.trim_end().to_owned(),
        format!("{draft}member duplicate\n"),
        "X".repeat(4097),
    ] {
        std::fs::write(&path, changed).unwrap();
        assert!(case.call(case.verify_args(&path)).is_err());
    }
}

#[test]
fn changed_peer_nominations_including_another_valid_candidate_require_a_new_plan_pin() {
    let case = Case::new(3);
    for (index, peer) in [
        (7, Keypair::generate_ed25519().public().to_peer_id()),
        (7, case.batch.approvals[0].receiver),
        (7, case.batch.approvals[1].receiver),
        (7, case.batch.approvals[0].sender),
        (6, case.batch.approvals[2].receiver),
        (6, case.batch.approvals[0].receiver),
    ] {
        let mut args = case.args.clone();
        args[index] = peer.to_string().into();
        assert!(case.call(args).is_err());
    }
}

#[test]
fn even_explicit_nomination_requires_a_receipt_compatible_candidate() {
    let case = Case::new(2);
    let mut args = case.args.clone();
    let mut sha_peer = vec![0x12, 32];
    sha_peer.extend([7; 32]);
    let hashed = PeerId::from_bytes(&sha_peer).unwrap();
    let weak = libp2p::identity::ed25519::PublicKey::try_from_bytes(&[0; 32]).unwrap();
    for peer in [hashed, libp2p::identity::PublicKey::from(weak).to_peer_id()] {
        args[7] = peer.to_string().into();
        let plan = load_repair_plan(args[..8].iter().cloned()).unwrap();
        replace(&mut args, "--expect-plan", plan.pin().to_string());
        assert!(case.call(args.clone()).is_err());
    }
}

#[test]
fn changed_or_outdated_key_membership_and_tenant_pins_fail_closed() {
    let case = Case::new(2);
    for (flag, value) in [
        ("--expect-fingerprint", hex::encode([9; 16])),
        ("--expect-checkpoint-hash", hex::encode([9; 32])),
        ("--expect-plan", hex::encode([9; 32])),
        ("--expect-current-membership", hex::encode([9; 32])),
    ] {
        let mut args = case.args.clone();
        replace(&mut args, flag, value);
        assert!(case.call(args).is_err());
    }
    let next = case.checkpoint.successor([5; 32]).unwrap();
    // Install a valid successor in the test fixture only.
    let path = next
        .decision_path(&case.dir.path().join("freshness"))
        .with_extension("dhkr");
    publish_new_private(&path, &next.to_bytes()).unwrap();
    assert!(case.call(case.args.clone()).is_err());
}

#[test]
fn current_checkpoint_for_another_envelope_cannot_be_substituted() {
    let case = Case::new(2);
    let owner = TenantRecoveryBundleV2::from_bytes(
        &std::fs::read(case.dir.path().join("owner.dhti")).unwrap(),
    )
    .unwrap();
    let id = WorkloadId::from_bytes(case.batch.membership.context().workload);
    let checkpoint = KeyCheckpoint::initial(*owner.fingerprint(), id, [8; 32]).unwrap();
    let journal = case.dir.path().join("other-freshness");
    init_private_directory(&journal).unwrap();
    checkpoint.enroll_freshness(&journal).unwrap();
    let mut args = case.args.clone();
    replace(&mut args, "--freshness", journal);
    replace(
        &mut args,
        "--expect-checkpoint-hash",
        hex::encode(checkpoint.hash()),
    );
    assert_eq!(
        case.call(args),
        Err("repair payload differs from current tenant checkpoint")
    );
}

#[test]
fn genuine_membership_transition_invalidates_plan_with_either_head_pin() {
    let case = Case::new(2);
    let old = &case.batch.membership;
    let next_key = SigningKey::generate(&mut rand_crypto::rng());
    let ctx = Context {
        replica_epoch: 2,
        ..old.context()
    };
    let bytes = replica_membership::issue(&ctx, old.members(), &next_key).unwrap();
    let new = VerifiedMembership::verify(
        &bytes,
        ctx,
        blake3::hash(&bytes).as_bytes(),
        next_key.verifying_key().as_bytes(),
    )
    .unwrap();
    let package =
        crate::replica_transition::issue(old, &new, &bytes, &case.batch.key, &next_key).unwrap();
    publish_new_private(
        &case.dir.path().join("membership-log/00000002.dhmt"),
        &package,
    )
    .unwrap();
    assert!(case.call(case.args.clone()).is_err());
    let mut args = case.args.clone();
    replace(
        &mut args,
        "--expect-current-membership",
        hex::encode(new.hash()),
    );
    assert!(case.call(args).is_err());
}

#[test]
fn independently_corrupted_source_files_cannot_produce_a_draft() {
    let case = Case::new(2);
    for name in [
        "record.dhdr",
        "batch/membership.dhrm",
        "batch/replica-01/operation.dhop",
        "batch/replica-01/grant.dhgt",
        "batch/replica-01/receipt.dhrc",
        "batch/replica-01/approval.txt",
        "owner.dhti",
    ] {
        let path = case.dir.path().join(name);
        let original = std::fs::read(&path).unwrap();
        let mut altered = original.clone();
        *altered.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &altered).unwrap();
        assert!(case.call(case.args.clone()).is_err(), "{name}");
        std::fs::write(path, original).unwrap();
    }
}

#[test]
fn replica_epoch_successor_respects_signed_format_and_integer_limits() {
    assert_eq!(repair::next_epoch(1), Ok(2));
    assert_eq!(repair::next_epoch(0x7fff_fffe), Ok(0x7fff_ffff));
    for epoch in [0, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        assert!(repair::next_epoch(epoch).is_err());
    }
}
