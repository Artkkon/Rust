use super::*;
use crate::{
    owner_file_access::publish_new_private,
    replica_batch::tests::repair_diagnostics::{snapshot, Case},
    tenant_derivation::{derive_ed25519_private, PURPOSE_DHOS, ROLE_REPLICATION_AUTHORIZATION},
    tenant_recovery::{RecoveryPassphrase, RecoveryPhrase},
};
use ed25519_dalek::{Signer, SigningKey};

struct Lab {
    case: Case,
    owner: Owner,
    phrase: RecoveryPhrase,
    pass: RecoveryPassphrase,
    signer: ReplicationAuthorizationSigner,
    device: SigningKey,
    request: Request,
}

impl Lab {
    fn new(count: usize) -> Self {
        let phrase = RecoveryPhrase::generate().unwrap();
        let pass = RecoveryPassphrase::empty();
        let owner = Owner::create(&phrase, &pass, 0).unwrap();
        let workload = WorkloadId::from_bytes([1; 32]);
        let signer = owner
            .derive_replication_authority(&phrase, &pass, workload, 1)
            .unwrap();
        // The historical batch fixture accepts a raw test signer. Reproduce the
        // same approved path here without exposing the production signing handle.
        let mut path = vec![PURPOSE_DHOS, 0, ROLE_REPLICATION_AUTHORIZATION];
        path.extend(
            workload
                .as_bytes()
                .chunks_exact(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32),
        );
        path.push(1);
        let key = SigningKey::from_bytes(
            &derive_ed25519_private(phrase.derive_seed(&pass).as_bytes(), &path).unwrap(),
        );
        assert_eq!(key.verifying_key().to_bytes(), signer.public_key());
        let case = Case::with_owner(count, &owner.to_bytes(), Some(key), *workload.as_bytes());
        let inputs = DraftInputs::parse(&mut case.args.iter().cloned()).unwrap();
        let draft = inputs.check().unwrap();
        let saved = case.dir.path().join("draft.txt");
        publish_new_private(&saved, draft.text.as_bytes()).unwrap();
        let state = case.dir.path().join("device-state");
        let state_pin =
            crate::repair_device_state::initialize(&state, &owner, &phrase, &pass).unwrap();
        let device = SigningKey::generate(&mut rand_crypto::rng());
        let request = Request {
            inputs,
            saved,
            draft_pin: *blake3::hash(draft.text.as_bytes()).as_bytes(),
            state,
            epoch: 1,
            state_pin,
            device: device.verifying_key().to_bytes(),
        };
        Self {
            case,
            owner,
            phrase,
            pass,
            signer,
            device,
            request,
        }
    }

    fn sample(&self, draft: &CheckedDraft, state: &State, now: u64) -> Vec<u8> {
        let cert = self
            .owner
            .authorize_device(&self.phrase, &self.pass, self.request.device)
            .unwrap()
            .enrollment_signature()
            .unwrap();
        let intent = Intent::new(draft, state, self.request.device, [7; 32], now, now).unwrap();
        let mut bytes = intent.body(&cert);
        let msg = intent.message(&cert);
        bytes.extend(self.device.sign(&msg).to_bytes());
        bytes.extend(self.signer.sign_authorization(&msg).to_bytes());
        bytes
    }
}

#[test]
fn both_rosters_verify_twice_without_consumption_or_membership_authority() {
    for count in [2, 5] {
        let lab = Lab::new(count);
        let draft = lab.request.check().unwrap();
        let before = snapshot(lab.case.dir.path());
        {
            let state = lab.request.current(&draft).unwrap();
            let bytes = lab.sample(&draft, &state, 100);
            for now in [100, 399] {
                assert_eq!(
                    verify(&draft, &state, lab.request.device, &bytes, now),
                    Ok([7; 32])
                );
            }
            for now in [99, 400, u64::MAX] {
                assert!(verify(&draft, &state, lab.request.device, &bytes, now).is_err());
            }
            assert!(crate::replica_transition::verify(&draft.plan.predecessor, &bytes).is_err());
            assert!(crate::replica_membership::VerifiedMembership::verify(
                &bytes,
                draft.plan.predecessor.context(),
                blake3::hash(&bytes).as_bytes(),
                &lab.signer.public_key()
            )
            .is_err());
        }
        assert_eq!(snapshot(lab.case.dir.path()), before);
    }
}

#[test]
fn wrong_certificate_either_signature_and_altered_scope_fail() {
    let lab = Lab::new(2);
    let draft = lab.request.check().unwrap();
    let state = lab.request.current(&draft).unwrap();
    let bytes = lab.sample(&draft, &state, 100);
    let check = |bytes: &[u8]| verify(&draft, &state, lab.request.device, bytes, 100);
    for index in [
        0,
        6,
        38,
        46,
        78,
        142,
        174,
        178,
        210,
        242,
        HEADER,
        bytes.len() - 128,
        bytes.len() - 1,
    ] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(check(&bad).is_err());
    }
    for field in [
        "candidate ",
        "member ",
        "catch_up=",
        "key-checkpoint ",
        "workload ",
        "next-replica-epoch ",
    ] {
        let mut bad = bytes.clone();
        let index = HEADER + draft.text.find(field).unwrap() + field.len();
        bad[index] ^= 1;
        assert!(check(&bad).is_err());
    }
    assert!(check(&bytes[..bytes.len() - 1]).is_err());
    assert!(check(&[bytes.as_slice(), &[0]].concat()).is_err());

    // Both message signatures can be valid but the device still lacks a
    // tenant enrollment. A certificate from a different tenant also fails.
    let foreign = Owner::create(&lab.phrase, &lab.pass, 1).unwrap();
    let foreign_cert = foreign
        .authorize_device(&lab.phrase, &lab.pass, lab.request.device)
        .unwrap()
        .enrollment_signature()
        .unwrap();
    let intent = Intent::new(&draft, &state, lab.request.device, [7; 32], 100, 100).unwrap();
    for cert in [[0; 64], foreign_cert] {
        let msg = intent.message(&cert);
        let mut bad = intent.body(&cert);
        bad.extend(lab.device.sign(&msg).to_bytes());
        bad.extend(lab.signer.sign_authorization(&msg).to_bytes());
        assert!(check(&bad).is_err());
    }
    let cert = bytes[78..142].try_into().unwrap();
    let other = lab
        .owner
        .derive_replication_authority(&lab.phrase, &lab.pass, WorkloadId::from_bytes([9; 32]), 1)
        .unwrap();
    let mut bad = bytes.clone();
    let offset = bad.len() - 64;
    bad[offset..].copy_from_slice(&other.sign_authorization(&intent.message(&cert)).to_bytes());
    assert!(check(&bad).is_err());
    assert!(state.require_active(&foreign, &lab.request.device).is_err());
}

#[test]
fn another_genuinely_reviewed_candidate_cannot_reuse_authorization() {
    let lab = Lab::new(3);
    let draft = lab.request.check().unwrap();
    let state = lab.request.current(&draft).unwrap();
    let bytes = lab.sample(&draft, &state, 100);
    let mut args = lab.case.args.clone();
    args[7] = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id()
        .to_string()
        .into();
    let new_pin = super::super::load_repair_plan(args[..8].iter().cloned())
        .unwrap()
        .pin();
    let i = args.iter().position(|v| v == "--expect-plan").unwrap();
    args[i + 1] = new_pin.to_string().into();
    let other = DraftInputs::parse(&mut args.into_iter())
        .unwrap()
        .check()
        .unwrap();
    assert!(verify(&other, &state, lab.request.device, &bytes, 100).is_err());
}

#[test]
fn revoked_device_is_denied_with_current_and_rolled_back_pins() {
    let mut lab = Lab::new(2);
    let draft = lab.request.check().unwrap();
    let state = lab.request.current(&draft).unwrap();
    let bytes = lab.sample(&draft, &state, 100);
    assert!(lab.request.current(&draft).is_err());
    let new = state
        .revoke(&lab.owner, lab.request.device, &lab.phrase, &lab.pass)
        .unwrap();
    let before = snapshot(lab.case.dir.path());
    assert!(lab.request.current(&draft).is_err());
    assert!(State::load(&lab.request.state, &lab.owner, 2, &lab.request.state_pin).is_err());
    lab.request.epoch = 2;
    lab.request.state_pin = new;
    assert!(lab.request.current(&draft).is_err());
    let state = State::load(&lab.request.state, &lab.owner, 2, &new).unwrap();
    assert!(verify(&draft, &state, lab.request.device, &bytes, 101).is_err());
    drop(state);
    assert_eq!(snapshot(lab.case.dir.path()), before);
}

#[test]
fn newer_authorization_epoch_invalidates_approvals_even_for_retained_devices() {
    let lab = Lab::new(2);
    let draft = lab.request.check().unwrap();
    let state = lab.request.current(&draft).unwrap();
    let bytes = lab.sample(&draft, &state, 100);
    let other = SigningKey::generate(&mut rand_crypto::rng())
        .verifying_key()
        .to_bytes();
    let new = state
        .revoke(&lab.owner, other, &lab.phrase, &lab.pass)
        .unwrap();
    let state = State::load(&lab.request.state, &lab.owner, 2, &new).unwrap();
    state
        .require_active(&lab.owner, &lab.request.device)
        .unwrap();
    assert!(verify(&draft, &state, lab.request.device, &bytes, 101).is_err());
    drop(state);
    let event = lab.request.state.join("events/00000002.dhrv");
    let mut corrupt = std::fs::read(&event).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&event, &corrupt).unwrap();
    assert!(State::load(
        &lab.request.state,
        &lab.owner,
        2,
        blake3::hash(&corrupt).as_bytes()
    )
    .is_err());
}

#[test]
fn genuine_foreign_tenant_and_other_workload_cannot_accept_a_signed_approval() {
    let lab = Lab::new(2);
    let original = lab.request.check().unwrap();
    let state = lab.request.current(&original).unwrap();
    let bytes = lab.sample(&original, &state, 100);
    let foreign = Lab::new(2);
    let different_owner = foreign.request.check().unwrap();
    let foreign_state = foreign.request.current(&different_owner).unwrap();
    assert!(verify(
        &different_owner,
        &foreign_state,
        lab.request.device,
        &bytes,
        100
    )
    .is_err());
    let other = Case::with_owner(2, &lab.owner.to_bytes(), None, [2; 32]);
    let other_workload = DraftInputs::parse(&mut other.args.into_iter())
        .unwrap()
        .check()
        .unwrap();
    assert!(verify(&other_workload, &state, lab.request.device, &bytes, 100).is_err());
}

#[test]
fn issued_files_cannot_be_published_in_the_current_membership_journal() {
    let mut lab = Lab::new(2);
    let mut args = lab.case.args.clone();
    let i = args
        .iter()
        .position(|v| v == "--membership-journal")
        .unwrap();
    args[i + 1] = lab.request.state.join("issued").into();
    lab.request.inputs = DraftInputs::parse(&mut args.into_iter()).unwrap();
    let draft = lab.request.check().unwrap();
    let before = snapshot(lab.case.dir.path());
    assert_eq!(
        lab.request.current(&draft).err(),
        Some("device state overlaps repair evidence or journal")
    );
    assert_eq!(snapshot(lab.case.dir.path()), before);
}

#[cfg(windows)]
#[test]
fn windows_custody_signs_and_public_cli_verifies_without_custody_for_two_and_five() {
    for count in [2, 5] {
        let mut lab = Lab::new(count);
        let custody = lab.case.dir.path().join("device.dhdc");
        lab.request.device =
            crate::owner_device::publish(&lab.owner, &custody, &lab.phrase, &lab.pass).unwrap();
        let before = snapshot(lab.case.dir.path());
        let file = lab.request.issue(&custody, &lab.signer).unwrap();
        let mut after = snapshot(lab.case.dir.path());
        let bytes = after.remove(&file).unwrap().unwrap();
        assert_eq!(after, before);
        let id = lab.request.inspect(&file).unwrap();
        assert_eq!(file.file_stem().unwrap().to_str().unwrap(), hex::encode(id));
        let second = lab.request.issue(&custody, &lab.signer).unwrap();
        assert_ne!(file, second);
        let draft = lab.request.check().unwrap();
        let state = lab.request.current(&draft).unwrap();
        assert!(state.publish_authorization(&id, b"replacement").is_err());
        drop(state);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        std::fs::remove_file(custody).unwrap();
        let mut args = lab.case.args.clone();
        args.extend([
            "--draft".into(),
            lab.request.saved.clone().into(),
            "--expect-draft".into(),
            hex::encode(lab.request.draft_pin).into(),
            "--device-state".into(),
            lab.request.state.clone().into(),
            "--expect-auth-epoch".into(),
            "1".into(),
            "--expect-state".into(),
            hex::encode(lab.request.state_pin).into(),
            "--expect-device".into(),
            hex::encode(lab.request.device).into(),
            "--authorization".into(),
            file.into(),
        ]);
        let before = snapshot(lab.case.dir.path());
        run(args.into_iter(), false).unwrap();
        assert_eq!(snapshot(lab.case.dir.path()), before);
    }
}

#[cfg(windows)]
#[test]
fn issue_rechecks_evidence_and_draft_before_publishing() {
    let mut lab = Lab::new(2);
    let custody = lab.case.dir.path().join("device.dhdc");
    lab.request.device =
        crate::owner_device::publish(&lab.owner, &custody, &lab.phrase, &lab.pass).unwrap();
    for path in [
        lab.request.saved.clone(),
        lab.case.dir.path().join("record.dhdr"),
        lab.case.dir.path().join("batch/replica-01/grant.dhgt"),
    ] {
        let old = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"invalid").unwrap();
        let before = snapshot(lab.case.dir.path());
        assert!(lab.request.issue(&custody, &lab.signer).is_err());
        assert_eq!(snapshot(lab.case.dir.path()), before);
        std::fs::write(path, old).unwrap();
    }
    lab.request.draft_pin[0] ^= 1;
    assert!(lab.request.issue(&custody, &lab.signer).is_err());
    assert_eq!(
        std::fs::read_dir(lab.request.state.join("issued"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn candidate_verification_rechecks_current_authorization_without_writes() {
    use crate::replica_readiness::repair_candidate::Challenge;
    let mut lab = Lab::new(2);
    let key = libp2p::identity::Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let mut args = lab.case.args.clone();
    args[7] = peer.to_string().into();
    let plan = super::super::load_repair_plan(args[..8].iter().cloned()).unwrap();
    let i = args.iter().position(|v| v == "--expect-plan").unwrap();
    args[i + 1] = plan.pin().to_string().into();
    lab.request.inputs = DraftInputs::parse(&mut args.iter().cloned()).unwrap();
    let draft = lab.request.inputs.check().unwrap();
    lab.request.saved = lab.case.dir.path().join("candidate-draft.txt");
    lab.request.draft_pin = *blake3::hash(draft.text.as_bytes()).as_bytes();
    publish_new_private(&lab.request.saved, draft.text.as_bytes()).unwrap();
    let now = crate::replica_lab::clock().unwrap();
    let state = lab.request.current(&draft).unwrap();
    let approval = lab.sample(&draft, &state, now);
    drop(state);
    let file = lab.case.dir.path().join("candidate-approval.dhpa");
    publish_new_private(&file, &approval).unwrap();
    let hash = *blake3::hash(&approval).as_bytes();
    let challenge = Challenge::new(hash, peer, now, now + VALID_SECONDS).unwrap();
    let proof = challenge.sign(&key, now).unwrap();
    args.extend([
        "--draft".into(),
        lab.request.saved.clone().into(),
        "--expect-draft".into(),
        hex::encode(lab.request.draft_pin).into(),
        "--device-state".into(),
        lab.request.state.clone().into(),
        "--expect-auth-epoch".into(),
        "1".into(),
        "--expect-state".into(),
        hex::encode(lab.request.state_pin).into(),
        "--expect-device".into(),
        hex::encode(lab.request.device).into(),
        "--authorization".into(),
        file.clone().into(),
        "--challenge".into(),
        hex::encode(challenge.bytes()).into(),
        "--expect-challenge".into(),
        hex::encode(challenge.hash()).into(),
        "--candidate-signature".into(),
        hex::encode(proof).into(),
    ]);
    let probe_dir = lab.case.dir.path().join("candidate-probe");
    crate::owner_file_access::init_private_directory(&probe_dir).unwrap();
    let capacity = crate::replica_readiness::repair_candidate::probe_and_sign(
        &challenge,
        &key,
        &probe_dir,
        draft.plan.record_len,
    )
    .unwrap();
    let reservation_dir = lab.case.dir.path().join("candidate-reservation");
    use crate::replica_readiness::repair_candidate::reservation;
    reservation::initialize(&reservation_dir).unwrap();
    let reservation =
        reservation::reserve(&reservation_dir, &challenge, &key, draft.plan.record_len).unwrap();
    use crate::replica_readiness::repair_candidate::reservation::staging;
    let ticket = staging::Ticket::new(
        &challenge,
        &reservation,
        draft.plan.record,
        draft.plan.record_len,
        crate::replica_lab::clock().unwrap(),
    )
    .unwrap();
    let mut transfer_args = args.clone();
    transfer_args.extend([
        "--reservation-proof".into(),
        hex::encode(reservation).into(),
    ]);
    let before_transfer = snapshot(lab.case.dir.path());
    transfer(transfer_args.clone().into_iter(), true).unwrap();
    assert_eq!(snapshot(lab.case.dir.path()), before_transfer);
    let receipt = staging::stage(
        &reservation_dir,
        &ticket,
        &key,
        &lab.case.dir.path().join("record.dhdr"),
    )
    .unwrap();
    let mut verify_transfer = transfer_args.clone();
    verify_transfer.extend([
        "--expect-ticket".into(),
        hex::encode(ticket.hash()).into(),
        "--staging-receipt".into(),
        hex::encode(receipt).into(),
    ]);
    let before = snapshot(lab.case.dir.path());
    transfer(verify_transfer.clone().into_iter(), false).unwrap();
    let mut bad = verify_transfer.clone();
    let last = bad.len() - 1;
    let mut wrong_receipt = receipt;
    wrong_receipt[0] ^= 1;
    bad[last] = hex::encode(wrong_receipt).into();
    assert!(transfer(bad.into_iter(), false).is_err());
    candidate(args.clone().into_iter(), false).unwrap();
    let mut with_reservation = args.clone();
    with_reservation.extend([
        "--reservation-proof".into(),
        hex::encode(reservation).into(),
    ]);
    candidate(with_reservation.clone().into_iter(), false).unwrap();
    let mut both = with_reservation.clone();
    both.extend(["--capacity-proof".into(), hex::encode(capacity).into()]);
    candidate(both.into_iter(), false).unwrap();
    let mut duplicate = with_reservation.clone();
    duplicate.extend([
        "--reservation-proof".into(),
        hex::encode(reservation).into(),
    ]);
    assert!(candidate(duplicate.into_iter(), false).is_err());
    let mut damaged_reservation = reservation;
    damaged_reservation[38] ^= 1;
    let last = with_reservation.len() - 1;
    with_reservation[last] = hex::encode(damaged_reservation).into();
    assert!(candidate(with_reservation.into_iter(), false).is_err());
    candidate(args.clone().into_iter(), false).unwrap();
    let mut with_capacity = args.clone();
    with_capacity.extend(["--capacity-proof".into(), hex::encode(capacity).into()]);
    candidate(with_capacity.clone().into_iter(), false).unwrap();
    let mut damaged = capacity;
    damaged[38] ^= 1;
    let last = with_capacity.len() - 1;
    with_capacity[last] = hex::encode(damaged).into();
    assert!(candidate(with_capacity.into_iter(), false).is_err());
    let mut bad = args.clone();
    let i = bad.iter().position(|v| v == "--expect-challenge").unwrap();
    bad[i + 1] = hex::encode([0; 32]).into();
    assert!(candidate(bad.into_iter(), false).is_err());
    let other = Challenge::new(hash, peer, now, now + VALID_SECONDS).unwrap();
    let mut bad = args.clone();
    let i = bad.iter().position(|v| v == "--challenge").unwrap();
    bad[i + 1] = hex::encode(other.bytes()).into();
    bad[i + 3] = hex::encode(other.hash()).into();
    assert!(candidate(bad.into_iter(), false).is_err());
    assert_eq!(snapshot(lab.case.dir.path()), before);

    let state = lab.request.current(&draft).unwrap();
    state
        .revoke(&lab.owner, lab.request.device, &lab.phrase, &lab.pass)
        .unwrap();
    let after_revoke = snapshot(lab.case.dir.path());
    args.extend([
        "--reservation-proof".into(),
        hex::encode(reservation).into(),
    ]);
    assert!(candidate(args.into_iter(), false).is_err());
    assert!(transfer(verify_transfer.into_iter(), false).is_err());
    assert_eq!(snapshot(lab.case.dir.path()), after_revoke);
}
