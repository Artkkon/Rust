use super::*;
use crate::{
    owner_file_access::publish_new_private,
    replica_batch::tests::repair_diagnostics::{snapshot, Case},
    tenant_derivation::{derive_ed25519_private, PURPOSE_DHOS, ROLE_REPLICATION_AUTHORIZATION},
    tenant_recovery::{RecoveryPassphrase, RecoveryPhrase},
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p::identity::Keypair;

// Independently construct signed laboratory wire evidence, including historical
// timestamps. No production signer or real staging file is modified here.
fn proof(candidate: &Keypair, body: &[u8], domain: &[u8]) -> Vec<u8> {
    [body, &candidate.sign(&[domain, body].concat()).unwrap()].concat()
}

#[test]
fn transition_intent_binds_historical_preparation_fresh_read_and_current_authority() {
    for count in [2, 5] {
        let phrase = RecoveryPhrase::generate().unwrap();
        let pass = RecoveryPassphrase::empty();
        let owner = Owner::create(&phrase, &pass, 0).unwrap();
        let workload = WorkloadId::from_bytes([1; 32]);
        let signer = owner
            .derive_replication_authority(&phrase, &pass, workload, 1)
            .unwrap();
        let mut path = vec![PURPOSE_DHOS, 0, ROLE_REPLICATION_AUTHORIZATION];
        path.extend(
            workload
                .as_bytes()
                .chunks_exact(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32),
        );
        path.push(1);
        let old_key = SigningKey::from_bytes(
            &derive_ed25519_private(phrase.derive_seed(&pass).as_bytes(), &path).unwrap(),
        );
        let mut case = Case::with_owner(
            count,
            &owner.to_bytes(),
            Some(old_key),
            *workload.as_bytes(),
        );
        let candidate = Keypair::generate_ed25519();
        let peer = candidate.public().to_peer_id();
        case.args[7] = peer.to_string().into();
        let plan = crate::replica_batch::load_repair_plan(case.args[..8].iter().cloned()).unwrap();
        let i = case.args.iter().position(|v| v == "--expect-plan").unwrap();
        case.args[i + 1] = plan.pin().to_string().into();
        let inputs = DraftInputs::parse(&mut case.args.iter().cloned()).unwrap();
        let draft = inputs.check().unwrap();
        let state_dir = case.dir.path().join("device-state");
        let state_pin =
            crate::repair_device_state::initialize(&state_dir, &owner, &phrase, &pass).unwrap();
        let device = SigningKey::generate(&mut rand_crypto::rng());
        let public = device.verifying_key().to_bytes();
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        let cert = owner
            .authorize_device(&phrase, &pass, public)
            .unwrap()
            .enrollment_signature()
            .unwrap();
        let preparation = Intent::new(&draft, &state, public, [7; 32], 100, 100).unwrap();
        let mut prep = preparation.body(&cert);
        let msg = preparation.message(&cert);
        prep.extend(device.sign(&msg).to_bytes());
        prep.extend(signer.sign_authorization(&msg).to_bytes());
        let prep_pin = *blake3::hash(&prep).as_bytes();
        let challenge = Challenge::new(prep_pin, peer, 101, 400).unwrap();
        let consent = challenge.sign(&candidate, 102).unwrap();
        let mut reservation = b"DHPS\0\x01".to_vec();
        reservation.extend(challenge.hash());
        reservation.extend(draft.plan.record_len.to_be_bytes());
        reservation.extend(102u64.to_be_bytes());
        reservation.extend([2; 32]);
        let reservation = proof(
            &candidate,
            &reservation,
            b"DecentralHost/ReplicaRepair/reservation/v1\0",
        )
        .try_into()
        .unwrap();
        let ticket = staging::Ticket::new(
            &challenge,
            &reservation,
            draft.plan.record,
            draft.plan.record_len,
            103,
        )
        .unwrap();
        let mut receipt = b"DHPR\0\x01".to_vec();
        receipt.extend(ticket.hash());
        receipt.extend(103u64.to_be_bytes());
        let receipt: [u8; staging::RECEIPT_LEN] = proof(
            &candidate,
            &receipt,
            b"DecentralHost/ReplicaRepair/staged-ciphertext/v1\0",
        )
        .try_into()
        .unwrap();
        let mut q = b"DHRY\0\x01".to_vec();
        q.extend(ticket.hash());
        q.extend(blake3::hash(&receipt).as_bytes());
        q.extend(candidate.public().try_into_ed25519().unwrap().to_bytes());
        q.extend([3; 32]);
        q.extend(1000u64.to_be_bytes());
        q.extend(1060u64.to_be_bytes());
        let qpin = *blake3::hash(&q).as_bytes();
        let mut answer = b"DHRZ\0\x01".to_vec();
        answer.extend(qpin);
        answer.extend(1001u64.to_be_bytes());
        let response = proof(
            &candidate,
            &answer,
            b"DecentralHost/ReplicaRepair/fresh-staging-read/v1\0",
        )
        .try_into()
        .unwrap();
        let prep_path = case.dir.path().join("historical.dhpa");
        publish_new_private(&prep_path, &prep).unwrap();
        let mut evidence = Evidence {
            preparation: prep_path,
            preparation_pin: prep_pin,
            ticket: *ticket.bytes(),
            ticket_pin: ticket.hash(),
            receipt,
            consent,
            challenge: q.try_into().unwrap(),
            challenge_pin: qpin,
            response,
        };
        drop(state);
        let before = snapshot(case.dir.path());
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        assert!(super::super::verify(&draft, &state, public, &prep, 1002).is_err());
        let checked = evidence.check(&draft, &state, public, 1002).unwrap();
        let intent =
            TransitionIntent::new(&draft, &state, &checked, public, [8; 32], 1002, 1002).unwrap();
        let mut signed = intent.body(&cert);
        let msg = intent.message(&cert);
        signed.extend(device.sign(&msg).to_bytes());
        signed.extend(signer.sign_authorization(&msg).to_bytes());
        assert_eq!(signed.len(), SIZE);
        assert_eq!(
            verify_intent(&draft, &state, &checked, public, &signed, 1003),
            Ok([8; 32])
        );
        assert!(verify_intent(&draft, &state, &checked, public, &signed, 1060).is_err());
        assert!(verify_intent(&draft, &state, &checked, public, &signed, 1001).is_err());
        assert!(crate::replica_transition::verify(&draft.plan.predecessor, &signed).is_err());
        assert!(super::super::verify(&draft, &state, public, &signed, 1002).is_err());
        for index in [
            0,
            6,
            38,
            46,
            54,
            86,
            90,
            122,
            154,
            218,
            250,
            282,
            286,
            BODY,
            BODY + 64,
            SIZE - 1,
        ] {
            let mut bad = signed.clone();
            bad[index] ^= 1;
            assert!(verify_intent(&draft, &state, &checked, public, &bad, 1003).is_err());
        }
        assert!(evidence.check(&draft, &state, public, 1060).is_err());
        evidence.response[109] ^= 1;
        assert!(evidence.check(&draft, &state, public, 1003).is_err());
        evidence.response[109] ^= 1;
        evidence.consent[0] ^= 1;
        assert!(evidence.check(&draft, &state, public, 1003).is_err());
        evidence.consent[0] ^= 1;
        evidence.preparation_pin[0] ^= 1;
        assert!(evidence.check(&draft, &state, public, 1003).is_err());
        evidence.preparation_pin[0] ^= 1;
        drop(state);
        assert_eq!(snapshot(case.dir.path()), before);
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        // Proposal publication consumes this predecessor locally without
        // producing an extractable DHRM or DHMT signature.
        let archive = proposal::archive(&evidence).unwrap();
        let next_signer = owner
            .derive_replication_authority(&phrase, &pass, workload, 2)
            .unwrap();
        let package = proposal::issue(
            &draft,
            &state,
            &checked,
            public,
            &signed,
            &archive,
            &signer,
            &next_signer,
            1003,
        )
        .unwrap();
        assert_eq!(
            proposal::verify(&draft, &state, &checked, public, &archive, &package, 1003),
            Ok([8; 32])
        );
        assert!(
            proposal::verify(&draft, &state, &checked, public, &archive, &package, 1060).is_err()
        );
        assert!(proposal::issue(
            &draft, &state, &checked, public, &signed, &archive, &signer, &signer, 1003
        )
        .is_err());
        assert!(crate::replica_transition::verify(&draft.plan.predecessor, &package).is_err());
        let next_ctx = crate::replica_membership::Context {
            replica_epoch: 2,
            ..draft.plan.predecessor.context()
        };
        assert!(crate::replica_membership::VerifiedMembership::verify(
            &package,
            next_ctx,
            blake3::hash(&package).as_bytes(),
            &next_signer.public_key()
        )
        .is_err());
        for index in [
            0,
            6,
            6 + SIZE,
            6 + SIZE + 32,
            6 + SIZE + 64,
            package.len() - 129,
            package.len() - 128,
            package.len() - 1,
        ] {
            let mut bad = package.clone();
            bad[index] ^= 1;
            assert!(
                proposal::verify(&draft, &state, &checked, public, &archive, &bad, 1003).is_err()
            );
        }
        let predecessor = draft.plan.predecessor.hash();
        let package_pin = *blake3::hash(&package).as_bytes();
        // Exercise the new public request framing against an actual signed
        // DHPQ in the five-member fixture. No owner-private archive is exported.
        if count == 5 {
            use crate::replica_repair_vote::{self as vote, Scope};
            let ctx = crate::replica_membership::Context {
                replica_epoch: draft.plan.next_epoch,
                ..draft.plan.predecessor.context()
            };
            let roster = crate::replica_membership::body(&ctx, &draft.plan.members).unwrap();
            let body = vote::request_body(
                &draft.plan.predecessor,
                package_pin,
                *blake3::hash(&roster).as_bytes(),
                draft.plan.remove,
                draft.plan.candidate,
                next_signer.public_key(),
            )
            .unwrap();
            let mut request = body.clone();
            request.extend(
                signer
                    .sign_authorization(&vote::owner_message(&body))
                    .to_bytes(),
            );
            assert!(Scope::verify(
                &draft.plan.predecessor,
                &request,
                blake3::hash(&request).as_bytes()
            )
            .is_ok());
        }
        assert!(state
            .require_transition_proposal(predecessor, &package)
            .is_err());
        assert!(state
            .require_unused_transition_proposal(predecessor)
            .is_ok());
        assert!(proposal::audit(&draft, &state, public, &package, &package_pin, 1060).is_err());
        let saved = state
            .publish_transition_proposal(predecessor, &package)
            .unwrap();
        assert!(state
            .require_transition_proposal(predecessor, &package)
            .is_ok());
        assert!(state
            .require_unused_transition_proposal(predecessor)
            .is_err());
        let audit = proposal::audit(&draft, &state, public, &package, &package_pin, 1060).unwrap();
        assert_eq!(
            (audit.id, audit.intent_issued, audit.deadline),
            ([8; 32], 1002, 1060)
        );
        // A retained expired DHPQ alone is not sufficient. A new read of
        // the exact same staged ticket/receipt permits only a new ballot auth.
        assert!(proposal::ballot_inputs(
            &draft,
            &state,
            public,
            &package,
            &package_pin,
            evidence.challenge,
            evidence.challenge_pin,
            evidence.response,
            1060
        )
        .is_err());
        let mut q = evidence.challenge;
        q[102..134].fill(5);
        q[134..142].copy_from_slice(&2000u64.to_be_bytes());
        q[142..150].copy_from_slice(&2060u64.to_be_bytes());
        let qpin = *blake3::hash(&q).as_bytes();
        let mut response = b"DHRZ\0\x01".to_vec();
        response.extend(qpin);
        response.extend(2001u64.to_be_bytes());
        let response = proof(
            &candidate,
            &response,
            b"DecentralHost/ReplicaRepair/fresh-staging-read/v1\0",
        )
        .try_into()
        .unwrap();
        // Snapshot only while the state lock is closed (Windows exclusive
        // byte-range locking also prevents independent marker reads).
        drop(state);
        let before_quorum = snapshot(case.dir.path());
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        let ballot = proposal::ballot_inputs(
            &draft,
            &state,
            public,
            &package,
            &package_pin,
            q,
            qpin,
            response,
            2002,
        );
        if count == 5 {
            use crate::replica_repair_vote as vote;
            let (mut body, checked) = ballot.unwrap();
            assert_eq!(checked.deadline, 2060);
            let expected_ctx = crate::replica_membership::Context {
                replica_epoch: 2,
                ..draft.plan.predecessor.context()
            };
            let roster =
                crate::replica_membership::body(&expected_ctx, &draft.plan.members).unwrap();
            assert_eq!(
                body,
                vote::request_body(
                    &draft.plan.predecessor,
                    package_pin,
                    *blake3::hash(&roster).as_bytes(),
                    draft.plan.remove,
                    draft.plan.candidate,
                    next_signer.public_key()
                )
                .unwrap()
            );
            body.extend(
                signer
                    .sign_authorization(&vote::owner_message(&body))
                    .to_bytes(),
            );
            let pin = *blake3::hash(&body).as_bytes();
            let scope = vote::Scope::verify(&draft.plan.predecessor, &body, &pin).unwrap();
            let mut auth =
                vote::authorization_body(&pin, &checked.hash, 2002, checked.deadline).unwrap();
            auth.extend(
                signer
                    .sign_authorization(&vote::authorization_message(&auth))
                    .to_bytes(),
            );
            assert!(scope.authorize(&auth, 2002).is_ok());
            assert!(scope.authorize(&auth, 2060).is_err());

            // Construct independent wire votes from fixture keys, without
            // bypassing or calling the production persistent vote store.
            let votes_for = |request: &[u8]| -> Vec<Vec<u8>> {
                case.voter_keys()
                    .iter()
                    .map(|key| {
                        let mut v = b"DHVV\0\x01".to_vec();
                        v.extend(&request[6..82]);
                        v.extend(blake3::hash(request).as_bytes());
                        v.extend(key.public().try_into_ed25519().unwrap().to_bytes());
                        proof(key, &v, b"DecentralHost/ReplicaRepair/vote-only/v1\0")
                    })
                    .collect()
            };
            let votes = votes_for(&body);
            let refs: Vec<_> = votes.iter().map(|v| v.as_slice()).collect();
            let audit = |proposal_bytes: &[u8],
                         proposal_pin: &[u8; 32],
                         request: &[u8],
                         request_pin: &[u8; 32],
                         votes: &[&[u8]],
                         now: u64| {
                proposal::audit_quorum(
                    &draft,
                    &state,
                    public,
                    proposal_bytes,
                    proposal_pin,
                    request,
                    request_pin,
                    votes,
                    now,
                )
                .map(|(a, n)| (a.id, n))
            };
            assert_eq!(
                audit(&package, &package_pin, &body, &pin, &refs[..4], 3000),
                Ok(([8; 32], 4))
            );
            assert_eq!(
                audit(&package, &package_pin, &body, &pin, &refs, 3000),
                Ok(([8; 32], 5))
            );
            assert!(audit(&package, &package_pin, &body, &pin, &refs[..3], 3000).is_err());
            assert!(audit(
                &package,
                &package_pin,
                &body,
                &pin,
                &[refs[0], refs[1], refs[2], refs[2]],
                3000
            )
            .is_err());
            assert!(audit(&package, &package_pin, &body, &[0; 32], &refs, 3000).is_err());
            assert!(audit(&package, &[0; 32], &body, &pin, &refs, 3000).is_err());
            assert!(audit(&package, &package_pin, &body, &pin, &refs, 1059).is_err());
            let mut bad = votes[3].clone();
            bad[209] ^= 1;
            assert!(audit(
                &package,
                &package_pin,
                &body,
                &pin,
                &[refs[0], refs[1], refs[2], &bad],
                3000
            )
            .is_err());

            // Both alternative ballots are independently valid, with a
            // full quorum. Neither belongs to the exact audited DHPQ.
            let other_authority = SigningKey::generate(&mut rand_crypto::rng())
                .verifying_key()
                .to_bytes();
            for (proposal_pin, authority) in [
                ([17; 32], next_signer.public_key()),
                (package_pin, other_authority),
            ] {
                let mut other = vote::request_body(
                    &draft.plan.predecessor,
                    proposal_pin,
                    *blake3::hash(&roster).as_bytes(),
                    draft.plan.remove,
                    draft.plan.candidate,
                    authority,
                )
                .unwrap();
                other.extend(
                    signer
                        .sign_authorization(&vote::owner_message(&other))
                        .to_bytes(),
                );
                let other_pin = *blake3::hash(&other).as_bytes();
                let other_votes = votes_for(&other);
                let other_refs: Vec<_> = other_votes.iter().map(|v| v.as_slice()).collect();
                assert_eq!(
                    vote::Scope::verify(&draft.plan.predecessor, &other, &other_pin)
                        .unwrap()
                        .verify_quorum(&other_refs[..4]),
                    Ok(4)
                );
                assert_eq!(
                    audit(
                        &package,
                        &package_pin,
                        &other,
                        &other_pin,
                        &other_refs[..4],
                        3000
                    ),
                    Err("repair ballot differs from exact audited proposal")
                );
            }
        } else {
            assert!(ballot.is_err());
        }
        drop(state);
        assert_eq!(snapshot(case.dir.path()), before_quorum);
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        assert!(proposal::ballot_inputs(
            &draft,
            &state,
            public,
            &package,
            &package_pin,
            q,
            qpin,
            response,
            2060
        )
        .is_err());
        let mut bad = response;
        bad[109] ^= 1;
        assert!(proposal::ballot_inputs(
            &draft,
            &state,
            public,
            &package,
            &package_pin,
            q,
            qpin,
            bad,
            2002
        )
        .is_err());
        assert!(proposal::audit(&draft, &state, public, &package, &package_pin, 1059).is_err());
        assert!(proposal::audit(&draft, &state, public, &package, &package_pin, 1001).is_err());
        assert!(proposal::audit(&draft, &state, public, &package, &[0; 32], 1060).is_err());
        // All parsing uses the embedded archive; changing its size, content,
        // the signed intent or either proposal signature must fail closed.
        for index in [
            0,
            6,
            6 + 38,
            6 + 46,
            6 + SIZE,
            6 + SIZE + 32,
            6 + SIZE + 64,
            package.len() - 129,
            package.len() - 128,
            package.len() - 1,
        ] {
            let mut bad = package.clone();
            bad[index] ^= 1;
            assert!(proposal::audit(&draft, &state, public, &bad, &package_pin, 1060).is_err());
            assert!(proposal::audit(
                &draft,
                &state,
                public,
                &bad,
                blake3::hash(&bad).as_bytes(),
                1060
            )
            .is_err());
        }
        for len in [0, 6, 6 + SIZE, package.len() - 1] {
            let bad = &package[..len];
            assert!(proposal::audit(
                &draft,
                &state,
                public,
                bad,
                blake3::hash(bad).as_bytes(),
                1060
            )
            .is_err());
        }
        assert!(state
            .publish_transition_proposal(predecessor, &package)
            .is_err());
        // A newly signed intent with a different ID cannot bypass the slot.
        let competing =
            TransitionIntent::new(&draft, &state, &checked, public, [9; 32], 1003, 1003).unwrap();
        let mut alternate = competing.body(&cert);
        let msg = competing.message(&cert);
        alternate.extend(device.sign(&msg).to_bytes());
        alternate.extend(signer.sign_authorization(&msg).to_bytes());
        let alternate = proposal::issue(
            &draft,
            &state,
            &checked,
            public,
            &alternate,
            &archive,
            &signer,
            &next_signer,
            1003,
        )
        .unwrap();
        assert!(state
            .publish_transition_proposal(predecessor, &alternate)
            .is_err());
        assert!(state
            .require_transition_proposal(predecessor, &alternate)
            .is_err());
        assert_eq!(read_saved(&saved, proposal::MAX_BYTES).unwrap(), package);
        drop(state);
        let before_audit = snapshot(case.dir.path());
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        assert!(state
            .require_transition_proposal(predecessor, &package)
            .is_ok());
        assert!(state
            .require_unused_transition_proposal(predecessor)
            .is_err());
        assert!(proposal::audit(
            &draft,
            &state,
            public,
            &alternate,
            blake3::hash(&alternate).as_bytes(),
            1060
        )
        .is_err());
        assert!(proposal::audit(&draft, &state, public, &package, &package_pin, 2000).is_ok());
        drop(state);
        assert_eq!(snapshot(case.dir.path()), before_audit);
        let state = State::load(&state_dir, &owner, 1, &state_pin).unwrap();
        assert!(state
            .publish_transition_proposal(predecessor, &alternate)
            .is_err());
        let other = SigningKey::generate(&mut rand_crypto::rng())
            .verifying_key()
            .to_bytes();
        let next = state.revoke(&owner, other, &phrase, &pass).unwrap();
        let state = State::load(&state_dir, &owner, 2, &next).unwrap();
        state.require_active(&owner, &public).unwrap();
        assert!(evidence.check(&draft, &state, public, 1003).is_err());
        assert!(verify_intent(&draft, &state, &checked, public, &signed, 1003).is_err());
        assert!(
            proposal::verify(&draft, &state, &checked, public, &archive, &package, 1003).is_err()
        );
        assert!(proposal::audit(&draft, &state, public, &package, &package_pin, 2000).is_err());
    }
}
