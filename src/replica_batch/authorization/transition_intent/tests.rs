use super::*;
use crate::{
    owner_file_access::publish_new_private,
    replica_batch::tests::repair_diagnostics::{Case,snapshot},
    tenant_derivation::{derive_ed25519_private,PURPOSE_DHOS,ROLE_REPLICATION_AUTHORIZATION},
    tenant_recovery::{RecoveryPhrase,RecoveryPassphrase},
};
use ed25519_dalek::{Signer,SigningKey};
use libp2p::identity::Keypair;

// Independently construct signed laboratory wire evidence, including historical
// timestamps. No production signer or real staging file is modified here.
fn proof(candidate:&Keypair,body:&[u8],domain:&[u8])->Vec<u8> {
    [body,&candidate.sign(&[domain,body].concat()).unwrap()].concat()
}

#[test]
fn transition_intent_binds_historical_preparation_fresh_read_and_current_authority() {
    for count in [2,5] {
        let phrase=RecoveryPhrase::generate().unwrap();
        let pass=RecoveryPassphrase::empty();
        let owner=Owner::create(&phrase,&pass,0).unwrap();
        let workload=WorkloadId::from_bytes([1;32]);
        let signer=owner.derive_replication_authority(&phrase,&pass,workload,1).unwrap();
        let mut path=vec![PURPOSE_DHOS,0,ROLE_REPLICATION_AUTHORIZATION];
        path.extend(workload.as_bytes().chunks_exact(2).map(|p|u16::from_be_bytes([p[0],p[1]]) as u32));
        path.push(1);
        let old_key=SigningKey::from_bytes(&derive_ed25519_private(phrase.derive_seed(&pass).as_bytes(),&path).unwrap());
        let mut case=Case::with_owner(count,&owner.to_bytes(),Some(old_key),*workload.as_bytes());
        let candidate=Keypair::generate_ed25519();
        let peer=candidate.public().to_peer_id();
        case.args[7]=peer.to_string().into();
        let plan=crate::replica_batch::load_repair_plan(case.args[..8].iter().cloned()).unwrap();
        let i=case.args.iter().position(|v|v=="--expect-plan").unwrap();
        case.args[i+1]=plan.pin().to_string().into();
        let inputs=DraftInputs::parse(&mut case.args.iter().cloned()).unwrap();
        let draft=inputs.check().unwrap();
        let state_dir=case.dir.path().join("device-state");
        let state_pin=crate::repair_device_state::initialize(&state_dir,&owner,&phrase,&pass).unwrap();
        let device=SigningKey::generate(&mut OsRng);
        let public=device.verifying_key().to_bytes();
        let state=State::load(&state_dir,&owner,1,&state_pin).unwrap();
        let cert=owner.authorize_device(&phrase,&pass,public).unwrap().enrollment_signature().unwrap();
        let preparation=Intent::new(&draft,&state,public,[7;32],100,100).unwrap();
        let mut prep=preparation.body(&cert);
        let msg=preparation.message(&cert);
        prep.extend(device.sign(&msg).to_bytes());
        prep.extend(signer.sign_authorization(&msg).to_bytes());
        let prep_pin=*blake3::hash(&prep).as_bytes();
        let challenge=Challenge::new(prep_pin,peer,101,400).unwrap();
        let consent=challenge.sign(&candidate,102).unwrap();
        let mut reservation=b"DHPS\0\x01".to_vec();
        reservation.extend(challenge.hash());
        reservation.extend(draft.plan.record_len.to_be_bytes());
        reservation.extend(102u64.to_be_bytes());
        reservation.extend([2;32]);
        let reservation=proof(&candidate,&reservation,b"DecentralHost/ReplicaRepair/reservation/v1\0").try_into().unwrap();
        let ticket=staging::Ticket::new(&challenge,&reservation,draft.plan.record,draft.plan.record_len,103).unwrap();
        let mut receipt=b"DHPR\0\x01".to_vec();
        receipt.extend(ticket.hash());
        receipt.extend(103u64.to_be_bytes());
        let receipt:[u8;staging::RECEIPT_LEN]=proof(&candidate,&receipt,b"DecentralHost/ReplicaRepair/staged-ciphertext/v1\0").try_into().unwrap();
        let mut q=b"DHRY\0\x01".to_vec();
        q.extend(ticket.hash());
        q.extend(blake3::hash(&receipt).as_bytes());
        q.extend(candidate.public().try_into_ed25519().unwrap().to_bytes());
        q.extend([3;32]);
        q.extend(1000u64.to_be_bytes());
        q.extend(1060u64.to_be_bytes());
        let qpin=*blake3::hash(&q).as_bytes();
        let mut answer=b"DHRZ\0\x01".to_vec();
        answer.extend(qpin);
        answer.extend(1001u64.to_be_bytes());
        let response=proof(&candidate,&answer,b"DecentralHost/ReplicaRepair/fresh-staging-read/v1\0").try_into().unwrap();
        let prep_path=case.dir.path().join("historical.dhpa");
        publish_new_private(&prep_path,&prep).unwrap();
        let mut evidence=Evidence{preparation:prep_path,preparation_pin:prep_pin,ticket:*ticket.bytes(),ticket_pin:ticket.hash(),
            receipt,consent,challenge:q.try_into().unwrap(),challenge_pin:qpin,response};
        drop(state);
        let before=snapshot(case.dir.path());
        let state=State::load(&state_dir,&owner,1,&state_pin).unwrap();
        assert!(super::super::verify(&draft,&state,public,&prep,1002).is_err());
        let checked=evidence.check(&draft,&state,public,1002).unwrap();
        let intent=TransitionIntent::new(&draft,&state,&checked,public,[8;32],1002,1002).unwrap();
        let mut signed=intent.body(&cert);
        let msg=intent.message(&cert);
        signed.extend(device.sign(&msg).to_bytes());
        signed.extend(signer.sign_authorization(&msg).to_bytes());
        assert_eq!(signed.len(),SIZE);
        assert_eq!(verify_intent(&draft,&state,&checked,public,&signed,1003),Ok([8;32]));
        assert!(verify_intent(&draft,&state,&checked,public,&signed,1060).is_err());
        assert!(verify_intent(&draft,&state,&checked,public,&signed,1001).is_err());
        assert!(crate::replica_transition::verify(&draft.plan.predecessor,&signed).is_err());
        assert!(super::super::verify(&draft,&state,public,&signed,1002).is_err());
        for index in [0,6,38,46,54,86,90,122,154,218,250,282,286,BODY,BODY+64,SIZE-1] {
            let mut bad=signed.clone();bad[index]^=1;
            assert!(verify_intent(&draft,&state,&checked,public,&bad,1003).is_err());
        }
        assert!(evidence.check(&draft,&state,public,1060).is_err());
        evidence.response[109]^=1;
        assert!(evidence.check(&draft,&state,public,1003).is_err());
        evidence.response[109]^=1;
        evidence.consent[0]^=1;
        assert!(evidence.check(&draft,&state,public,1003).is_err());
        evidence.consent[0]^=1;
        evidence.preparation_pin[0]^=1;
        assert!(evidence.check(&draft,&state,public,1003).is_err());
        evidence.preparation_pin[0]^=1;
        drop(state);
        assert_eq!(snapshot(case.dir.path()),before);
        let state=State::load(&state_dir,&owner,1,&state_pin).unwrap();
        let other=SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let next=state.revoke(&owner,other,&phrase,&pass).unwrap();
        let state=State::load(&state_dir,&owner,2,&next).unwrap();
        state.require_active(&owner,&public).unwrap();
        assert!(evidence.check(&draft,&state,public,1003).is_err());
        assert!(verify_intent(&draft,&state,&checked,public,&signed,1003).is_err());
    }
}
