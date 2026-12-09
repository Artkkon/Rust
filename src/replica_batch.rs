//! Owner-side verification of a single initial multi-replica storage batch.
//! No network, journal mutation, key release, membership transition or quorum.
//! All approvals, current membership and payload policy must come from the
//! owner's independently trusted state, not from received receipts.
use crate::{
    replica_grant::Permission,
    replica_membership::VerifiedMembership,
    replica_operation::{self, Head, Policy},
    replica_receipt::{self, Scope},
    replica_session::Approval,
};
use libp2p::PeerId;

// Laboratory limit only; not a production membership or quorum policy.
const MIN_TARGETS: usize = 2;
const MAX_TARGETS: usize = 5;

/// The approval is independently retained by the owner. The signed
/// operation and grant may be loaded from untrusted storage.
pub(super) struct Evidence<'a> {
    pub(super) approval: Approval,
    pub(super) operation: &'a [u8],
    pub(super) grant: &'a [u8],
}

pub(super) struct InitialBatch {
    scopes: Vec<Scope>,
}

/// Historical acknowledgements only, not a proof of availability, physical
/// independence, durable retention, commit, fencing or execution readiness.
pub(super) struct StorageReport {
    pub(super) acknowledged: Vec<PeerId>,
    pub(super) missing: Vec<PeerId>,
}

impl StorageReport {
    pub(super) fn is_complete(&self) -> bool { self.missing.is_empty() }
}

impl InitialBatch {
    /// Verify a complete approved plan before counting any receipts. Require
    /// one exact initial Store operation for EVERY member of the same signed
    /// roster and the same independently pinned ciphertext and policy.
    ///
    /// History is checked at each operation's signed start time, so receipts
    /// can be checked after upload authorization expires. This is deliberately
    /// not live authorization. Callers must verify current independent
    /// membership/checkpoint pins and must not construct approvals from
    /// incoming receipts or automatically retry an ambiguous upload.
    pub(super) fn verify(
        membership: &VerifiedMembership,
        policy: Policy,
        record: &[u8],
        expected_record_hash: &[u8;32],
        evidence: &[Evidence<'_>],
    ) -> Result<Self, &'static str> {
        let members = membership.members();
        if !(MIN_TARGETS..=MAX_TARGETS).contains(&members.len())
            || evidence.len() != members.len()
            || membership.context().replica_epoch != 1
            || policy.profile != 0
            || members.iter().any(|m| !m.store)
        {
            return Err("initial batch requires two to five Standard Store members and complete approvals");
        }
        crate::dhdr_format::validate_payload(record)?;
        if blake3::hash(record).as_bytes() != expected_record_hash {
            return Err("batch ciphertext differs from independent pin");
        }
        let mut scopes = Vec::with_capacity(members.len());
        for entry in evidence {
            let a = entry.approval;
            a.validate().map_err(|_| "invalid batch approval")?;
            if a.sequence != 1 || a.permission != Permission::Store
                || &a.record_hash != expected_record_hash
                || scopes.iter().any(|s: &Scope| s.replica == a.receiver)
            {
                return Err("duplicate or mismatched batch approval");
            }
            membership.grant_scope(&a.receiver, Permission::Store)?;
            a.check_record(record).map_err(|_| "batch record differs from approval")?;
            let scope = a.receipt_scope(entry.operation, entry.grant)
                .map_err(|_| "batch operation or grant differs from approval")?;
            let genesis = Head::initial(membership, a.receiver, policy)?;
            let (next, sender, permission) = replica_operation::verify_history(
                &genesis, membership, entry.operation, entry.grant, record,
            )?;
            if next.sequence() != 1 || next.hash() != &a.operation_hash
                || sender != a.sender || permission != Permission::Store
            {
                return Err("historical batch operation differs from approved transfer");
            }
            scopes.push(scope);
        }
        // Every scope belongs to a distinct member, and counts match.
        // Canonical output ordering is independent of evidence arrival order.
        scopes.sort_unstable_by_key(|s| s.replica.to_bytes());
        Ok(Self { scopes })
    }

    /// Missing receipts are reported, not counted. Reject duplicate,
    /// unexpected, invalid or mismatched receipts rather than silently
    /// ignoring them. Do not select a durability threshold here.
    pub(super) fn verify_receipts(
        &self, receipts: &[(PeerId, &[u8])],
    ) -> Result<StorageReport, &'static str> {
        if receipts.len() > self.scopes.len() {
            return Err("too many batch receipts");
        }
        let mut acknowledged = Vec::with_capacity(receipts.len());
        for (peer, bytes) in receipts {
            if acknowledged.contains(peer) { return Err("duplicate batch receipt"); }
            let scope = self.scopes.iter().find(|s| &s.replica == peer)
                .ok_or("receipt peer is outside approved batch")?;
            replica_receipt::verify(scope, bytes)?;
            acknowledged.push(*peer);
        }
        let missing = self.scopes.iter().filter(|s| !acknowledged.contains(&s.replica))
            .map(|s| s.replica).collect();
        acknowledged.sort_unstable_by_key(|p| p.to_bytes());
        Ok(StorageReport { acknowledged, missing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dhdr_format, replica_grant, replica_membership::{self, Context, Member},
        replica_operation::Transfer};
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;

    struct Fixture {
        key: SigningKey,
        nodes: Vec<Keypair>,
        membership: VerifiedMembership,
        record: Vec<u8>,
        policy: Policy,
        approvals: Vec<Approval>,
        operations: Vec<Vec<u8>>,
        grants: Vec<Vec<u8>>,
    }

    impl Fixture {
        fn new(count: usize) -> Self {
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            let nodes: Vec<_> = (0..count).map(|_| Keypair::generate_ed25519()).collect();
            let members: Vec<_> = nodes.iter().map(|n| Member {
                peer: n.public().to_peer_id(), store: true, catch_up: false,
            }).collect();
            let context = Context { workload: [1;32], key_epoch: 1, replica_epoch: 1 };
            let bytes = replica_membership::issue(&context, &members, &key).unwrap();
            let membership = VerifiedMembership::verify(&bytes, context,
                blake3::hash(&bytes).as_bytes(), key.verifying_key().as_bytes()).unwrap();
            let policy = Policy { profile: 0, manifest: [2;32], envelope: [3;32] };
            let mut record = vec![0; dhdr_format::HEADER_LEN+16];
            record[..6].copy_from_slice(dhdr_format::MAGIC);
            record[6..38].fill(1);
            record[38..46].copy_from_slice(&1u64.to_be_bytes());
            record[47..79].fill(2);
            record[79] = 1;
            record[88..120].fill(4);
            record[120..152].fill(3);
            let mut f = Self { key, nodes, membership, record, policy,
                approvals: Vec::new(), operations: Vec::new(), grants: Vec::new() };
            for i in 0..count {
                let (a, op, grant) = f.transfer(i, 100, 200);
                f.approvals.push(a); f.operations.push(op); f.grants.push(grant);
            }
            f
        }
        fn transfer(&self, i: usize, now: u64, expires: u64) -> (Approval, Vec<u8>, Vec<u8>) {
            let receiver = self.nodes[i].public().to_peer_id();
            let sender = Keypair::generate_ed25519().public().to_peer_id();
            let grant = replica_grant::issue(&self.membership.grant_scope(&receiver, Permission::Store).unwrap(),
                now, expires, &self.key).unwrap();
            let head = Head::initial(&self.membership, receiver, self.policy).unwrap();
            let input = Transfer { sender: &sender, permission: Permission::Store,
                grant: &grant, record: &self.record };
            let op = replica_operation::issue(&head, &self.membership, &input, now, expires, &self.key).unwrap();
            let a = Approval { sender, receiver, permission: Permission::Store, sequence: 1,
                operation_hash: *blake3::hash(&op).as_bytes(), grant_hash: *blake3::hash(&grant).as_bytes(),
                record_hash: *blake3::hash(&self.record).as_bytes(), record_len: self.record.len() as u32 };
            (a, op, grant)
        }
        fn evidence(&self) -> Vec<Evidence<'_>> {
            (0..self.nodes.len()).map(|i| Evidence { approval: self.approvals[i],
                operation: &self.operations[i], grant: &self.grants[i] }).collect()
        }
        fn verify(&self, evidence: &[Evidence<'_>]) -> Result<InitialBatch, &'static str> {
            InitialBatch::verify(&self.membership, self.policy, &self.record,
                blake3::hash(&self.record).as_bytes(), evidence)
        }
        fn receipt(&self, i: usize) -> [u8; replica_receipt::LEN] {
            let scope = self.approvals[i].receipt_scope(&self.operations[i], &self.grants[i]).unwrap();
            replica_receipt::issue(&scope, &self.nodes[i]).unwrap()
        }
    }

    #[test]
    fn two_and_five_members_report_partial_and_complete_without_quorum() {
        for count in [2,5] {
            let f = Fixture::new(count);
            let mut evidence = f.evidence();
            evidence.reverse();
            let batch = f.verify(&evidence).unwrap();
            let empty = batch.verify_receipts(&[]).unwrap();
            assert!(empty.acknowledged.is_empty());
            assert_eq!(empty.missing.len(), count);
            assert!(!empty.is_complete());
            let bytes: Vec<_> = (0..count).map(|i| f.receipt(i)).collect();
            let mut receipts: Vec<_> = (0..count).map(|i| (f.approvals[i].receiver, bytes[i].as_slice())).collect();
            receipts.reverse();
            let partial = batch.verify_receipts(&receipts[..count-1]).unwrap();
            assert_eq!(partial.acknowledged.len(), count-1);
            assert_eq!(partial.missing, vec![f.approvals[0].receiver]);
            assert!(!partial.is_complete());
            let complete = batch.verify_receipts(&receipts).unwrap();
            assert!(complete.is_complete());
            assert_eq!(complete.acknowledged.len(), count);
            assert_eq!(complete.acknowledged, empty.missing);
        }
    }

    #[test]
    fn missing_duplicate_and_outsider_approvals_fail() {
        let f = Fixture::new(2);
        let mut evidence = f.evidence();
        assert!(f.verify(&evidence[..1]).is_err());
        evidence[1] = Evidence { approval: f.approvals[0], operation: &f.operations[0], grant: &f.grants[0] };
        assert!(f.verify(&evidence).is_err());
        evidence[1] = Evidence { approval: Approval { receiver: Keypair::generate_ed25519().public().to_peer_id(),
            ..f.approvals[1] }, operation: &f.operations[1], grant: &f.grants[1] };
        assert!(f.verify(&evidence).is_err());
    }

    #[test]
    fn receipt_duplicates_outsiders_wrong_replica_and_bad_signature_fail() {
        let f = Fixture::new(2);
        let batch = f.verify(&f.evidence()).unwrap();
        let a = f.approvals[0].receiver;
        let b = f.approvals[1].receiver;
        let receipt = f.receipt(0);
        let outsider = Keypair::generate_ed25519().public().to_peer_id();
        assert!(batch.verify_receipts(&[(a,&receipt),(a,&receipt)]).is_err());
        assert!(batch.verify_receipts(&[(outsider,&receipt)]).is_err());
        assert!(batch.verify_receipts(&[(b,&receipt)]).is_err());
        let mut corrupted = receipt; corrupted[replica_receipt::LEN-1] ^= 1;
        assert!(batch.verify_receipts(&[(a,&corrupted)]).is_err());
        assert!(batch.verify_receipts(&[(a,&receipt[..receipt.len()-1])]).is_err());
    }

    #[test]
    fn different_approved_operation_for_same_replica_cannot_reuse_old_receipt() {
        let mut f = Fixture::new(2);
        let receipt = f.receipt(0);
        let peer = f.approvals[0].receiver;
        let (a, op, grant) = f.transfer(0, 300, 400);
        f.approvals[0] = a; f.operations[0] = op; f.grants[0] = grant;
        let batch = f.verify(&f.evidence()).unwrap();
        assert!(batch.verify_receipts(&[(peer,&receipt)]).is_err());
        assert_eq!(batch.verify_receipts(&[(peer,&f.receipt(0))]).unwrap().acknowledged, vec![peer]);
    }

    #[test]
    fn swapped_grants_and_altered_signed_operations_fail_even_with_new_pin() {
        let f = Fixture::new(2);
        let mut evidence = f.evidence();
        evidence[0].grant = &f.grants[1];
        assert!(f.verify(&evidence).is_err());
        let mut changed = f.operations[0].clone();
        *changed.last_mut().unwrap() ^= 1;
        evidence[0] = Evidence { approval: Approval { operation_hash: *blake3::hash(&changed).as_bytes(),
            ..f.approvals[0] }, operation: &changed, grant: &f.grants[0] };
        assert!(f.verify(&evidence).is_err());
    }

    #[test]
    fn ciphertext_pin_policy_and_membership_are_required() {
        let f = Fixture::new(2);
        let e = f.evidence();
        assert!(InitialBatch::verify(&f.membership, f.policy, &f.record, &[0;32], &e).is_err());
        assert!(InitialBatch::verify(&f.membership, Policy { manifest:[9;32], ..f.policy },
            &f.record, blake3::hash(&f.record).as_bytes(), &e).is_err());
        let mut changed = f.record.clone(); *changed.last_mut().unwrap() ^= 1;
        assert!(InitialBatch::verify(&f.membership, f.policy, &changed, blake3::hash(&changed).as_bytes(), &e).is_err());
        // A differently signed roster with the same nodes and epoch is not interchangeable.
        let context = f.membership.context();
        let mut members = f.membership.members().to_vec();
        members[0].catch_up = true;
        let other = replica_membership::issue(&context, &members, &f.key).unwrap();
        let other = VerifiedMembership::verify(&other,context,blake3::hash(&other).as_bytes(),
            f.key.verifying_key().as_bytes()).unwrap();
        assert!(InitialBatch::verify(&other, f.policy, &f.record, blake3::hash(&f.record).as_bytes(), &e).is_err());
    }

    #[test]
    fn laboratory_boundaries_do_not_change_single_replica_or_global_policy() {
        for count in [1,6] {
            let f = Fixture::new(count);
            assert!(f.verify(&f.evidence()).is_err());
        }
        let f = Fixture::new(2);
        let mut members = f.membership.members().to_vec();
        members[0].store = false; members[0].catch_up = true;
        let context = f.membership.context();
        let roster = replica_membership::issue(&context,&members,&f.key).unwrap();
        let roster = VerifiedMembership::verify(&roster,context,blake3::hash(&roster).as_bytes(),
            f.key.verifying_key().as_bytes()).unwrap();
        assert!(InitialBatch::verify(&roster,f.policy,&f.record,blake3::hash(&f.record).as_bytes(),
            &f.evidence()).is_err());
    }
}
