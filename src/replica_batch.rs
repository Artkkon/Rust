//! Owner-side verification of a single initial multi-replica storage batch.
//! No network, journal mutation, key release, membership transition or quorum.
//! All approvals, current membership and payload policy must come from the
//! owner's independently trusted state, not from received receipts.
use crate::{
    replica_grant::Permission,
    replica_lab::MultiTicket,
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

/// Exact per-target ticket text and independently retained pin, plus the
/// signed operation/grant. None of these fields come from a receipt.
pub(super) struct TicketEvidence<'a> {
    pub(super) text: &'a str,
    pub(super) pin: &'a [u8; 32],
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
    pub(super) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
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
        expected_record_hash: &[u8; 32],
        evidence: &[Evidence<'_>],
    ) -> Result<Self, &'static str> {
        let members = membership.members();
        if !(MIN_TARGETS..=MAX_TARGETS).contains(&members.len())
            || evidence.len() != members.len()
            || membership.context().replica_epoch != 1
            || policy.profile != 0
            || members.iter().any(|m| !m.store)
        {
            return Err(
                "initial batch requires two to five Standard Store members and complete approvals",
            );
        }
        crate::dhdr_format::validate_payload(record)?;
        if blake3::hash(record).as_bytes() != expected_record_hash {
            return Err("batch ciphertext differs from independent pin");
        }
        let mut scopes = Vec::with_capacity(members.len());
        for entry in evidence {
            let a = entry.approval;
            a.validate().map_err(|_| "invalid batch approval")?;
            if a.sequence != 1
                || a.permission != Permission::Store
                || &a.record_hash != expected_record_hash
                || scopes.iter().any(|s: &Scope| s.replica == a.receiver)
            {
                return Err("duplicate or mismatched batch approval");
            }
            membership.grant_scope(&a.receiver, Permission::Store)?;
            a.check_record(record)
                .map_err(|_| "batch record differs from approval")?;
            let scope = a
                .receipt_scope(entry.operation, entry.grant)
                .map_err(|_| "batch operation or grant differs from approval")?;
            let genesis = Head::initial(membership, a.receiver, policy)?;
            let (next, sender, permission) = replica_operation::verify_history(
                &genesis,
                membership,
                entry.operation,
                entry.grant,
                record,
            )?;
            if next.sequence() != 1
                || next.hash() != &a.operation_hash
                || sender != a.sender
                || permission != Permission::Store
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

    /// Verify each ticket against its own pin AND the same independently
    /// trusted current roster and payload policy. Do not mix valid tickets
    /// from different plans, even when their record bytes are identical.
    /// This does not refresh independent pins or authorize live uploads.
    pub(super) fn verify_tickets(
        membership: &VerifiedMembership,
        policy: Policy,
        record: &[u8],
        expected_record_hash: &[u8; 32],
        tickets: &[TicketEvidence<'_>],
    ) -> Result<Self, &'static str> {
        if !(MIN_TARGETS..=MAX_TARGETS).contains(&tickets.len())
            || tickets.len() != membership.members().len()
        {
            return Err("invalid batch ticket count");
        }
        let context = membership.context();
        let mut evidence = Vec::with_capacity(tickets.len());
        for entry in tickets {
            let ticket = MultiTicket::parse(entry.text, entry.pin)?;
            let t = ticket.fields();
            if t.context.workload != context.workload
                || t.context.key_epoch != context.key_epoch
                || t.context.replica_epoch != context.replica_epoch
                || &t.authority != membership.authority()
                || &t.membership_hash != membership.hash()
                || t.policy.profile != policy.profile
                || t.policy.manifest != policy.manifest
                || t.policy.envelope != policy.envelope
            {
                return Err("batch ticket differs from independently pinned context");
            }
            evidence.push(Evidence {
                approval: t.approval,
                operation: entry.operation,
                grant: entry.grant,
            });
        }
        Self::verify(membership, policy, record, expected_record_hash, &evidence)
    }

    /// Missing receipts are reported, not counted. Reject duplicate,
    /// unexpected, invalid or mismatched receipts rather than silently
    /// ignoring them. Do not select a durability threshold here.
    pub(super) fn verify_receipts(
        &self,
        receipts: &[(PeerId, &[u8])],
    ) -> Result<StorageReport, &'static str> {
        if receipts.len() > self.scopes.len() {
            return Err("too many batch receipts");
        }
        let mut acknowledged = Vec::with_capacity(receipts.len());
        for (peer, bytes) in receipts {
            if acknowledged.contains(peer) {
                return Err("duplicate batch receipt");
            }
            let scope = self
                .scopes
                .iter()
                .find(|s| &s.replica == peer)
                .ok_or("receipt peer is outside approved batch")?;
            replica_receipt::verify(scope, bytes)?;
            acknowledged.push(*peer);
        }
        let missing = self
            .scopes
            .iter()
            .filter(|s| !acknowledged.contains(&s.replica))
            .map(|s| s.replica)
            .collect();
        acknowledged.sort_unstable_by_key(|p| p.to_bytes());
        Ok(StorageReport {
            acknowledged,
            missing,
        })
    }
}

// Owner-local historical audit only. Independently retained hashes are
// mandatory; neither directory names nor untrusted files establish trust.
// No recovery input, network I/O, journal modification or new authorization.
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

struct SavedEvidence {
    text: String,
    pin: [u8; 32],
    operation: Vec<u8>,
    grant: Vec<u8>,
    receipt: Option<Vec<u8>>,
    peer: PeerId,
}

fn read_saved(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read saved batch evidence")?;
    if bytes.len() > limit {
        return Err("saved batch evidence exceeds limit");
    }
    Ok(bytes)
}

/// Require every per-target ticket/operation/grant. A missing receipt is
/// reported as unacknowledged, never proof that the target did not commit.
/// An incomplete plan (including a missing ticket) cannot be audited by
/// this complete-plan verifier. Preserve the evidence for reconciliation.
fn verify_saved_batch(
    root: &Path,
    record: &[u8],
    record_pin: &[u8; 32],
    roster_pin: &[u8; 32],
    ticket_pins: &[[u8; 32]],
) -> Result<StorageReport, &'static str> {
    if !(MIN_TARGETS..=MAX_TARGETS).contains(&ticket_pins.len()) {
        return Err("saved batch requires two to five independent ticket pins");
    }
    crate::dhdr_format::validate_payload(record)?;
    if blake3::hash(record).as_bytes() != record_pin {
        return Err("saved batch ciphertext differs from independent pin");
    }
    let roster = read_saved(&root.join("membership.dhrm"), 512)?;
    if blake3::hash(&roster).as_bytes() != roster_pin {
        return Err("saved batch roster differs from independent pin");
    }
    let mut saved = Vec::with_capacity(ticket_pins.len());
    let mut context = None;
    for (i, pin) in ticket_pins.iter().enumerate() {
        let target = root.join(format!("replica-{:02}", i + 1));
        let text = String::from_utf8(read_saved(&target.join("approval.txt"), 4096)?)
            .map_err(|_| "invalid saved ticket encoding")?;
        let ticket = MultiTicket::parse(&text, pin)?;
        let t = ticket.fields();
        if &t.membership_hash != roster_pin || t.roster.as_slice() != roster.as_slice() {
            return Err("saved ticket differs from independently pinned common roster");
        }
        // Authority and policy are committed by the independently retained
        // exact ticket hash, not accepted from an arbitrary received file.
        if context.is_none() {
            let (membership, _) = ticket.verified()?;
            context = Some((membership, t.policy));
        }
        let operation = read_saved(&target.join("operation.dhop"), replica_operation::MAX_BYTES)?;
        let grant = read_saved(&target.join("grant.dhgt"), crate::replica_grant::MAX_GRANT)?;
        let receipt_path = target.join("receipt.dhrc");
        let receipt = match std::fs::symlink_metadata(&receipt_path) {
            Ok(_) => Some(read_saved(&receipt_path, replica_receipt::LEN)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err("cannot inspect saved receipt"),
        };
        saved.push(SavedEvidence {
            text,
            pin: *pin,
            operation,
            grant,
            receipt,
            peer: t.approval.receiver,
        });
    }
    let (membership, policy) = context.ok_or("missing saved batch context")?;
    let evidence: Vec<_> = saved
        .iter()
        .map(|e| TicketEvidence {
            text: &e.text,
            pin: &e.pin,
            operation: &e.operation,
            grant: &e.grant,
        })
        .collect();
    let batch = InitialBatch::verify_tickets(&membership, policy, record, record_pin, &evidence)?;
    let receipts: Vec<_> = saved
        .iter()
        .filter_map(|e| e.receipt.as_ref().map(|r| (e.peer, r.as_slice())))
        .collect();
    batch.verify_receipts(&receipts)
}

pub(super) fn run_verify_saved(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    use crate::demo_payload_transport::hex_field;
    let usage="demo-dhrp-multi-verify <private-batch-dir> <private-dhdr> <record-hash> <record-length> <membership-hash> <ticket-01-hash> <ticket-02-hash> [up to five ticket hashes]";
    let root = PathBuf::from(args.next().ok_or(usage)?);
    let file = PathBuf::from(args.next().ok_or(usage)?);
    let next = |args: &mut dyn Iterator<Item = OsString>| {
        args.next().and_then(|v| v.into_string().ok()).ok_or(usage)
    };
    let record_pin = hex_field(&next(&mut args)?)?;
    let len: usize = next(&mut args)?
        .parse()
        .map_err(|_| "invalid saved batch record length")?;
    if !(crate::dhdr_format::HEADER_LEN + 16..=crate::dhdr_format::MAX_RECORD).contains(&len) {
        return Err("invalid saved batch record length");
    }
    let roster_pin = hex_field(&next(&mut args)?)?;
    let mut pins = Vec::new();
    for arg in args {
        if pins.len() == MAX_TARGETS {
            return Err(usage);
        }
        pins.push(hex_field(&arg.into_string().map_err(|_| usage)?)?);
    }
    if pins.len() < MIN_TARGETS {
        return Err(usage);
    }
    let record = crate::owner_data::read_private_bounded(&file, len)?;
    if record.len() != len {
        return Err("saved batch record length differs from independent pin");
    }
    let report = verify_saved_batch(&root, &record, &record_pin, &roster_pin, &pins)?;
    println!(
        "Verified historical DHRC acknowledgements: {}/{}",
        report.acknowledged.len(),
        pins.len()
    );
    for peer in &report.acknowledged {
        println!("ACKNOWLEDGED {peer}");
    }
    for peer in &report.missing {
        println!("MISSING RECEIPT {peer}");
    }
    println!(
        "Historical audit only; no proof of current membership, retention or live availability."
    );
    if !report.is_complete() {
        return Err("incomplete acknowledgement set; preserve evidence and reconcile");
    }
    Ok(())
}

/// Read-only initial-epoch replacement plan. A nominated unavailable
/// peer is not a proven failure; a candidate is not an admitted host.
/// Neither this value nor a historical DHRC grants any live permissions.
struct RepairPlan {
    source: PeerId,
    remove: PeerId,
    candidate: PeerId,
    predecessor: VerifiedMembership,
    ticket_hash: [u8; 32],
    policy: Policy,
    record: [u8; 32],
    record_len: u32,
    next_epoch: u32,
    members: Vec<crate::replica_membership::Member>,
}

fn repair_draft(
    ticket: &MultiTicket,
    receipt: &[u8],
    operation: &[u8],
    grant: &[u8],
    record: &[u8],
    record_pin: &[u8; 32],
    roster_pin: &[u8; 32],
    remove: PeerId,
    candidate: PeerId,
) -> Result<RepairPlan, &'static str> {
    let t = ticket.fields();
    let (membership, genesis) = ticket.verified()?;
    if membership.hash() != roster_pin || &t.approval.record_hash != record_pin {
        return Err("repair source differs from independent roster or record pin");
    }
    let source = t.approval.receiver;
    if source == remove
        || !membership.members().iter().any(|m| m.peer == remove)
        || membership.members().iter().any(|m| m.peer == candidate)
        || candidate == t.approval.sender
    {
        return Err("repair requires a retained source, a nominated current member and a distinct outside candidate");
    }
    // Historical transfer evidence verifies the actual saved DHOP/DHGT,
    // target-specific DHRC and exact encrypted record. Never use a receipt
    // alone to nominate a live source or to authorize a new operation.
    crate::dhdr_format::validate_payload(record)?;
    t.approval
        .check_record(record)
        .map_err(|_| "repair ciphertext differs from approval")?;
    let scope = t
        .approval
        .receipt_scope(operation, grant)
        .map_err(|_| "repair source operation or grant differs from approval")?;
    let (next, sender, permission) =
        replica_operation::verify_history(&genesis, &membership, operation, grant, record)?;
    if next.sequence() != 1
        || next.hash() != &t.approval.operation_hash
        || sender != t.approval.sender
        || permission != Permission::Store
    {
        return Err("repair source history differs from approval");
    }
    replica_receipt::verify(&scope, receipt)?;
    let next_epoch = repair::next_epoch(membership.context().replica_epoch)?;
    // Preserve every other member and permission bit. Candidate Store is
    // a proposed future role only, not a grant or admission decision.
    let mut members: Vec<_> = membership
        .members()
        .iter()
        .filter(|m| m.peer != remove)
        .cloned()
        .collect();
    members.push(crate::replica_membership::Member {
        peer: candidate,
        store: true,
        catch_up: false,
    });
    members.sort_unstable_by_key(|m| m.peer.to_bytes());
    Ok(RepairPlan {
        source,
        remove,
        candidate,
        predecessor: membership,
        ticket_hash: *blake3::hash(ticket.text().as_bytes()).as_bytes(),
        policy: t.policy,
        record: *record_pin,
        record_len: t.approval.record_len,
        next_epoch,
        members,
    })
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod authorization;
mod repair;
pub(super) use repair::run_repair_draft;

fn load_repair_plan(mut args: impl Iterator<Item = OsString>) -> Result<RepairPlan, &'static str> {
    use crate::demo_payload_transport::hex_field;
    let usage="demo-dhrp-repair-plan <private-source-replica-dir> <ticket-hash> <membership-hash> <private-dhdr> <record-hash> <record-length> <nominated-unavailable-peer> <candidate-peer>";
    let root = PathBuf::from(args.next().ok_or(usage)?);
    let next = |args: &mut dyn Iterator<Item = OsString>| {
        args.next().and_then(|v| v.into_string().ok()).ok_or(usage)
    };
    let pin = hex_field(&next(&mut args)?)?;
    let roster_pin = hex_field(&next(&mut args)?)?;
    let file = PathBuf::from(args.next().ok_or(usage)?);
    let record_pin = hex_field(&next(&mut args)?)?;
    let len: usize = next(&mut args)?
        .parse()
        .map_err(|_| "invalid repair record length")?;
    if !(crate::dhdr_format::HEADER_LEN + 16..=crate::dhdr_format::MAX_RECORD).contains(&len) {
        return Err("invalid repair record length");
    }
    let peer = |s: String| -> Result<PeerId, &'static str> {
        let p: PeerId = s.parse().map_err(|_| "invalid repair PeerId")?;
        if p.to_string() != s {
            return Err("noncanonical repair PeerId");
        }
        Ok(p)
    };
    let remove = peer(next(&mut args)?)?;
    let candidate = peer(next(&mut args)?)?;
    if args.next().is_some() {
        return Err(usage);
    }
    let ticket = crate::replica_lab::load_multi_saved(
        &root.join("approval.txt"),
        &pin,
        &root.join("receipt.dhrc"),
        &roster_pin,
    )?;
    let receipt = read_saved(&root.join("receipt.dhrc"), replica_receipt::LEN)?;
    let operation = read_saved(&root.join("operation.dhop"), replica_operation::MAX_BYTES)?;
    let grant = read_saved(&root.join("grant.dhgt"), crate::replica_grant::MAX_GRANT)?;
    let record = crate::owner_data::read_private_bounded(&file, len)?;
    if record.len() != len {
        return Err("repair record length differs from independent pin");
    }
    repair_draft(
        &ticket,
        &receipt,
        &operation,
        &grant,
        &record,
        &record_pin,
        &roster_pin,
        remove,
        candidate,
    )
}

pub(super) fn run_repair_plan(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let draft = load_repair_plan(args)?;
    println!("UNSIGNED INITIAL REPLICA REPAIR PLAN — historical evidence");
    println!(
        "Pinned predecessor: {}",
        hex::encode(draft.predecessor.hash())
    );
    println!("Pinned ciphertext: {}", hex::encode(draft.record));
    println!("Historical source: {}", draft.source);
    println!(
        "Nominated unavailable (not proven failed): {}",
        draft.remove
    );
    println!("Unverified candidate: {}", draft.candidate);
    println!("Proposed replica epoch: {}", draft.next_epoch);
    for m in &draft.members {
        println!(
            "PROPOSED {} store={} catch_up={}",
            m.peer, m.store, m.catch_up
        );
    }
    println!(
        "Repair plan BLAKE3 (retain after reviewing both peers): {}",
        draft.pin()
    );
    println!("No proof of live source availability, candidate admission, current distributed membership or readiness.");
    Ok(())
}

#[cfg(test)]
mod tests {
    pub(super) mod repair_diagnostics;
    use super::*;
    use crate::{
        dhdr_format, replica_grant,
        replica_membership::{self, Context, Member},
        replica_operation::Transfer,
    };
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
            let key = SigningKey::generate(&mut rand_crypto::rng());
            let nodes: Vec<_> = (0..count).map(|_| Keypair::generate_ed25519()).collect();
            let members: Vec<_> = nodes
                .iter()
                .map(|n| Member {
                    peer: n.public().to_peer_id(),
                    store: true,
                    catch_up: false,
                })
                .collect();
            let context = Context {
                workload: [1; 32],
                key_epoch: 1,
                replica_epoch: 1,
            };
            let bytes = replica_membership::issue(&context, &members, &key).unwrap();
            let membership = VerifiedMembership::verify(
                &bytes,
                context,
                blake3::hash(&bytes).as_bytes(),
                key.verifying_key().as_bytes(),
            )
            .unwrap();
            let policy = Policy {
                profile: 0,
                manifest: [2; 32],
                envelope: [3; 32],
            };
            let mut record = vec![0; dhdr_format::HEADER_LEN + 16];
            record[..6].copy_from_slice(dhdr_format::MAGIC);
            record[6..38].fill(1);
            record[38..46].copy_from_slice(&1u64.to_be_bytes());
            record[47..79].fill(2);
            record[79] = 1;
            record[88..120].fill(4);
            record[120..152].fill(3);
            let mut f = Self {
                key,
                nodes,
                membership,
                record,
                policy,
                approvals: Vec::new(),
                operations: Vec::new(),
                grants: Vec::new(),
            };
            for i in 0..count {
                let (a, op, grant) = f.transfer(i, 100, 200);
                f.approvals.push(a);
                f.operations.push(op);
                f.grants.push(grant);
            }
            f
        }
        fn transfer(&self, i: usize, now: u64, expires: u64) -> (Approval, Vec<u8>, Vec<u8>) {
            let receiver = self.nodes[i].public().to_peer_id();
            let sender = Keypair::generate_ed25519().public().to_peer_id();
            let grant = replica_grant::issue(
                &self
                    .membership
                    .grant_scope(&receiver, Permission::Store)
                    .unwrap(),
                now,
                expires,
                &self.key,
            )
            .unwrap();
            let head = Head::initial(&self.membership, receiver, self.policy).unwrap();
            let input = Transfer {
                sender: &sender,
                permission: Permission::Store,
                grant: &grant,
                record: &self.record,
            };
            let op =
                replica_operation::issue(&head, &self.membership, &input, now, expires, &self.key)
                    .unwrap();
            let a = Approval {
                sender,
                receiver,
                permission: Permission::Store,
                sequence: 1,
                operation_hash: *blake3::hash(&op).as_bytes(),
                grant_hash: *blake3::hash(&grant).as_bytes(),
                record_hash: *blake3::hash(&self.record).as_bytes(),
                record_len: self.record.len() as u32,
            };
            (a, op, grant)
        }
        fn evidence(&self) -> Vec<Evidence<'_>> {
            (0..self.nodes.len())
                .map(|i| Evidence {
                    approval: self.approvals[i],
                    operation: &self.operations[i],
                    grant: &self.grants[i],
                })
                .collect()
        }
        fn verify(&self, evidence: &[Evidence<'_>]) -> Result<InitialBatch, &'static str> {
            InitialBatch::verify(
                &self.membership,
                self.policy,
                &self.record,
                blake3::hash(&self.record).as_bytes(),
                evidence,
            )
        }
        fn receipt(&self, i: usize) -> [u8; replica_receipt::LEN] {
            let scope = self.approvals[i]
                .receipt_scope(&self.operations[i], &self.grants[i])
                .unwrap();
            replica_receipt::issue(&scope, &self.nodes[i]).unwrap()
        }
    }

    #[test]
    fn two_and_five_members_report_partial_and_complete_without_quorum() {
        for count in [2, 5] {
            let f = Fixture::new(count);
            let mut evidence = f.evidence();
            evidence.reverse();
            let batch = f.verify(&evidence).unwrap();
            let empty = batch.verify_receipts(&[]).unwrap();
            assert!(empty.acknowledged.is_empty());
            assert_eq!(empty.missing.len(), count);
            assert!(!empty.is_complete());
            let bytes: Vec<_> = (0..count).map(|i| f.receipt(i)).collect();
            let mut receipts: Vec<_> = (0..count)
                .map(|i| (f.approvals[i].receiver, bytes[i].as_slice()))
                .collect();
            receipts.reverse();
            let partial = batch.verify_receipts(&receipts[..count - 1]).unwrap();
            assert_eq!(partial.acknowledged.len(), count - 1);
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
        evidence[1] = Evidence {
            approval: f.approvals[0],
            operation: &f.operations[0],
            grant: &f.grants[0],
        };
        assert!(f.verify(&evidence).is_err());
        evidence[1] = Evidence {
            approval: Approval {
                receiver: Keypair::generate_ed25519().public().to_peer_id(),
                ..f.approvals[1]
            },
            operation: &f.operations[1],
            grant: &f.grants[1],
        };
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
        assert!(batch
            .verify_receipts(&[(a, &receipt), (a, &receipt)])
            .is_err());
        assert!(batch.verify_receipts(&[(outsider, &receipt)]).is_err());
        assert!(batch.verify_receipts(&[(b, &receipt)]).is_err());
        let mut corrupted = receipt;
        corrupted[replica_receipt::LEN - 1] ^= 1;
        assert!(batch.verify_receipts(&[(a, &corrupted)]).is_err());
        assert!(batch
            .verify_receipts(&[(a, &receipt[..receipt.len() - 1])])
            .is_err());
    }

    #[test]
    fn different_approved_operation_for_same_replica_cannot_reuse_old_receipt() {
        let mut f = Fixture::new(2);
        let receipt = f.receipt(0);
        let peer = f.approvals[0].receiver;
        let (a, op, grant) = f.transfer(0, 300, 400);
        f.approvals[0] = a;
        f.operations[0] = op;
        f.grants[0] = grant;
        let batch = f.verify(&f.evidence()).unwrap();
        assert!(batch.verify_receipts(&[(peer, &receipt)]).is_err());
        assert_eq!(
            batch
                .verify_receipts(&[(peer, &f.receipt(0))])
                .unwrap()
                .acknowledged,
            vec![peer]
        );
    }

    #[test]
    fn swapped_grants_and_altered_signed_operations_fail_even_with_new_pin() {
        let f = Fixture::new(2);
        let mut evidence = f.evidence();
        evidence[0].grant = &f.grants[1];
        assert!(f.verify(&evidence).is_err());
        let mut changed = f.operations[0].clone();
        *changed.last_mut().unwrap() ^= 1;
        evidence[0] = Evidence {
            approval: Approval {
                operation_hash: *blake3::hash(&changed).as_bytes(),
                ..f.approvals[0]
            },
            operation: &changed,
            grant: &f.grants[0],
        };
        assert!(f.verify(&evidence).is_err());
    }

    #[test]
    fn ciphertext_pin_policy_and_membership_are_required() {
        let f = Fixture::new(2);
        let e = f.evidence();
        assert!(InitialBatch::verify(&f.membership, f.policy, &f.record, &[0; 32], &e).is_err());
        assert!(InitialBatch::verify(
            &f.membership,
            Policy {
                manifest: [9; 32],
                ..f.policy
            },
            &f.record,
            blake3::hash(&f.record).as_bytes(),
            &e
        )
        .is_err());
        let mut changed = f.record.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(InitialBatch::verify(
            &f.membership,
            f.policy,
            &changed,
            blake3::hash(&changed).as_bytes(),
            &e
        )
        .is_err());
        // A differently signed roster with the same nodes and epoch is not interchangeable.
        let context = f.membership.context();
        let mut members = f.membership.members().to_vec();
        members[0].catch_up = true;
        let other = replica_membership::issue(&context, &members, &f.key).unwrap();
        let other = VerifiedMembership::verify(
            &other,
            context,
            blake3::hash(&other).as_bytes(),
            f.key.verifying_key().as_bytes(),
        )
        .unwrap();
        assert!(InitialBatch::verify(
            &other,
            f.policy,
            &f.record,
            blake3::hash(&f.record).as_bytes(),
            &e
        )
        .is_err());
    }

    #[test]
    fn laboratory_boundaries_do_not_change_single_replica_or_global_policy() {
        for count in [1, 6] {
            let f = Fixture::new(count);
            assert!(f.verify(&f.evidence()).is_err());
        }
        let f = Fixture::new(2);
        let mut members = f.membership.members().to_vec();
        members[0].store = false;
        members[0].catch_up = true;
        let context = f.membership.context();
        let roster = replica_membership::issue(&context, &members, &f.key).unwrap();
        let roster = VerifiedMembership::verify(
            &roster,
            context,
            blake3::hash(&roster).as_bytes(),
            f.key.verifying_key().as_bytes(),
        )
        .unwrap();
        assert!(InitialBatch::verify(
            &roster,
            f.policy,
            &f.record,
            blake3::hash(&f.record).as_bytes(),
            &f.evidence()
        )
        .is_err());
    }

    fn tickets(f: &Fixture) -> Vec<String> {
        let context = f.membership.context();
        let roster = replica_membership::issue(&context, f.membership.members(), &f.key).unwrap();
        f.approvals
            .iter()
            .map(|approval| {
                MultiTicket::new(crate::replica_lab::Ticket {
                    context,
                    policy: f.policy,
                    authority: f.key.verifying_key().to_bytes(),
                    roster: roster.clone(),
                    membership_hash: *f.membership.hash(),
                    approval: *approval,
                })
                .unwrap()
                .text()
            })
            .collect()
    }

    #[test]
    fn batch_checks_all_ticket_pins_signed_operations_and_receipts() {
        let f = Fixture::new(5);
        let texts = tickets(&f);
        let pins: Vec<_> = texts
            .iter()
            .map(|t| *blake3::hash(t.as_bytes()).as_bytes())
            .collect();
        let mut e: Vec<_> = (0..texts.len())
            .map(|i| TicketEvidence {
                text: &texts[i],
                pin: &pins[i],
                operation: &f.operations[i],
                grant: &f.grants[i],
            })
            .collect();
        let verify = |entries: &[TicketEvidence<'_>]| {
            InitialBatch::verify_tickets(
                &f.membership,
                f.policy,
                &f.record,
                blake3::hash(&f.record).as_bytes(),
                entries,
            )
        };
        let batch = verify(&e).unwrap();
        let receipts: Vec<_> = (0..texts.len()).map(|i| f.receipt(i)).collect();
        let received: Vec<_> = (0..texts.len())
            .map(|i| (f.approvals[i].receiver, receipts[i].as_slice()))
            .collect();
        assert!(batch.verify_receipts(&received).unwrap().is_complete());
        assert!(verify(&e[..4]).is_err());
        e[0].pin = &pins[1];
        assert!(verify(&e).is_err());
        e[0].pin = &pins[0];
        e[0].operation = &f.operations[1];
        assert!(verify(&e).is_err());
        e[0] = TicketEvidence {
            text: &texts[1],
            pin: &pins[1],
            operation: &f.operations[1],
            grant: &f.grants[1],
        };
        assert!(verify(&e).is_err());
    }

    #[test]
    fn individually_valid_ticket_from_different_roster_is_not_batch_evidence() {
        let f = Fixture::new(2);
        let other = Fixture::new(2);
        let texts = tickets(&f);
        let foreign = tickets(&other);
        let pin = blake3::hash(texts[0].as_bytes());
        let foreign_pin = blake3::hash(foreign[1].as_bytes());
        assert!(MultiTicket::parse(&foreign[1], foreign_pin.as_bytes()).is_ok());
        let e = [
            TicketEvidence {
                text: &texts[0],
                pin: pin.as_bytes(),
                operation: &f.operations[0],
                grant: &f.grants[0],
            },
            TicketEvidence {
                text: &foreign[1],
                pin: foreign_pin.as_bytes(),
                operation: &other.operations[1],
                grant: &other.grants[1],
            },
        ];
        assert!(InitialBatch::verify_tickets(
            &f.membership,
            f.policy,
            &f.record,
            blake3::hash(&f.record).as_bytes(),
            &e
        )
        .is_err());
    }

    fn save_fixture(f: &Fixture, root: &Path, receipts: usize) -> Vec<[u8; 32]> {
        use crate::owner_file_access::{init_private_directory, publish_new_private};
        init_private_directory(root).unwrap();
        let roster =
            replica_membership::issue(&f.membership.context(), f.membership.members(), &f.key)
                .unwrap();
        publish_new_private(&root.join("membership.dhrm"), &roster).unwrap();
        let texts = tickets(f);
        for (i, text) in texts.iter().enumerate() {
            let target = root.join(format!("replica-{:02}", i + 1));
            init_private_directory(&target).unwrap();
            publish_new_private(&target.join("approval.txt"), text.as_bytes()).unwrap();
            publish_new_private(&target.join("operation.dhop"), &f.operations[i]).unwrap();
            publish_new_private(&target.join("grant.dhgt"), &f.grants[i]).unwrap();
            if i < receipts {
                publish_new_private(&target.join("receipt.dhrc"), &f.receipt(i)).unwrap();
            }
        }
        texts
            .iter()
            .map(|t| *blake3::hash(t.as_bytes()).as_bytes())
            .collect()
    }

    #[test]
    fn saved_batch_audit_checks_complete_and_partial_receipt_sets_read_only() {
        let f = Fixture::new(2);
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("batch");
        let pins = save_fixture(&f, &root, 1);
        let record_pin = blake3::hash(&f.record);
        let audit = || {
            verify_saved_batch(
                &root,
                &f.record,
                record_pin.as_bytes(),
                f.membership.hash(),
                &pins,
            )
        };
        let r = audit().unwrap();
        assert_eq!(r.acknowledged, vec![f.approvals[0].receiver]);
        assert_eq!(r.missing, vec![f.approvals[1].receiver]);
        assert!(!r.is_complete());
        let target = root.join("replica-02").join("receipt.dhrc");
        assert!(!target.exists());
        crate::owner_file_access::publish_new_private(&target, &f.receipt(1)).unwrap();
        assert!(audit().unwrap().is_complete());
        assert_eq!(std::fs::read(&target).unwrap(), f.receipt(1).to_vec());
        assert!(
            verify_saved_batch(&root, &f.record, &[0; 32], f.membership.hash(), &pins).is_err()
        );
        assert!(
            verify_saved_batch(&root, &f.record, record_pin.as_bytes(), &[0; 32], &pins).is_err()
        );
        let mut wrong = pins.clone();
        wrong.swap(0, 1);
        assert!(verify_saved_batch(
            &root,
            &f.record,
            record_pin.as_bytes(),
            f.membership.hash(),
            &wrong
        )
        .is_err());
    }

    #[test]
    fn saved_batch_audit_rejects_bad_receipt_or_operation_and_missing_ticket() {
        let f = Fixture::new(2);
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("batch");
        let pins = save_fixture(&f, &root, 2);
        let record_pin = blake3::hash(&f.record);
        let audit = || {
            verify_saved_batch(
                &root,
                &f.record,
                record_pin.as_bytes(),
                f.membership.hash(),
                &pins,
            )
        };
        let target = root.join("replica-02");
        let receipt = target.join("receipt.dhrc");
        std::fs::write(&receipt, f.receipt(0)).unwrap();
        assert!(audit().is_err());
        std::fs::write(&receipt, f.receipt(1)).unwrap();
        let op = target.join("operation.dhop");
        std::fs::write(&op, &f.operations[0]).unwrap();
        assert!(audit().is_err());
        std::fs::write(&op, &f.operations[1]).unwrap();
        assert!(audit().unwrap().is_complete());
        std::fs::remove_file(target.join("approval.txt")).unwrap();
        assert!(audit().is_err());
    }

    #[test]
    fn repair_draft_preserves_count_and_other_members_without_authorizing_candidate() {
        for count in [2, 5] {
            let f = Fixture::new(count);
            let texts = tickets(&f);
            let t = MultiTicket::parse(&texts[0], blake3::hash(texts[0].as_bytes()).as_bytes())
                .unwrap();
            let remove = f.approvals[1].receiver;
            let candidate = Keypair::generate_ed25519().public().to_peer_id();
            let d = repair_draft(
                &t,
                &f.receipt(0),
                &f.operations[0],
                &f.grants[0],
                &f.record,
                blake3::hash(&f.record).as_bytes(),
                f.membership.hash(),
                remove,
                candidate,
            )
            .unwrap();
            assert_eq!(d.next_epoch, 2);
            assert_eq!(d.members.len(), count);
            assert_eq!(d.source, f.approvals[0].receiver);
            assert!(d
                .members
                .iter()
                .any(|m| m.peer == candidate && m.store && !m.catch_up));
            assert!(!d.members.iter().any(|m| m.peer == remove));
            for m in f.membership.members().iter().filter(|m| m.peer != remove) {
                assert!(d
                    .members
                    .iter()
                    .any(|n| n.peer == m.peer && n.store == m.store && n.catch_up == m.catch_up));
            }
            assert!(f
                .membership
                .grant_scope(&candidate, Permission::Store)
                .is_err());
            assert!(f.membership.grant_scope(&remove, Permission::Store).is_ok());
        }
    }

    #[test]
    fn repair_draft_rejects_source_removal_existing_candidate_and_outside_removal() {
        let f = Fixture::new(2);
        let texts = tickets(&f);
        let t =
            MultiTicket::parse(&texts[0], blake3::hash(texts[0].as_bytes()).as_bytes()).unwrap();
        let other = Keypair::generate_ed25519().public().to_peer_id();
        let candidate = Keypair::generate_ed25519().public().to_peer_id();
        let plan = |remove, candidate| {
            repair_draft(
                &t,
                &f.receipt(0),
                &f.operations[0],
                &f.grants[0],
                &f.record,
                blake3::hash(&f.record).as_bytes(),
                f.membership.hash(),
                remove,
                candidate,
            )
        };
        assert!(plan(f.approvals[0].receiver, candidate).is_err());
        assert!(plan(f.approvals[1].receiver, f.approvals[0].receiver).is_err());
        assert!(plan(other, candidate).is_err());
        assert!(plan(f.approvals[1].receiver, f.approvals[0].sender).is_err());
    }

    #[test]
    fn repair_draft_rejects_swapped_history_receipt_and_independent_pins() {
        let f = Fixture::new(2);
        let texts = tickets(&f);
        let t =
            MultiTicket::parse(&texts[0], blake3::hash(texts[0].as_bytes()).as_bytes()).unwrap();
        let candidate = Keypair::generate_ed25519().public().to_peer_id();
        let remove = f.approvals[1].receiver;
        let rp = blake3::hash(&f.record);
        let plan = |receipt: &[u8],
                    op: &[u8],
                    grant: &[u8],
                    record: &[u8],
                    record_pin: &[u8; 32],
                    roster_pin: &[u8; 32]| {
            repair_draft(
                &t, receipt, op, grant, record, record_pin, roster_pin, remove, candidate,
            )
        };
        let a = f.receipt(0);
        assert!(plan(
            &f.receipt(1),
            &f.operations[0],
            &f.grants[0],
            &f.record,
            rp.as_bytes(),
            f.membership.hash()
        )
        .is_err());
        assert!(plan(
            &a,
            &f.operations[1],
            &f.grants[0],
            &f.record,
            rp.as_bytes(),
            f.membership.hash()
        )
        .is_err());
        assert!(plan(
            &a,
            &f.operations[0],
            &f.grants[1],
            &f.record,
            rp.as_bytes(),
            f.membership.hash()
        )
        .is_err());
        assert!(plan(
            &a,
            &f.operations[0],
            &f.grants[0],
            &f.record,
            &[0; 32],
            f.membership.hash()
        )
        .is_err());
        assert!(plan(
            &a,
            &f.operations[0],
            &f.grants[0],
            &f.record,
            rp.as_bytes(),
            &[0; 32]
        )
        .is_err());
        let mut bad = f.record.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(plan(
            &a,
            &f.operations[0],
            &f.grants[0],
            &bad,
            rp.as_bytes(),
            f.membership.hash()
        )
        .is_err());
    }
}
