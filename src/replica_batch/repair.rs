//! Owner-local, unsigned review of an initial multi-replica replacement.
//! Inputs are trusted owner pins plus historical evidence. Nothing here issues
//! a DHRM, DHMT or grant, accesses a replica, or advances a journal.
use super::{load_repair_plan, read_saved, RepairPlan};
use crate::{
    demo_payload_transport::hex_field, owner_key_registry::KeyCheckpoint,
    tenant_identity::WorkloadId,
};
use libp2p::identity::PublicKey;
use std::{ffi::OsString, fmt::Write as _, path::PathBuf};

const PLAN_ARGS: usize = 8;
const MAX_DRAFT: usize = 4096;
const USAGE: &str = "demo-dhrp-repair-draft <eight demo-dhrp-repair-plan arguments> --expect-plan <hash> --membership <private-DHRM> --membership-journal <dir> --expect-current-membership <hash> --descriptor <file> --expect-fingerprint <hex> --freshness <dir> --expect-checkpoint-hash <hash> [--verify <private-draft-file>]";

pub(super) fn next_epoch(current: u32) -> Result<u32, &'static str> {
    current
        .checked_add(1)
        .filter(|next| current != 0 && *next <= 0x7fff_ffff)
        .ok_or("repair epoch exhausted or invalid")
}

impl RepairPlan {
    // The pinned ticket commits to the source, complete signed roster,
    // operation, grant, record length/hash and policy. Include the exact
    // proposed roles too, so a change in proposal logic invalidates old pins.
    fn plan_text(&self) -> String {
        let mut text = format!(
            "DHRP-REPAIR-PLAN-1\nticket {}\nsource {}\nremove {}\ncandidate {}\nnext-replica-epoch {}\n",
            hex::encode(self.ticket_hash), self.source, self.remove, self.candidate, self.next_epoch
        );
        for member in &self.members {
            writeln!(
                text,
                "member {} store={} catch_up={}",
                member.peer, member.store, member.catch_up
            )
            .expect("writing to a String");
        }
        text
    }

    pub(super) fn pin(&self) -> blake3::Hash {
        blake3::hash(self.plan_text().as_bytes())
    }
}

struct Review {
    plan: [u8; 32],
    membership: PathBuf,
    journal: PathBuf,
    current_membership: [u8; 32],
    descriptor: PathBuf,
    fingerprint: [u8; 16],
    freshness: PathBuf,
    checkpoint: [u8; 32],
}

impl Review {
    fn draft(
        &self,
        plan: &RepairPlan,
        owner: &crate::tenant_identity_recovery::TenantRecoveryBundleV2,
    ) -> Result<String, &'static str> {
        if plan.pin().as_bytes() != &self.plan {
            return Err("replacement differs from independently reviewed repair plan");
        }
        // A syntactically valid PeerId alone need not represent a key able
        // to issue DHRC. Check compatibility, without claiming possession.
        let public = PublicKey::try_decode_protobuf(plan.candidate.as_ref().digest())
            .map_err(|_| "candidate must have an inline Ed25519 node identity")?;
        if public.to_peer_id() != plan.candidate {
            return Err("candidate identity is not canonical");
        }
        let raw = public
            .try_into_ed25519()
            .map_err(|_| "candidate requires Ed25519")?
            .to_bytes();
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(&raw).map_err(|_| "invalid candidate key")?;
        if key.is_weak() {
            return Err("weak candidate key");
        }

        let ctx = plan.predecessor.context();
        let checkpoint = KeyCheckpoint::require_current(
            &self.freshness,
            owner.fingerprint(),
            WorkloadId::from_bytes(ctx.workload),
            ctx.key_epoch,
            &self.checkpoint,
        )?;
        if checkpoint.envelope_hash() != &plan.policy.envelope {
            return Err("repair payload differs from current tenant checkpoint");
        }
        let genesis = crate::replica_membership::VerifiedMembership::verify(
            &read_saved(&self.membership, crate::replica_membership::MAX_BYTES)?,
            ctx,
            plan.predecessor.hash(),
            plan.predecessor.authority(),
        )?;
        let current =
            crate::replica_transition::load(&self.journal, &genesis, &self.current_membership)?;
        if current.hash() != plan.predecessor.hash()
            || current.context().replica_epoch != ctx.replica_epoch
        {
            return Err("repair plan has a superseded predecessor");
        }
        // All fields except the replacement and next replica epoch come
        // from verified evidence. The owner fingerprint binds the complete
        // signed descriptor core (including Tenant ID); keep the global ID private.
        Ok(format!(
            "DHRP-REPAIR-DRAFT-1\nplan {}\nowner-fingerprint {}\nkey-checkpoint {}\nworkload {}\nkey-epoch {}\nreplica-epoch {}\npredecessor {}\npredecessor-authority {}\nprofile {}\nmanifest {}\nenvelope {}\nciphertext {}\n{}",
            hex::encode(self.plan), hex::encode(owner.fingerprint()), hex::encode(self.checkpoint),
            hex::encode(ctx.workload), ctx.key_epoch, ctx.replica_epoch, hex::encode(current.hash()),
            hex::encode(current.authority()), plan.policy.profile, hex::encode(plan.policy.manifest),
            hex::encode(plan.policy.envelope), hex::encode(plan.record), plan.plan_text()
        ))
    }
}

fn field(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<OsString, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new(name)) {
        return Err(USAGE);
    }
    args.next().ok_or(USAGE)
}

fn digest<const N: usize>(
    args: &mut impl Iterator<Item = OsString>,
    name: &str,
) -> Result<[u8; N], &'static str> {
    hex_field(field(args, name)?.to_str().ok_or(USAGE)?)
}

pub(crate) fn run_repair_draft(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    diagnose(args, std::io::stdout().lock())
}

pub(super) struct DraftInputs {
    evidence: Vec<OsString>,
    review: Review,
}

pub(super) struct CheckedDraft {
    pub(super) owner: crate::tenant_identity_recovery::TenantRecoveryBundleV2,
    pub(super) plan: RepairPlan,
    pub(super) text: String,
}

impl DraftInputs {
    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn check_state_location(&self, state: &std::path::Path) -> Result<(), &'static str> {
        let resolve = |path: &std::path::Path| {
            std::fs::canonicalize(path).map_err(|_| "cannot resolve private repair paths")
        };
        let state = resolve(state)?;
        let source = resolve(std::path::Path::new(self.evidence.first().ok_or(USAGE)?))?;
        let record = resolve(std::path::Path::new(self.evidence.get(3).ok_or(USAGE)?))?;
        let membership = resolve(&self.review.membership)?;
        let descriptor = resolve(&self.review.descriptor)?;
        let journal = resolve(&self.review.journal)?;
        let freshness = resolve(&self.review.freshness)?;
        // The source is one of the target directories in a dedicated batch.
        // Keep authorization publication outside the entire batch, not merely
        // outside the selected source: another retained replica may be a sibling.
        let batch = source.parent().ok_or("repair source has no batch parent")?;
        for input in [
            batch,
            source.as_path(),
            record.as_path(),
            membership.as_path(),
            descriptor.as_path(),
            journal.as_path(),
            freshness.as_path(),
        ] {
            if input.starts_with(&state) || state.starts_with(input) {
                return Err("device state overlaps repair evidence or journal");
            }
        }
        Ok(())
    }
    pub(super) fn parse(args: &mut impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let evidence: Vec<_> = args.by_ref().take(PLAN_ARGS).collect();
        let review = Review {
            plan: digest(args, "--expect-plan")?,
            membership: field(args, "--membership")?.into(),
            journal: field(args, "--membership-journal")?.into(),
            current_membership: digest(args, "--expect-current-membership")?,
            descriptor: field(args, "--descriptor")?.into(),
            fingerprint: digest(args, "--expect-fingerprint")?,
            freshness: field(args, "--freshness")?.into(),
            checkpoint: digest(args, "--expect-checkpoint-hash")?,
        };
        Ok(Self { evidence, review })
    }
    pub(super) fn check(&self) -> Result<CheckedDraft, &'static str> {
        let plan = load_repair_plan(self.evidence.iter().cloned())?;
        let owner =
            crate::owner_vault::load_descriptor(&self.review.descriptor, &self.review.fingerprint)?;
        let text = self.review.draft(&plan, &owner)?;
        Ok(CheckedDraft { owner, plan, text })
    }
}

pub(super) fn diagnose(
    mut args: impl Iterator<Item = OsString>,
    mut output: impl std::io::Write,
) -> Result<(), &'static str> {
    let inputs = DraftInputs::parse(&mut args)?;
    let mut args = args.peekable();
    let verify = if args.peek().is_some() {
        Some(PathBuf::from(field(&mut args, "--verify")?))
    } else {
        None
    };
    if args.next().is_some() {
        return Err(USAGE);
    }
    let draft = inputs.check()?.text;
    if let Some(path) = verify {
        if read_saved(&path, MAX_DRAFT)? != draft.as_bytes() {
            return Err("saved repair draft differs from verified reconstruction");
        }
        output
            .write_all(b"Verified exact unsigned replica repair draft.\n")
            .map_err(|_| "cannot display verification result")?;
    } else {
        output
            .write_all(draft.as_bytes())
            .map_err(|_| "cannot display repair draft")?;
    }
    Ok(())
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod location_tests {
    use super::*;
    use crate::owner_file_access::init_private_directory;
    use crate::replica_batch::tests::repair_diagnostics::{snapshot, Case};

    #[test]
    fn device_state_must_be_disjoint_from_entire_batch_and_pinned_evidence() {
        let owner = hex::decode(include_str!("../../tests/fixtures/dhti-v2.hex").trim()).unwrap();
        let case = Case::with_owner(2, &owner, None, [1; 32]);
        let root = case.dir.path();
        let inputs = DraftInputs::parse(&mut case.args.iter().cloned()).unwrap();
        inputs.check().unwrap();
        let outside = root.join("independent-device-state");
        init_private_directory(&outside).unwrap();
        let before = snapshot(root);

        assert!(inputs.check_state_location(&outside).is_ok());
        for path in [
            root.to_path_buf(),
            root.join("batch"),
            root.join("batch/replica-01"),
            root.join("batch/replica-02"),
            root.join("membership-log"),
            root.join("freshness"),
        ] {
            assert_eq!(
                inputs.check_state_location(&path),
                Err("device state overlaps repair evidence or journal")
            );
        }
        assert_eq!(snapshot(root), before);
    }
}
