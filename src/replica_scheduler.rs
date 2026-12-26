//! Deterministic policy for safe, single-writer replica role handoffs.
//!
//! This module does not perform database promotion or persist membership. It
//! only produces a plan after checking the safety conditions that an adapter
//! must revalidate and enforce with its own fencing mechanism.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaState {
    Primary,
    Follower,
    WarmStandby,
    CatchingUp,
    Draining,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplicaMember {
    pub peer_id: String,
    pub state: ReplicaState,
    /// Highest log/replication position durably applied by this member.
    pub applied_seq: u64,
    pub admitted: bool,
    pub healthy: bool,
    pub capacity_available: bool,
    pub attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplicaSet {
    /// Monotonically increasing fencing epoch for the single writer.
    pub writer_epoch: u64,
    pub members: Vec<ReplicaMember>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffPolicy {
    pub require_attestation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffRejection {
    EmptyPeerId,
    DuplicatePeerId,
    PrimaryCountInvalid,
    PrimaryNotHealthy,
    CandidateNotFound,
    CandidateIsPrimary,
    CandidateNotEligibleState,
    CandidateNotAdmitted,
    CandidateUnhealthy,
    CandidateCapacityUnavailable,
    AttestationRequired,
    CandidateBehind,
    WriterEpochExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffPlan {
    pub old_primary_peer_id: String,
    pub new_primary_peer_id: String,
    pub expected_writer_epoch: u64,
    pub new_writer_epoch: u64,
    pub required_applied_seq: u64,
    pub require_attestation: bool,
}

impl HandoffPlan {
    /// Check whether the plan still targets the same writer epoch and members.
    /// The database adapter must additionally enforce the new epoch as a
    /// fencing token before accepting writes from the promoted writer.
    pub fn is_current_for(&self, set: &ReplicaSet) -> bool {
        if set.writer_epoch != self.expected_writer_epoch {
            return false;
        }

        let mut primaries = set
            .members
            .iter()
            .filter(|m| m.state == ReplicaState::Primary);
        let Some(primary) = primaries.next() else {
            return false;
        };
        if primaries.next().is_some()
            || primary.peer_id != self.old_primary_peer_id
            || !primary.healthy
        {
            return false;
        }

        set.members.iter().any(|member| {
            member.peer_id == self.new_primary_peer_id
                && matches!(
                    member.state,
                    ReplicaState::Follower | ReplicaState::WarmStandby
                )
                && member.applied_seq >= self.required_applied_seq
                && member.admitted
                && member.healthy
                && member.capacity_available
                && (!self.require_attestation || member.attested)
        })
    }
}

/// Produce a safe planned handoff without mutating membership or promoting a
/// database. Callers must persist the epoch transition and fence the old writer
/// atomically in the storage/consensus adapter before enabling new writes.
pub fn plan_handoff(
    set: &ReplicaSet,
    candidate_peer_id: &str,
    policy: HandoffPolicy,
) -> Result<HandoffPlan, HandoffRejection> {
    let mut seen = HashSet::with_capacity(set.members.len());
    for member in &set.members {
        if member.peer_id.trim().is_empty() {
            return Err(HandoffRejection::EmptyPeerId);
        }
        if !seen.insert(member.peer_id.as_str()) {
            return Err(HandoffRejection::DuplicatePeerId);
        }
    }

    let mut primaries = set
        .members
        .iter()
        .filter(|m| m.state == ReplicaState::Primary);
    let primary = primaries
        .next()
        .ok_or(HandoffRejection::PrimaryCountInvalid)?;
    if primaries.next().is_some() {
        return Err(HandoffRejection::PrimaryCountInvalid);
    }
    if !primary.healthy {
        return Err(HandoffRejection::PrimaryNotHealthy);
    }

    let candidate = set
        .members
        .iter()
        .find(|member| member.peer_id == candidate_peer_id)
        .ok_or(HandoffRejection::CandidateNotFound)?;

    if candidate.peer_id == primary.peer_id {
        return Err(HandoffRejection::CandidateIsPrimary);
    }
    if !matches!(
        candidate.state,
        ReplicaState::Follower | ReplicaState::WarmStandby
    ) {
        return Err(HandoffRejection::CandidateNotEligibleState);
    }
    if !candidate.admitted {
        return Err(HandoffRejection::CandidateNotAdmitted);
    }
    if !candidate.healthy {
        return Err(HandoffRejection::CandidateUnhealthy);
    }
    if !candidate.capacity_available {
        return Err(HandoffRejection::CandidateCapacityUnavailable);
    }
    if policy.require_attestation && !candidate.attested {
        return Err(HandoffRejection::AttestationRequired);
    }
    if candidate.applied_seq < primary.applied_seq {
        return Err(HandoffRejection::CandidateBehind);
    }

    let new_writer_epoch = set
        .writer_epoch
        .checked_add(1)
        .ok_or(HandoffRejection::WriterEpochExhausted)?;

    Ok(HandoffPlan {
        old_primary_peer_id: primary.peer_id.clone(),
        new_primary_peer_id: candidate.peer_id.clone(),
        expected_writer_epoch: set.writer_epoch,
        new_writer_epoch,
        required_applied_seq: primary.applied_seq,
        require_attestation: policy.require_attestation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(peer_id: &str, state: ReplicaState, applied_seq: u64) -> ReplicaMember {
        ReplicaMember {
            peer_id: peer_id.to_string(),
            state,
            applied_seq,
            admitted: true,
            healthy: true,
            capacity_available: true,
            attested: true,
        }
    }

    fn set() -> ReplicaSet {
        ReplicaSet {
            writer_epoch: 7,
            members: vec![
                member("host-a", ReplicaState::Primary, 120),
                member("host-b", ReplicaState::Follower, 120),
                member("host-c", ReplicaState::WarmStandby, 118),
            ],
        }
    }

    fn policy() -> HandoffPolicy {
        HandoffPolicy {
            require_attestation: true,
        }
    }

    #[test]
    fn plans_handoff_to_caught_up_follower_and_increments_epoch() {
        let plan = plan_handoff(&set(), "host-b", policy()).unwrap();
        assert_eq!(plan.old_primary_peer_id, "host-a");
        assert_eq!(plan.new_primary_peer_id, "host-b");
        assert_eq!(plan.expected_writer_epoch, 7);
        assert_eq!(plan.new_writer_epoch, 8);
        assert_eq!(plan.required_applied_seq, 120);
    }

    #[test]
    fn rejects_replica_behind_primary() {
        assert_eq!(
            plan_handoff(&set(), "host-c", policy()).unwrap_err(),
            HandoffRejection::CandidateBehind
        );
    }

    #[test]
    fn rejects_unadmitted_candidate() {
        let mut replica_set = set();
        replica_set.members[1].admitted = false;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::CandidateNotAdmitted
        );
    }

    #[test]
    fn rejects_unhealthy_or_capacity_constrained_candidate() {
        let mut replica_set = set();
        replica_set.members[1].healthy = false;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::CandidateUnhealthy
        );

        replica_set.members[1].healthy = true;
        replica_set.members[1].capacity_available = false;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::CandidateCapacityUnavailable
        );
    }

    #[test]
    fn enforces_attestation_only_when_policy_requires_it() {
        let mut replica_set = set();
        replica_set.members[1].attested = false;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::AttestationRequired
        );
        assert!(plan_handoff(
            &replica_set,
            "host-b",
            HandoffPolicy {
                require_attestation: false
            }
        )
        .is_ok());
    }

    #[test]
    fn rejects_multiple_primaries_and_duplicate_members() {
        let mut replica_set = set();
        replica_set.members[1].state = ReplicaState::Primary;
        assert_eq!(
            plan_handoff(&replica_set, "host-c", policy()).unwrap_err(),
            HandoffRejection::PrimaryCountInvalid
        );

        let mut replica_set = set();
        replica_set.members[2].peer_id = "host-b".to_string();
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::DuplicatePeerId
        );
    }

    #[test]
    fn plan_becomes_stale_after_epoch_or_membership_change() {
        let replica_set = set();
        let plan = plan_handoff(&replica_set, "host-b", policy()).unwrap();
        assert!(plan.is_current_for(&replica_set));

        let mut changed = replica_set.clone();
        changed.writer_epoch += 1;
        assert!(!plan.is_current_for(&changed));

        let mut changed = replica_set;
        changed.members[1].state = ReplicaState::CatchingUp;
        assert!(!plan.is_current_for(&changed));

        let mut changed = set();
        let plan = plan_handoff(&changed, "host-b", policy()).unwrap();
        changed.members[1].attested = false;
        assert!(!plan.is_current_for(&changed));
    }

    #[test]
    fn rejects_epoch_overflow() {
        let mut replica_set = set();
        replica_set.writer_epoch = u64::MAX;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::WriterEpochExhausted
        );
    }

    #[test]
    fn rejects_missing_or_ineligible_candidate() {
        let replica_set = set();
        assert_eq!(
            plan_handoff(&replica_set, "unknown", policy()).unwrap_err(),
            HandoffRejection::CandidateNotFound
        );

        let mut replica_set = set();
        replica_set.members[1].state = ReplicaState::CatchingUp;
        assert_eq!(
            plan_handoff(&replica_set, "host-b", policy()).unwrap_err(),
            HandoffRejection::CandidateNotEligibleState
        );
    }
}
