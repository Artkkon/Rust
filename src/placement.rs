use crate::economy::{HostOffer, ProtocolEconomicPolicy};
use crate::workload::PrivacyProfile;
use serde::{Deserialize, Serialize};

/// Short-lived, self-reported capacity snapshot. It is not an attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCapacitySnapshot {
    pub reported_at_unix: u64,
    pub cpu_cores: usize,
    pub available_ram_mb: u64,
    pub available_disk_mb: u64,
    pub available_vram_mb: Option<u64>,
}

impl HostCapacitySnapshot {
    pub const MAX_AGE_SECS: u64 = 90;

    pub fn validate_at(&self, now_unix: u64) -> Result<(), &'static str> {
        if self.reported_at_unix > now_unix.saturating_add(60) {
            return Err("capacity_timestamp_in_future");
        }
        if now_unix.saturating_sub(self.reported_at_unix) > Self::MAX_AGE_SECS {
            return Err("capacity_snapshot_stale");
        }
        if self.cpu_cores == 0
            || self.cpu_cores > 512
            || self.available_ram_mb > 16 * 1024 * 1024
            || self.available_disk_mb > 1024 * 1024 * 1024
            || self
                .available_vram_mb
                .is_some_and(|value| value > 4 * 1024 * 1024)
        {
            return Err("capacity_value_out_of_range");
        }
        Ok(())
    }

    pub fn is_fresh_at(&self, now_unix: u64) -> bool {
        self.validate_at(now_unix).is_ok()
    }
}

#[derive(Debug, Clone)]
pub struct PlacementRequest {
    pub privacy_profile: PrivacyProfile,
    pub allow_unattested_fallback: bool,
    pub required_ram_mb: u32,
    pub required_vram_mb: u32,
    pub payload_bytes: usize,
    pub max_total_cost: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PlacementCandidate {
    pub peer_id: String,
    pub offer: HostOffer,
    pub capacity: HostCapacitySnapshot,
    pub admitted: bool,
    pub attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementRejection {
    InvalidPeerId,
    NotAdmitted,
    AttestationRequired,
    OfferUnavailable,
    CapacityStale,
    InsufficientRam,
    InsufficientDisk,
    InsufficientVram,
    BudgetExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementDecision {
    pub peer_id: String,
    pub estimated_total_cost: u64,
    pub host_offer_version: u64,
    pub attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementEvaluation {
    pub decision: Option<PlacementDecision>,
    pub rejected: Vec<(String, PlacementRejection)>,
}

pub fn select_host(
    request: &PlacementRequest,
    candidates: impl IntoIterator<Item = PlacementCandidate>,
    protocol_policy: &ProtocolEconomicPolicy,
    now_unix: u64,
) -> PlacementEvaluation {
    let mut eligible = Vec::new();
    let mut rejected = Vec::new();

    for candidate in candidates {
        let reason = if candidate.peer_id.is_empty() || candidate.peer_id.len() > 128 {
            Some(PlacementRejection::InvalidPeerId)
        } else if !candidate.admitted {
            Some(PlacementRejection::NotAdmitted)
        } else if request.privacy_profile.requires_hardware_attestation() && !candidate.attested {
            Some(PlacementRejection::AttestationRequired)
        } else if request.privacy_profile.prefers_hardware_attestation()
            && !candidate.attested
            && !request.allow_unattested_fallback
        {
            Some(PlacementRejection::AttestationRequired)
        } else if candidate.offer.validate_at(now_unix).is_err() {
            Some(PlacementRejection::OfferUnavailable)
        } else if !candidate.capacity.is_fresh_at(now_unix) {
            Some(PlacementRejection::CapacityStale)
        } else if candidate.capacity.available_ram_mb.saturating_sub(256)
            < request.required_ram_mb as u64
        {
            Some(PlacementRejection::InsufficientRam)
        } else if candidate.capacity.available_disk_mb
            < ((request.payload_bytes as u64) / (1024 * 1024)).max(1)
        {
            Some(PlacementRejection::InsufficientDisk)
        } else if request.required_vram_mb > 0
            && candidate
                .capacity
                .available_vram_mb
                .unwrap_or(0)
                .saturating_sub(512)
                < request.required_vram_mb as u64
        {
            Some(PlacementRejection::InsufficientVram)
        } else {
            None
        };

        if let Some(reason) = reason {
            rejected.push((candidate.peer_id, reason));
            continue;
        }

        let cost = candidate
            .offer
            .calculate_split(
                protocol_policy,
                "STORE",
                request.payload_bytes,
                request.required_ram_mb,
                request.required_vram_mb,
            )
            .total_cost;

        if request.max_total_cost.is_some_and(|limit| cost > limit) {
            rejected.push((candidate.peer_id, PlacementRejection::BudgetExceeded));
            continue;
        }

        eligible.push(PlacementDecision {
            peer_id: candidate.peer_id,
            estimated_total_cost: cost,
            host_offer_version: candidate.offer.offer_version,
            attested: candidate.attested,
        });
    }

    eligible.sort_by(|left, right| {
        let left_attestation_penalty =
            u8::from(request.privacy_profile.prefers_hardware_attestation() && !left.attested);
        let right_attestation_penalty =
            u8::from(request.privacy_profile.prefers_hardware_attestation() && !right.attested);
        left_attestation_penalty
            .cmp(&right_attestation_penalty)
            .then_with(|| left.estimated_total_cost.cmp(&right.estimated_total_cost))
            .then_with(|| left.peer_id.cmp(&right.peer_id))
    });

    PlacementEvaluation {
        decision: eligible.into_iter().next(),
        rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::PrivacyProfile;

    fn candidate(peer: &str, price: u64, attested: bool) -> PlacementCandidate {
        let now = 10_000;
        let mut offer = HostOffer::new_default(now);
        offer.price_per_mb_storage = price;
        PlacementCandidate {
            peer_id: peer.to_string(),
            offer,
            capacity: HostCapacitySnapshot {
                reported_at_unix: now,
                cpu_cores: 8,
                available_ram_mb: 8 * 1024,
                available_disk_mb: 100 * 1024,
                available_vram_mb: Some(8 * 1024),
            },
            admitted: true,
            attested,
        }
    }

    fn request(profile: PrivacyProfile) -> PlacementRequest {
        PlacementRequest {
            privacy_profile: profile,
            allow_unattested_fallback: false,
            required_ram_mb: 512,
            required_vram_mb: 0,
            payload_bytes: 1024,
            max_total_cost: None,
        }
    }

    #[test]
    fn selects_lowest_cost_eligible_host_for_standard_profile() {
        let result = select_host(
            &request(PrivacyProfile::Standard),
            vec![
                candidate("peer-expensive", 50, false),
                candidate("peer-cheap", 5, false),
            ],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision.unwrap().peer_id, "peer-cheap");
    }

    #[test]
    fn preferred_profile_prioritizes_attested_host_before_price() {
        let result = select_host(
            &request(PrivacyProfile::Preferred),
            vec![
                candidate("peer-cheap", 1, false),
                candidate("peer-attested", 100, true),
            ],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision.unwrap().peer_id, "peer-attested");
    }

    #[test]
    fn preferred_profile_requires_explicit_unattested_fallback() {
        let mut req = request(PrivacyProfile::Preferred);
        let result = select_host(
            &req,
            vec![candidate("peer-standard", 1, false)],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        req.allow_unattested_fallback = true;
        let result = select_host(
            &req,
            vec![candidate("peer-standard", 1, false)],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision.unwrap().peer_id, "peer-standard");
    }

    #[test]
    fn confidential_profile_never_downgrades() {
        let result = select_host(
            &request(PrivacyProfile::Confidential),
            vec![candidate("peer-standard", 1, false)],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert_eq!(
            result.rejected[0].1,
            PlacementRejection::AttestationRequired
        );
    }

    #[test]
    fn rejects_stale_capacity_and_insufficient_resources() {
        let mut stale = candidate("stale", 1, false);
        stale.capacity.reported_at_unix = 1;
        let mut low_ram = candidate("low-ram", 1, false);
        low_ram.capacity.available_ram_mb = 512;
        let result = select_host(
            &request(PrivacyProfile::Standard),
            vec![stale, low_ram],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert!(result
            .rejected
            .contains(&("stale".into(), PlacementRejection::CapacityStale)));
        assert!(result
            .rejected
            .contains(&("low-ram".into(), PlacementRejection::InsufficientRam)));
    }

    #[test]
    fn rejects_candidates_that_have_not_passed_admission() {
        let mut unadmitted = candidate("unadmitted", 1, false);
        unadmitted.admitted = false;
        let result = select_host(
            &request(PrivacyProfile::Standard),
            vec![unadmitted],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert_eq!(result.rejected[0].1, PlacementRejection::NotAdmitted);
    }

    #[test]
    fn rejects_insufficient_disk_and_vram() {
        let mut low_disk = candidate("low-disk", 1, false);
        low_disk.capacity.available_disk_mb = 0;
        let mut low_vram = candidate("low-vram", 1, false);
        low_vram.capacity.available_vram_mb = Some(1_535);
        let mut req = request(PrivacyProfile::Standard);
        req.required_vram_mb = 1_024;
        let result = select_host(
            &req,
            vec![low_disk, low_vram],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert!(result
            .rejected
            .contains(&("low-disk".into(), PlacementRejection::InsufficientDisk)));
        assert!(result
            .rejected
            .contains(&("low-vram".into(), PlacementRejection::InsufficientVram)));
    }

    #[test]
    fn uses_peer_id_as_stable_tie_breaker() {
        let result = select_host(
            &request(PrivacyProfile::Standard),
            vec![
                candidate("peer-z", 10, false),
                candidate("peer-a", 10, false),
            ],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision.unwrap().peer_id, "peer-a");
    }

    #[test]
    fn rejects_expired_host_offer() {
        let mut expired = candidate("expired", 1, false);
        expired.offer.expires_at_unix = 10_000;
        let result = select_host(
            &request(PrivacyProfile::Standard),
            vec![expired],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert_eq!(result.rejected[0].1, PlacementRejection::OfferUnavailable);
    }

    #[test]
    fn enforces_budget_limit() {
        let mut req = request(PrivacyProfile::Standard);
        req.max_total_cost = Some(1);
        let result = select_host(
            &req,
            vec![candidate("over-budget", 100, false)],
            &ProtocolEconomicPolicy::default(),
            10_001,
        );
        assert_eq!(result.decision, None);
        assert_eq!(result.rejected[0].1, PlacementRejection::BudgetExceeded);
    }
}
