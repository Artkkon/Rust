//! CPU TEE admission policy foundation.
//!
//! This module deliberately does not claim to verify hardware attestation yet.
//! Platform discovery and evidence collection must be supplied by a trusted
//! platform-specific provider before a node can satisfy the Required policy.

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeePolicy {
    /// Do not require TEE for standard workloads, but verify evidence when supplied so tenants can request it per workload.
    Disabled,
    /// Prefer attested nodes, but allow nodes when no supported verifier is available.
    Preferred,
    /// Require a successful hardware-backed attestation before hosting workloads.
    Required,
}

impl TeePolicy {
    pub fn from_env() -> Self {
        match std::env::var("DECENTRALHOST_TEE_POLICY")
            .unwrap_or_else(|_| "preferred".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "disabled" | "off" | "0" => Self::Disabled,
            "required" | "strict" | "1" => Self::Required,
            _ => Self::Preferred,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TeePlatform {
    IntelSgx,
    IntelTdx,
    AmdSevSnp,
    ArmRealm,
    Unknown,
}

impl fmt::Display for TeePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::IntelSgx => "Intel SGX",
            Self::IntelTdx => "Intel TDX",
            Self::AmdSevSnp => "AMD SEV-SNP",
            Self::ArmRealm => "Arm CCA Realm",
            Self::Unknown => "unknown",
        };
        f.write_str(name)
    }
}

/// Opaque evidence returned by a platform-specific collector.
/// The bytes must be treated as untrusted until verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationEvidence {
    pub platform: TeePlatform,
    pub quote: Vec<u8>,
    pub collateral: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub platform: TeePlatform,
    pub measurement: String,
    pub verifier: String,
}

/// Implementations must validate signatures, certificate chains, revocation,
/// TCB status, report data binding, and the expected workload measurement.
pub trait AttestationVerifier: Send + Sync {
    fn verify(
        &self,
        evidence: &AttestationEvidence,
        binding: &AttestationBinding,
    ) -> Result<VerifiedAttestation, String>;
}

/// Placeholder until platform-specific collectors and vendor collateral
/// verification are implemented. It never accepts evidence.
pub struct UnavailableVerifier;

impl AttestationVerifier for UnavailableVerifier {
    fn verify(
        &self,
        _evidence: &AttestationEvidence,
        _binding: &AttestationBinding,
    ) -> Result<VerifiedAttestation, String> {
        Err("TEE verifier is not configured on this node".to_string())
    }
}

/// Public challenge sent to a candidate host. The nonce must be included in
/// the platform quote's report data by a real platform-specific collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationChallenge {
    pub nonce: [u8; 32],
    pub peer_id: String,
    pub expires_at_unix_secs: u64,
}

/// Values that a hardware verifier must confirm are cryptographically bound
/// to the attestation report. A verifier must not merely compare caller input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBinding {
    pub nonce: [u8; 32],
    pub peer_id: String,
}

struct PendingChallenge {
    peer_id: String,
    expires_at: SystemTime,
}

/// In-memory, single-use challenge registry. A production deployment must
/// keep this registry alive for the full handshake and apply resource limits.
pub struct AttestationChallengeStore {
    max_pending: usize,
    pending: Mutex<HashMap<[u8; 32], PendingChallenge>>,
}

impl Default for AttestationChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AttestationChallengeStore {
    pub fn new() -> Self {
        Self::with_capacity(1024)
    }

    pub fn with_capacity(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(
        &self,
        peer_id: impl Into<String>,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<AttestationChallenge, String> {
        if ttl.is_zero() {
            return Err("Attestation challenge TTL must be greater than zero".to_string());
        }
        let peer_id = peer_id.into();
        if peer_id.trim().is_empty() {
            return Err("Attestation challenge requires a peer identity".to_string());
        }
        let expires_at = now
            .checked_add(ttl)
            .ok_or_else(|| "Attestation challenge expiry is out of range".to_string())?;
        let expires_at_unix_secs = expires_at
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Attestation challenge time predates Unix epoch".to_string())?
            .as_secs();

        let mut registry = self
            .pending
            .lock()
            .map_err(|_| "Attestation challenge registry is poisoned".to_string())?;
        registry.retain(|_, challenge| challenge.expires_at > now);
        if registry.len() >= self.max_pending {
            return Err("Attestation challenge capacity reached".to_string());
        }
        let nonce = loop {
            let mut candidate = [0u8; 32];
            OsRng.fill_bytes(&mut candidate);
            if !registry.contains_key(&candidate) {
                break candidate;
            }
        };
        registry.insert(
            nonce,
            PendingChallenge {
                peer_id: peer_id.clone(),
                expires_at,
            },
        );

        Ok(AttestationChallenge {
            nonce,
            peer_id,
            expires_at_unix_secs,
        })
    }

    /// Validate and consume a challenge exactly once.
    pub fn consume(
        &self,
        challenge: &AttestationChallenge,
        responder_peer_id: &str,
        now: SystemTime,
    ) -> Result<AttestationBinding, String> {
        if responder_peer_id != challenge.peer_id {
            return Err("Attestation response came from an unexpected peer".to_string());
        }

        let mut registry = self
            .pending
            .lock()
            .map_err(|_| "Attestation challenge registry is poisoned".to_string())?;
        let entry = registry
            .get(&challenge.nonce)
            .ok_or_else(|| "Attestation challenge is unknown or already consumed".to_string())?;

        if entry.peer_id != challenge.peer_id {
            return Err("Attestation challenge peer identity mismatch".to_string());
        }
        if entry.expires_at <= now {
            registry.remove(&challenge.nonce);
            return Err("Attestation challenge has expired".to_string());
        }

        registry.remove(&challenge.nonce);
        Ok(AttestationBinding {
            nonce: challenge.nonce,
            peer_id: challenge.peer_id.clone(),
        })
    }

    /// Consumes a valid challenge before calling the verifier, preventing
    /// concurrent or subsequent replay attempts even if verification fails.
    pub fn verify_response(
        &self,
        challenge: &AttestationChallenge,
        responder_peer_id: &str,
        evidence: &AttestationEvidence,
        verifier: &dyn AttestationVerifier,
        now: SystemTime,
    ) -> Result<VerifiedAttestation, String> {
        let binding = self.consume(challenge, responder_peer_id, now)?;

        verifier.verify(
            evidence,
            &AttestationBinding {
                nonce: binding.nonce,
                peer_id: binding.peer_id,
            },
        )
    }

    pub fn pending_count(&self) -> Result<usize, String> {
        self.pending
            .lock()
            .map(|registry| registry.len())
            .map_err(|_| "Attestation challenge registry is poisoned".to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDecision {
    AllowedWithoutAttestation,
    AllowedWithAttestation(VerifiedAttestation),
}

pub fn evaluate_admission(
    policy: TeePolicy,
    evidence: Option<&AttestationEvidence>,
    verifier: &dyn AttestationVerifier,
) -> Result<AdmissionDecision, String> {
    evaluate_admission_with_binding(policy, evidence, None, verifier)
}

/// Evaluate evidence only when it is tied to a live, peer-bound challenge.
/// The compatibility wrapper above intentionally cannot verify supplied
/// evidence because it has no trustworthy nonce or peer identity.
pub fn evaluate_admission_with_binding(
    policy: TeePolicy,
    evidence: Option<&AttestationEvidence>,
    binding: Option<&AttestationBinding>,
    verifier: &dyn AttestationVerifier,
) -> Result<AdmissionDecision, String> {
    if policy == TeePolicy::Disabled {
        if let (Some(item), Some(binding)) = (evidence, binding) {
            if let Ok(attestation) = verifier.verify(item, binding) {
                return Ok(AdmissionDecision::AllowedWithAttestation(attestation));
            }
        }
        return Ok(AdmissionDecision::AllowedWithoutAttestation);
    }

    let verification = match (evidence, binding) {
        (Some(item), Some(binding)) => verifier.verify(item, binding),
        (Some(_), None) => Err("TEE evidence requires a live challenge binding".to_string()),
        (None, _) => Err("No TEE attestation evidence was provided".to_string()),
    };

    match verification {
        Ok(attestation) => Ok(AdmissionDecision::AllowedWithAttestation(attestation)),
        Err(reason) if policy == TeePolicy::Preferred => {
            eprintln!("[TEE] Preferred policy: continuing without verified TEE ({reason})");
            Ok(AdmissionDecision::AllowedWithoutAttestation)
        }
        Err(reason) => Err(format!(
            "TEE attestation is required but could not be verified: {reason}"
        )),
    }
}

/// Combine the host operator's minimum policy with the tenant's request.
/// A tenant's Confidential requirement always wins over a weaker host setting.
pub fn policy_for_workload(
    host_policy: TeePolicy,
    requires_hardware_attestation: bool,
) -> TeePolicy {
    if requires_hardware_attestation {
        TeePolicy::Required
    } else {
        host_policy
    }
}

/// Apply the effective policy for one workload. The verifier remains fail-closed
/// until a real local quote collector and verifier are integrated.
pub fn check_node_admission_for_workload(
    requires_hardware_attestation: bool,
) -> Result<AdmissionDecision, String> {
    let policy = policy_for_workload(TeePolicy::from_env(), requires_hardware_attestation);
    evaluate_admission(policy, None, &UnavailableVerifier)
}

/// Apply the configured policy using the currently available verifier.
/// Until a platform provider is installed, Required intentionally fails closed.
pub fn check_node_admission() -> Result<AdmissionDecision, String> {
    evaluate_admission(TeePolicy::from_env(), None, &UnavailableVerifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RejectingVerifier;

    impl AttestationVerifier for RejectingVerifier {
        fn verify(
            &self,
            _evidence: &AttestationEvidence,
            _binding: &AttestationBinding,
        ) -> Result<VerifiedAttestation, String> {
            Err("test signature verification failed".to_string())
        }
    }

    struct AcceptingVerifier;

    impl AttestationVerifier for AcceptingVerifier {
        fn verify(
            &self,
            evidence: &AttestationEvidence,
            _binding: &AttestationBinding,
        ) -> Result<VerifiedAttestation, String> {
            Ok(VerifiedAttestation {
                platform: evidence.platform,
                measurement: "test-measurement".to_string(),
                verifier: "test-verifier".to_string(),
            })
        }
    }

    #[test]
    fn disabled_policy_does_not_require_evidence() {
        assert_eq!(
            evaluate_admission(TeePolicy::Disabled, None, &UnavailableVerifier),
            Ok(AdmissionDecision::AllowedWithoutAttestation)
        );
    }

    #[test]
    fn disabled_policy_still_records_valid_attestation_when_available() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelTdx,
            quote: vec![1],
            collateral: vec![2],
        };
        let binding = AttestationBinding {
            nonce: [8; 32],
            peer_id: "peer-a".to_string(),
        };

        assert!(matches!(
            evaluate_admission_with_binding(
                TeePolicy::Disabled,
                Some(&evidence),
                Some(&binding),
                &AcceptingVerifier,
            ),
            Ok(AdmissionDecision::AllowedWithAttestation(_))
        ));
    }

    #[test]
    fn preferred_policy_allows_missing_evidence() {
        assert_eq!(
            evaluate_admission(TeePolicy::Preferred, None, &UnavailableVerifier),
            Ok(AdmissionDecision::AllowedWithoutAttestation)
        );
    }

    #[test]
    fn required_policy_rejects_missing_evidence() {
        assert!(evaluate_admission(TeePolicy::Required, None, &UnavailableVerifier).is_err());
    }

    #[test]
    fn valid_evidence_is_accepted() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelTdx,
            quote: vec![1, 2, 3],
            collateral: vec![4, 5, 6],
        };
        assert!(matches!(
            evaluate_admission_with_binding(
                TeePolicy::Required,
                Some(&evidence),
                Some(&AttestationBinding {
                    nonce: [7; 32],
                    peer_id: "peer-a".to_string(),
                }),
                &AcceptingVerifier,
            ),
            Ok(AdmissionDecision::AllowedWithAttestation(_))
        ));
    }

    #[test]
    fn required_policy_rejects_unverifiable_evidence() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::AmdSevSnp,
            quote: vec![1, 2, 3],
            collateral: vec![4, 5, 6],
        };

        let result = evaluate_admission_with_binding(
            TeePolicy::Required,
            Some(&evidence),
            Some(&AttestationBinding {
                nonce: [7; 32],
                peer_id: "peer-a".to_string(),
            }),
            &RejectingVerifier,
        );

        assert_eq!(
            result,
            Err("TEE attestation is required but could not be verified: test signature verification failed".to_string())
        );
    }

    #[test]
    fn preferred_policy_falls_back_when_evidence_is_unverifiable() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::ArmRealm,
            quote: vec![1, 2, 3],
            collateral: vec![4, 5, 6],
        };

        assert_eq!(
            evaluate_admission_with_binding(
                TeePolicy::Preferred,
                Some(&evidence),
                Some(&AttestationBinding {
                    nonce: [7; 32],
                    peer_id: "peer-a".to_string(),
                }),
                &RejectingVerifier,
            ),
            Ok(AdmissionDecision::AllowedWithoutAttestation)
        );
    }

    #[test]
    fn challenge_uses_unique_random_nonces_and_is_peer_bound() {
        let store = AttestationChallengeStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let first = store.issue("peer-a", Duration::from_secs(30), now).unwrap();
        let second = store.issue("peer-a", Duration::from_secs(30), now).unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_eq!(first.peer_id, "peer-a");
        assert_eq!(first.expires_at_unix_secs, 1_800_000_030);
        assert_eq!(store.pending_count().unwrap(), 2);
    }

    #[test]
    fn challenge_rejects_wrong_peer_without_consuming_it() {
        let store = AttestationChallengeStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let challenge = store.issue("peer-a", Duration::from_secs(30), now).unwrap();
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelTdx,
            quote: vec![1],
            collateral: vec![2],
        };
        assert_eq!(
            store.verify_response(&challenge, "peer-b", &evidence, &AcceptingVerifier, now),
            Err("Attestation response came from an unexpected peer".to_string())
        );
        assert_eq!(store.pending_count().unwrap(), 1);
    }

    #[test]
    fn challenge_rejects_expired_response() {
        let store = AttestationChallengeStore::new();
        let issued = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let challenge = store
            .issue("peer-a", Duration::from_secs(5), issued)
            .unwrap();
        let evidence = AttestationEvidence {
            platform: TeePlatform::AmdSevSnp,
            quote: vec![1],
            collateral: vec![2],
        };
        assert_eq!(
            store.verify_response(
                &challenge,
                "peer-a",
                &evidence,
                &AcceptingVerifier,
                issued + Duration::from_secs(5),
            ),
            Err("Attestation challenge has expired".to_string())
        );
        assert_eq!(store.pending_count().unwrap(), 0);
    }

    #[test]
    fn challenge_is_single_use_even_after_successful_verification() {
        let store = AttestationChallengeStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let challenge = store.issue("peer-a", Duration::from_secs(30), now).unwrap();
        let evidence = AttestationEvidence {
            platform: TeePlatform::ArmRealm,
            quote: vec![1],
            collateral: vec![2],
        };
        assert!(store
            .verify_response(&challenge, "peer-a", &evidence, &AcceptingVerifier, now)
            .is_ok());
        assert_eq!(
            store.verify_response(&challenge, "peer-a", &evidence, &AcceptingVerifier, now),
            Err("Attestation challenge is unknown or already consumed".to_string())
        );
    }

    #[test]
    fn challenge_is_consumed_when_verification_fails() {
        let store = AttestationChallengeStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let challenge = store.issue("peer-a", Duration::from_secs(30), now).unwrap();
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelSgx,
            quote: vec![1],
            collateral: vec![2],
        };
        assert!(store
            .verify_response(&challenge, "peer-a", &evidence, &UnavailableVerifier, now)
            .is_err());
        assert_eq!(store.pending_count().unwrap(), 0);
    }

    #[test]
    fn challenge_store_enforces_capacity_and_prunes_expired_entries() {
        let store = AttestationChallengeStore::with_capacity(1);
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let first = store.issue("peer-a", Duration::from_secs(1), now).unwrap();
        assert!(store.issue("peer-b", Duration::from_secs(1), now).is_err());
        let next = store
            .issue(
                "peer-b",
                Duration::from_secs(10),
                now + Duration::from_secs(1),
            )
            .unwrap();
        assert_ne!(first.nonce, next.nonce);
        assert_eq!(store.pending_count().unwrap(), 1);
    }

    #[test]
    fn challenge_rejects_zero_ttl_and_empty_peer() {
        let store = AttestationChallengeStore::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(store.issue("peer-a", Duration::ZERO, now).is_err());
        assert!(store.issue(" ", Duration::from_secs(1), now).is_err());
    }

    #[test]
    fn unavailable_verifier_never_accepts_evidence() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelSgx,
            quote: vec![1, 2, 3],
            collateral: vec![4, 5, 6],
        };

        assert_eq!(
            UnavailableVerifier.verify(
                &evidence,
                &AttestationBinding {
                    nonce: [0; 32],
                    peer_id: "peer-a".to_string(),
                },
            ),
            Err("TEE verifier is not configured on this node".to_string())
        );
    }
}

#[cfg(test)]
mod workload_policy_tests {
    use super::*;

    #[test]
    fn confidential_tenant_requirement_overrides_disabled_host_policy() {
        assert_eq!(
            policy_for_workload(TeePolicy::Disabled, true),
            TeePolicy::Required
        );
    }

    #[test]
    fn confidential_tenant_requirement_overrides_preferred_host_policy() {
        assert_eq!(
            policy_for_workload(TeePolicy::Preferred, true),
            TeePolicy::Required
        );
    }

    #[test]
    fn host_can_enforce_stricter_policy_for_standard_workloads() {
        assert_eq!(
            policy_for_workload(TeePolicy::Required, false),
            TeePolicy::Required
        );
    }

    #[test]
    fn standard_workload_keeps_host_policy_when_host_does_not_require_tee() {
        assert_eq!(
            policy_for_workload(TeePolicy::Disabled, false),
            TeePolicy::Disabled
        );
        assert_eq!(
            policy_for_workload(TeePolicy::Preferred, false),
            TeePolicy::Preferred
        );
    }
}
