//! CPU TEE admission policy foundation.
//!
//! This module deliberately does not claim to verify hardware attestation yet.
//! Platform discovery and evidence collection must be supplied by a trusted
//! platform-specific provider before a node can satisfy the Required policy.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeePolicy {
    /// Do not request TEE evidence. Suitable for development and broad compatibility.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone)]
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
    fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, String>;
}

/// Placeholder until platform-specific collectors and vendor collateral
/// verification are implemented. It never accepts evidence.
pub struct UnavailableVerifier;

impl AttestationVerifier for UnavailableVerifier {
    fn verify(&self, _evidence: &AttestationEvidence) -> Result<VerifiedAttestation, String> {
        Err("TEE verifier is not configured on this node".to_string())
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
    if policy == TeePolicy::Disabled {
        return Ok(AdmissionDecision::AllowedWithoutAttestation);
    }

    let verification = evidence
        .ok_or_else(|| "No TEE attestation evidence was provided".to_string())
        .and_then(|item| verifier.verify(item));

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
        fn verify(&self, _evidence: &AttestationEvidence) -> Result<VerifiedAttestation, String> {
            Err("test signature verification failed".to_string())
        }
    }

    struct AcceptingVerifier;

    impl AttestationVerifier for AcceptingVerifier {
        fn verify(&self, evidence: &AttestationEvidence) -> Result<VerifiedAttestation, String> {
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
            evaluate_admission(TeePolicy::Required, Some(&evidence), &AcceptingVerifier),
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

        let result = evaluate_admission(
            TeePolicy::Required,
            Some(&evidence),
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
            evaluate_admission(
                TeePolicy::Preferred,
                Some(&evidence),
                &RejectingVerifier,
            ),
            Ok(AdmissionDecision::AllowedWithoutAttestation)
        );
    }

    #[test]
    fn unavailable_verifier_never_accepts_evidence() {
        let evidence = AttestationEvidence {
            platform: TeePlatform::IntelSgx,
            quote: vec![1, 2, 3],
            collateral: vec![4, 5, 6],
        };

        assert_eq!(
            UnavailableVerifier.verify(&evidence),
            Err("TEE verifier is not configured on this node".to_string())
        );
    }
}
