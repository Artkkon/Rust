//! Offline proof for an independently pinned inline Ed25519 PeerId.
//! No lookup, key enrollment or access to the node's private identity.
use crate::local_consent::{challenge::Challenge, fixed};
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::{identity::PublicKey, PeerId};
use serde_json::Value;

pub(super) fn message(c: &Challenge) -> Result<Vec<u8>, &'static str> {
    let mut bytes = b"DecentralHost/LocalReview/receiver-challenge/v1\0".to_vec();
    bytes.extend(fixed::<32>(&c.nonce)?);
    bytes.extend(c.issued_at_unix.to_be_bytes());
    bytes.extend(c.expires_at_unix.to_be_bytes());
    // The verified terms digest includes the canonical target_peer_id.
    bytes.extend(fixed::<32>(&c.terms_sha256)?);
    Ok(bytes)
}

pub(super) fn verify(report: &Value, pin: &str, proof: &str, at: u64) -> Result<(), &'static str> {
    if pin.len() > 128 || report["target_peer_id"] != pin {
        return Err("receiver differs from independent peer pin");
    }
    let peer = pin.parse::<PeerId>().map_err(|_| "invalid pinned peer")?;
    let public = PublicKey::try_decode_protobuf(peer.as_ref().digest())
        .map_err(|_| "expected inline receiver key")?;
    if public.to_peer_id() != peer || peer.to_string() != pin {
        return Err("noncanonical receiver identity");
    }
    let raw = public
        .try_into_ed25519()
        .map_err(|_| "expected Ed25519 receiver")?
        .to_bytes();
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| "invalid receiver key")?;
    if key.is_weak() {
        return Err("weak receiver key");
    }
    let c: Challenge = serde_json::from_value(report["receiver_challenge"].clone())
        .map_err(|_| "receiver challenge required")?;
    c.validate(report, at)?;
    let signature = Signature::from_bytes(&fixed(proof)?);
    key.verify_strict(&message(&c)?, &signature)
        .map_err(|_| "invalid receiver proof")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_consent::challenge::terms;
    use libp2p::identity::Keypair;
    use serde_json::json;

    #[test]
    fn only_pinned_signer_and_current_challenge_are_accepted() {
        let host = Keypair::generate_ed25519();
        let other = Keypair::generate_ed25519();
        let pin = host.public().to_peer_id().to_string();
        let stranger = other.public().to_peer_id().to_string();
        let mut v = json!({"target_peer_id":pin,"reviewed_at_unix":101,"expires_at_unix":300,"total":"772"});
        let c = Challenge {
            nonce: "ab".repeat(32),
            issued_at_unix: 100,
            expires_at_unix: 210,
            terms_sha256: terms(&v).unwrap(),
        };
        let bytes = message(&c).unwrap();
        let proof = hex::encode(host.sign(&bytes).unwrap());
        assert!(verify(&v, &pin, &proof, 101).is_err());
        v["receiver_challenge"] = json!(c);
        verify(&v, &pin, &proof, 209).unwrap();
        assert!(verify(&v, &pin, &proof, 210).is_err());
        assert!(verify(&v, &stranger, &proof, 101).is_err());
        for invalid in [
            hex::encode(other.sign(&bytes).unwrap()),
            hex::encode(host.sign(&bytes[1..]).unwrap()),
            proof[..126].to_owned(),
            format!("{proof}00"),
        ] {
            assert!(verify(&v, &pin, &invalid, 101).is_err());
        }
        for (field, value) in [
            ("nonce", json!("cd".repeat(32))),
            ("issued_at_unix", json!(99)),
            ("expires_at_unix", json!(211)),
        ] {
            let mut changed = v.clone();
            changed["receiver_challenge"][field] = value;
            assert_eq!(
                verify(&changed, &pin, &proof, 101),
                Err("invalid receiver proof")
            );
        }
        v["total"] = json!("773");
        v["receiver_challenge"]["terms_sha256"] = json!(terms(&v).unwrap());
        assert_eq!(verify(&v, &pin, &proof, 101), Err("invalid receiver proof"));
        v["target_peer_id"] = json!(stranger);
        v["receiver_challenge"]["terms_sha256"] = json!(terms(&v).unwrap());
        let forged: Challenge = serde_json::from_value(v["receiver_challenge"].clone()).unwrap();
        let replacement = hex::encode(other.sign(&message(&forged).unwrap()).unwrap());
        verify(&v, &stranger, &replacement, 101).unwrap();
        assert_eq!(
            verify(&v, &pin, &replacement, 101),
            Err("receiver differs from independent peer pin")
        );
    }
}
