//! Bound to the reviewed terms. Only the receiver can check issuance locally.
use super::fixed;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const WINDOW: u64 = 120;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Challenge {
    pub nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub terms_sha256: String,
}

pub(crate) fn terms(report: &Value) -> Result<String, &'static str> {
    let mut v = report.clone();
    let obj = v.as_object_mut().ok_or("invalid review")?;
    for key in ["review_id", "reviewed_at_unix", "receiver_challenge"] {
        obj.remove(key);
    }
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/LocalReview/terms/v1\0");
    hash.update(serde_json::to_vec(&v).map_err(|_| "invalid terms")?);
    Ok(hex::encode(hash.finalize()))
}

impl Challenge {
    pub fn validate(&self, report: &Value, at: u64) -> Result<(), &'static str> {
        if self.nonce != hex::encode(fixed::<32>(&self.nonce)?)
            || self.terms_sha256 != terms(report)?
        {
            return Err("invalid challenge or terms changed");
        }
        let reviewed = report["reviewed_at_unix"]
            .as_u64()
            .ok_or("missing review time")?;
        let expiry = report["expires_at_unix"].as_u64().ok_or("missing expiry")?;
        if self.issued_at_unix == 0
            || self.issued_at_unix > reviewed
            || reviewed > at
            || at >= self.expires_at_unix
            || self.expires_at_unix > expiry
            || self.expires_at_unix - self.issued_at_unix > WINDOW
        {
            return Err("future or expired receiver challenge");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn challenge_window_and_terms() {
        let mut v = json!({"reviewed_at_unix":100,"expires_at_unix":300,"total":"772"});
        let mut c = Challenge {
            nonce: "ab".repeat(32),
            issued_at_unix: 100,
            expires_at_unix: 220,
            terms_sha256: terms(&v).unwrap(),
        };
        c.validate(&v, 100).unwrap();
        c.validate(&v, 219).unwrap();
        assert!(c.validate(&v, 220).is_err());
        assert!(c.validate(&v, 99).is_err());
        c.expires_at_unix = 221;
        assert!(c.validate(&v, 100).is_err());
        c.expires_at_unix = 220;
        v["reviewed_at_unix"] = json!(99);
        assert!(c.validate(&v, 101).is_err());
        v["reviewed_at_unix"] = json!(101);
        c.validate(&v, 101).unwrap();
        v["total"] = json!("773");
        assert!(c.validate(&v, 101).is_err());
    }
}
