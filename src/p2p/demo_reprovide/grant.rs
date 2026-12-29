//! A short-lived, single-use demo read. Nothing here authorizes tenant
//! operations, replication, execution, or a change to the pinned identities.
use super::{owner_file_access, pin, Error, Reference};
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::{
    identity::{Keypair, PublicKey},
    PeerId,
};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAGIC: &[u8; 6] = b"DHQR\0\x01";
const AUTH: &[u8] = b"DecentralHost/DemoQUIC/v2/publisher/one-read\0";
const PROOF: &[u8] = b"DecentralHost/DemoQUIC/v2/host/offer\0";
const TTL: u64 = 300;
// Version, two times, authorization ID, slot, sealed JSON hash, discovery key.
// Scope is reconstructed from independent local policy, never from the wire.
const BODY: usize = 6 + 8 + 8 + 4 * 32;
const SIZE: usize = BODY + 64;

pub(super) fn now() -> Result<u64, Error> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub(super) fn peer_key(peer: PeerId) -> Result<VerifyingKey, Error> {
    let public = PublicKey::try_decode_protobuf(peer.as_ref().digest())
        .map_err(|_| "expected inline peer key")?;
    if public.to_peer_id() != peer {
        return Err("noncanonical peer".into());
    }
    let bytes = public
        .try_into_ed25519()
        .map_err(|_| "expected Ed25519 demo peer")?
        .to_bytes();
    let key = VerifyingKey::from_bytes(&bytes)?;
    if key.is_weak() {
        return Err("weak demo peer".into());
    }
    Ok(key)
}

#[derive(Clone)]
pub(super) struct Policy {
    host: PeerId,
    client: PeerId,
    workload: [u8; 32],
    issuer: VerifyingKey,
}

impl Policy {
    pub(super) fn new(
        host: PeerId,
        client: PeerId,
        workload: &str,
        issuer: &str,
    ) -> Result<Self, Error> {
        let issuer = VerifyingKey::from_bytes(&pin(issuer).map_err(|_| "invalid demo publisher")?)?;
        if host == client
            || issuer.is_weak()
            || issuer == peer_key(host)?
            || issuer == peer_key(client)?
        {
            return Err("expected distinct publisher, host and client".into());
        }
        Ok(Self {
            host,
            client,
            workload: pin(workload).map_err(|_| "invalid demo workload")?,
            issuer,
        })
    }

    fn transcript(&self, body: &[u8]) -> Vec<u8> {
        let mut bytes = AUTH.to_vec();
        bytes.extend(self.issuer.to_bytes());
        bytes.extend(self.workload);
        // Fixed role order, big-endian lengths, canonical binary PeerIds.
        for peer in [self.host, self.client] {
            let id = peer.to_bytes();
            bytes.extend((id.len() as u16).to_be_bytes());
            bytes.extend(id);
        }
        bytes.extend(body);
        bytes
    }

    #[cfg(any(test, feature = "demo-quic-fixture"))]
    pub(super) fn issue(
        &self,
        r: &Reference,
        key: &ed25519_dalek::SigningKey,
        at: u64,
    ) -> Result<Vec<u8>, Error> {
        use ed25519_dalek::Signer;
        if key.verifying_key() != self.issuer {
            return Err("unexpected demo publisher".into());
        }
        let mut bytes = MAGIC.to_vec();
        bytes.extend(at.to_be_bytes());
        bytes.extend(at.checked_add(TTL).ok_or("invalid time")?.to_be_bytes());
        bytes.extend(rand::random::<[u8; 32]>());
        bytes.extend(pin(&r.slot)?);
        bytes.extend(r.digest);
        bytes.extend(r.discovery);
        bytes.extend(key.sign(&self.transcript(&bytes)).to_bytes());
        self.verify(&bytes, at)?;
        Ok(bytes)
    }

    fn verify(&self, bytes: &[u8], at: u64) -> Result<Grant, Error> {
        if bytes.len() != SIZE || !bytes.starts_with(MAGIC) {
            return Err("invalid signed demo reference".into());
        }
        let (body, signature) = bytes.split_at(BODY);
        self.issuer
            .verify_strict(&self.transcript(body), &Signature::from_slice(signature)?)
            .map_err(|_| "invalid demo publisher signature or scope")?;
        let grant = Grant {
            wire: bytes.to_vec(),
            start: u64::from_be_bytes(body[6..14].try_into()?),
            end: u64::from_be_bytes(body[14..22].try_into()?),
            id: body[22..54].try_into()?,
            reference: Reference {
                slot: hex::encode(&body[54..86]),
                digest: body[86..118].try_into()?,
                discovery: body[118..150].try_into()?,
            },
        };
        if grant.id == [0; 32]
            || grant.reference.digest == [0; 32]
            || grant.reference.discovery == [0; 32]
            || body[54..86] == [0; 32]
        {
            return Err("empty demo grant field".into());
        }
        grant.live(at)?;
        Ok(grant)
    }

    pub(super) fn read(&self, path: &Path, at: u64) -> Result<Grant, Error> {
        if !path.is_absolute() {
            return Err("absolute demo grant path required".into());
        }
        let mut buf = Vec::new();
        owner_file_access::open_regular(path, true)?
            .take((SIZE + 1) as u64)
            .read_to_end(&mut buf)?;
        self.verify(&buf, at)
    }

    pub(super) fn accept(
        &self,
        nonce: &[u8; 32],
        wire: &[u8],
        proof: &[u8],
        at: u64,
    ) -> Result<Grant, Error> {
        let grant = self.verify(wire, at)?;
        let key = peer_key(self.host)?;
        key.verify_strict(&grant.proof_message(nonce)?, &Signature::from_slice(proof)?)
            .map_err(|_| "unexpected demo host proof or challenge")?;
        Ok(grant)
    }
}

pub(super) struct Grant {
    pub(super) reference: Reference,
    pub(super) wire: Vec<u8>,
    start: u64,
    end: u64,
    id: [u8; 32],
}

impl Grant {
    pub(super) fn live(&self, at: u64) -> Result<(), Error> {
        if self.start == 0 || self.start > at || at >= self.end || self.end - self.start > TTL {
            return Err("demo grant outside validity window".into());
        }
        Ok(())
    }

    fn proof_message(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, Error> {
        if nonce == &[0; 32] {
            return Err("empty demo challenge".into());
        }
        Ok([PROOF, nonce, &self.wire].concat())
    }

    pub(super) fn proof(&self, key: &Keypair, nonce: &[u8; 32]) -> Result<Vec<u8>, Error> {
        Ok(key.sign(&self.proof_message(nonce)?)?)
    }

    pub(super) fn marker_name(&self) -> String {
        format!("{}.dhqr-used", hex::encode(Sha256::digest(self.id)))
    }

    // Exclusive publication before requesting or releasing the ciphertext.
    // Interrupted transfers require a new grant. No retry or deletion on errors.
    pub(super) fn consume(&self, dir: &Path, at: u64) -> Result<(), Error> {
        self.live(at)?;
        owner_file_access::publish_new_private(&dir.join(self.marker_name()), b"DHQR-used-v1")
            .map_err(|_| "demo authorization already used or replay state unavailable")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn sample() -> (Policy, Keypair, Vec<u8>) {
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let issuer = SigningKey::generate(&mut rand_crypto::rng());
        let policy = Policy::new(
            host.public().to_peer_id(),
            client.public().to_peer_id(),
            &hex::encode([1; 32]),
            &hex::encode(issuer.verifying_key().to_bytes()),
        )
        .unwrap();
        let wire = policy
            .issue(
                &Reference {
                    slot: hex::encode([2; 32]),
                    digest: [3; 32],
                    discovery: [4; 32],
                },
                &issuer,
                100,
            )
            .unwrap();
        (policy, host, wire)
    }

    #[test]
    fn publisher_and_exact_scope_are_required_even_with_a_valid_host_proof() {
        let (p, key, wire) = sample();
        let nonce = [4; 32];
        let proof = p.verify(&wire, 100).unwrap().proof(&key, &nonce).unwrap();
        let valid = |policy: &Policy| policy.accept(&nonce, &wire, &proof, 200).is_ok();
        assert!(valid(&p));
        let other = Keypair::generate_ed25519().public().to_peer_id();
        assert!(!valid(&Policy {
            client: other,
            ..p.clone()
        }));
        assert!(!valid(&Policy {
            host: other,
            ..p.clone()
        }));
        assert!(!valid(&Policy {
            host: p.client,
            client: p.host,
            ..p.clone()
        }));
        assert!(!valid(&Policy {
            workload: [7; 32],
            ..p.clone()
        }));
        assert!(!valid(&Policy {
            issuer: peer_key(other).unwrap(),
            ..p.clone()
        }));
        for id in [p.host, p.client] {
            let same = hex::encode(peer_key(id).unwrap().to_bytes());
            assert!(Policy::new(p.host, p.client, &hex::encode(p.workload), &same).is_err());
        }
    }

    #[test]
    fn reject_changed_scope_fields_truncation_and_invalid_issuer_signature() {
        let (p, _, wire) = sample();
        assert_eq!(wire.len(), SIZE);
        for i in [0, 5, 6, 14, 22, 54, 86, 118, 149, 150, SIZE - 1] {
            let mut bad = wire.clone();
            bad[i] ^= 1;
            assert!(p.verify(&bad, 100).is_err(), "accepted changed byte {i}");
        }
        for n in 0..SIZE {
            assert!(p.verify(&wire[..n], 100).is_err());
        }
        assert!(p.verify(&[wire, vec![0]].concat(), 100).is_err());
    }

    #[test]
    fn proof_requires_current_nonce_host_and_time() {
        let (p, key, wire) = sample();
        let g = p.verify(&wire, 100).unwrap();
        let nonce = [42; 32];
        let proof = g.proof(&key, &nonce).unwrap();
        assert!(g.proof(&key, &[0; 32]).is_err());
        assert!(p.accept(&nonce, &wire, &proof, 99).is_err());
        assert!(p.accept(&nonce, &wire, &proof, 399).is_ok());
        assert!(p.accept(&nonce, &wire, &proof, 400).is_err());
        assert!(p.accept(&[41; 32], &wire, &proof, 100).is_err());
        assert!(p.accept(&nonce, &wire, &proof[..63], 100).is_err());
        let wrong = g.proof(&Keypair::generate_ed25519(), &nonce).unwrap();
        assert!(p.accept(&nonce, &wire, &wrong, 100).is_err());
    }

    #[test]
    fn exclusive_one_use_even_after_reopening_and_concurrent_claims() {
        let (p, _, wire) = sample();
        let dir = owner_file_access::private_test_dir();
        let grant = p.verify(&wire, 100).unwrap();
        assert!(grant.consume(dir.path(), 400).is_err());
        let path = dir.path();
        let barrier = std::sync::Barrier::new(2);
        let win = || {
            barrier.wait();
            grant.consume(path, 101).is_ok()
        };
        let (first, second) = std::thread::scope(|s| {
            let other = s.spawn(win);
            (win(), other.join().unwrap())
        });
        assert_ne!(first, second);
        let reopened = p.verify(&wire, 102).unwrap();
        assert!(reopened.consume(path, 102).is_err());
    }
}
