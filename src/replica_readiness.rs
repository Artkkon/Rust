//! Offline ciphertext-readiness requests and node-signed receipts.
//! A receipt attests a read/hash check, not durable storage, fencing,
//! admission, distributed consensus or a proof of retrievability.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use std::io::Read;
use std::path::Path;

const REQUEST: &[u8;6] = b"DHRQ\x00\x01";
const RECEIPT: &[u8;6] = b"DHRA\x00\x01";
const HEADER: usize = 6+32+4+8+32+32+32+32+4;
const MAX_ENTRIES: usize = 1024;
const MAX_REQUEST: usize = HEADER+64*MAX_ENTRIES;
pub(super) const RECEIPT_LEN: usize = 6+32+32+64;
// DHDR v1: 200-byte header, up to 16 MiB plaintext and 16-byte tag.
const MAX_RECORD: u64 = 16*1024*1024+216;

pub(super) struct Request {
    bytes: Vec<u8>,
}

impl Request {
    /// Caller supplies an independently trusted replica key, membership
    /// commitment and writer epoch. Owner has already verified the report.
    pub(super) fn from_verified_report(
        report: &[u8], decision: [u8;32], membership: [u8;32],
        writer_epoch: u64, replica: [u8;32],
    ) -> Result<Self, &'static str> {
        let mut nonce = [0;32];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| "request entropy unavailable")?;
        Self::from_report_with_nonce(report, decision, membership, writer_epoch, replica, nonce)
    }

    fn from_report_with_nonce(
        report: &[u8], decision: [u8;32], membership: [u8;32],
        writer_epoch: u64, replica: [u8;32], nonce: [u8;32],
    ) -> Result<Self, &'static str> {
        const REPORT_HEADER: usize = 243;
        const ENTRY: usize = 105;
        if report.len() < REPORT_HEADER || !report.starts_with(b"DHRI\x00\x01") {
            return Err("invalid verified inventory report");
        }
        let count = u32::from_be_bytes(report[239..243].try_into().map_err(|_| "invalid report count")?) as usize;
        if count == 0 || count > MAX_ENTRIES || report.len() != REPORT_HEADER+count*ENTRY {
            return Err("invalid report entries");
        }
        let old = u64::from_be_bytes(report[38..46].try_into().map_err(|_| "invalid report epoch")?);
        let epoch = u32::try_from(old).map_err(|_| "invalid report epoch")?
            .checked_add(1).ok_or("rotation epoch exhausted")?;
        let mut bytes = Vec::with_capacity(HEADER+count*64);
        bytes.extend_from_slice(REQUEST);
        bytes.extend_from_slice(&report[6..38]);
        bytes.extend_from_slice(&epoch.to_be_bytes());
        bytes.extend_from_slice(&writer_epoch.to_be_bytes());
        bytes.extend_from_slice(&decision);
        bytes.extend_from_slice(&membership);
        bytes.extend_from_slice(&replica);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&(count as u32).to_be_bytes());
        for entry in report[REPORT_HEADER..].chunks_exact(ENTRY) {
            bytes.extend_from_slice(&entry[..32]);
            bytes.extend_from_slice(&entry[73..105]);
        }
        Self::parse(bytes)
    }

    fn parse(bytes: Vec<u8>) -> Result<Self, &'static str> {
        if bytes.len() < HEADER || bytes.len() > MAX_REQUEST || !bytes.starts_with(REQUEST) {
            return Err("invalid readiness request");
        }
        let epoch = u32::from_be_bytes(bytes[38..42].try_into().map_err(|_| "invalid epoch")?);
        let writer = u64::from_be_bytes(bytes[42..50].try_into().map_err(|_| "invalid writer epoch")?);
        let count = u32::from_be_bytes(bytes[178..182].try_into().map_err(|_| "invalid count")?) as usize;
        if !(2..=0x7fff_ffff).contains(&epoch) || writer == 0 || count == 0 || count > MAX_ENTRIES
            || bytes.len() != HEADER+64*count || bytes[6..38] == [0;32]
            || bytes[50..82] == [0;32] || bytes[82..114] == [0;32] || bytes[146..178] == [0;32] {
            return Err("invalid readiness request context");
        }
        let key = VerifyingKey::from_bytes(bytes[114..146].try_into().map_err(|_| "invalid replica key")?)
            .map_err(|_| "invalid replica key")?;
        if key.is_weak() { return Err("weak replica signing key"); }
        let mut previous: Option<&[u8]> = None;
        for entry in bytes[HEADER..].chunks_exact(64) {
            if entry[..32] == [0;32] || entry[32..] == [0;32]
                || previous.is_some_and(|id| id >= &entry[..32]) {
                return Err("invalid or duplicate ciphertext record");
            }
            previous = Some(&entry[..32]);
        }
        Ok(Self { bytes })
    }

    pub(super) fn bytes(&self) -> &[u8] { &self.bytes }
    pub(super) fn hash(&self) -> [u8;32] { *blake3::hash(&self.bytes).as_bytes() }
    fn key(&self) -> &[u8] { &self.bytes[114..146] }

    pub(super) fn check_report(
        &self, report: &[u8], decision: [u8;32], membership: [u8;32],
        writer_epoch: u64, replica: [u8;32],
    ) -> Result<(), &'static str> {
        let nonce = self.bytes[146..178].try_into().map_err(|_| "invalid request nonce")?;
        let expected = Self::from_report_with_nonce(report,decision,membership,writer_epoch,replica,nonce)?;
        if self.bytes != expected.bytes { return Err("readiness request differs from current verified rotation or membership"); }
        Ok(())
    }

    pub(super) fn load(path: &Path, pin: &[u8;32]) -> Result<Self, &'static str> {
        let bytes = read(path,MAX_REQUEST)?;
        if blake3::hash(&bytes).as_bytes() != pin { return Err("request differs from independently trusted hash"); }
        Self::parse(bytes)
    }

    /// Check only ciphertext bytes. No DEK, tenant descriptor or root
    /// certificate is needed on the storage node. Stop concurrent writers.
    pub(super) fn attest(&self, key: &SigningKey, directory: &Path) -> Result<Vec<u8>, &'static str> {
        if self.key() != key.verifying_key().as_bytes() { return Err("request targets a different node identity"); }
        for entry in self.bytes[HEADER..].chunks_exact(64) {
            let path = directory.join(format!("{}.dhdr", hex::encode(&entry[..32])));
            let file = crate::owner_file_access::open_regular(&path,true)?;
            let mut reader = file.take(MAX_RECORD+1);
            let mut hasher = blake3::Hasher::new();
            let mut total = 0u64;
            let mut buffer = [0u8;8192];
            loop {
                let n = reader.read(&mut buffer).map_err(|_| "cannot read staged ciphertext")?;
                if n == 0 { break; }
                total += n as u64;
                if total > MAX_RECORD { return Err("staged ciphertext exceeds record limit"); }
                hasher.update(&buffer[..n]);
            }
            if total < 216 || hasher.finalize().as_bytes().as_slice() != &entry[32..] {
                return Err("staged ciphertext hash mismatch");
            }
        }
        let mut receipt = RECEIPT.to_vec();
        receipt.extend_from_slice(&self.hash());
        receipt.extend_from_slice(self.key());
        let sig = key.sign(&transcript(&receipt));
        receipt.extend_from_slice(&sig.to_bytes());
        self.verify(&receipt)?;
        Ok(receipt)
    }

    pub(super) fn verify(&self, receipt: &[u8]) -> Result<(), &'static str> {
        if receipt.len() != RECEIPT_LEN || !receipt.starts_with(RECEIPT)
            || receipt[6..38] != self.hash() || &receipt[38..70] != self.key() {
            return Err("receipt does not match pinned readiness request and replica");
        }
        let key = VerifyingKey::from_bytes(self.key().try_into().map_err(|_| "invalid key")?)
            .map_err(|_| "invalid key")?;
        let signature = Signature::from_bytes(receipt[70..].try_into().map_err(|_| "invalid receipt signature")?);
        key.verify_strict(&transcript(&receipt[..70]),&signature).map_err(|_| "invalid readiness signature")
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut bytes = b"DecentralHost/ReplicaRotation/readiness/v1\x00".to_vec();
    bytes.extend_from_slice(body);
    bytes
}

pub(super) fn read(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path,true)?.take((max+1) as u64)
        .read_to_end(&mut bytes).map_err(|_| "cannot read readiness record")?;
    if bytes.len() > max { return Err("readiness record exceeds limit"); }
    Ok(bytes)
}

pub(super) fn verify_file(request: &Request, path: &Path) -> Result<(), &'static str> {
    request.verify(&read(path,RECEIPT_LEN)?)
}

pub(super) fn hash_arg(value: &std::ffi::OsStr) -> Result<[u8;32], &'static str> {
    let mut bytes = [0;32];
    hex::decode_to_slice(value.to_str().ok_or("invalid hex argument")?, &mut bytes)
        .map_err(|_| "expected 64 hex characters")?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report(data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0;243+105];
        bytes[..6].copy_from_slice(b"DHRI\x00\x01");
        bytes[6..38].fill(1);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[239..243].copy_from_slice(&1u32.to_be_bytes());
        bytes[243..275].fill(2);
        bytes[316..348].copy_from_slice(blake3::hash(data).as_bytes());
        bytes
    }

    #[test]
    fn readiness_requires_exact_ciphertext_node_and_fresh_request() {
        let dir = crate::owner_file_access::private_test_dir();
        let data = vec![17;216];
        let key = SigningKey::generate(&mut OsRng);
        let other = SigningKey::generate(&mut OsRng);
        let make = || Request::from_verified_report(&report(&data),[3;32],[4;32],7,key.verifying_key().to_bytes()).unwrap();
        let request = make();
        assert!(request.attest(&key,dir.path()).is_err());
        let path = dir.path().join(format!("{}.dhdr",hex::encode([2u8;32])));
        crate::owner_file_access::publish_new_private(&path,&data).unwrap();
        assert!(request.attest(&other,dir.path()).is_err());
        let receipt = request.attest(&key,dir.path()).unwrap();
        request.verify(&receipt).unwrap();
        assert!(make().verify(&receipt).is_err());
        let mut bad = receipt.clone();
        bad[RECEIPT_LEN-1] ^= 1;
        assert!(request.verify(&bad).is_err());
        std::fs::write(path,vec![18;216]).unwrap();
        assert!(request.attest(&key,dir.path()).is_err());
    }

    #[test]
    fn request_parser_rejects_duplicate_entries_and_wrong_pin() {
        let key = SigningKey::generate(&mut OsRng);
        let request = Request::from_verified_report(&report(&[0;216]),[3;32],[4;32],7,key.verifying_key().to_bytes()).unwrap();
        let mut duplicate = request.bytes.clone();
        duplicate[178..182].copy_from_slice(&2u32.to_be_bytes());
        duplicate.extend_from_slice(&request.bytes[HEADER..]);
        assert!(Request::parse(duplicate).is_err());
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("request.dhrq");
        crate::owner_file_access::publish_new_private(&path,request.bytes()).unwrap();
        assert!(Request::load(&path,&request.hash()).is_ok());
        assert!(Request::load(&path,&[0;32]).is_err());
    }
}

/// Pre-transfer candidate consent and proof of possession. Separate from
/// post-storage readiness: no inventory, storage receipt or grant is issued.
pub(crate) mod repair_candidate {
    use ed25519_dalek::{Signature, VerifyingKey};
    use libp2p::{identity::{ed25519, Keypair, PublicKey}, PeerId};
    use rand::{rngs::OsRng, RngCore};

    const MAGIC: &[u8; 6] = b"DHPC\0\x01";
    const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/candidate-consent/v1\0";
    pub(crate) const LEN: usize = 118;
    pub(crate) const TTL: u64 = 60;

    pub(crate) struct Challenge {
        bytes: [u8; LEN],
    }

    impl Challenge {
        pub(crate) fn new(
            authorization: [u8; 32],
            candidate: PeerId,
            now: u64,
            authorization_deadline: u64,
        ) -> Result<Self, &'static str> {
            let public = PublicKey::try_decode_protobuf(candidate.as_ref().digest())
                .map_err(|_| "candidate must have an inline Ed25519 key")?;
            if public.to_peer_id() != candidate {
                return Err("noncanonical candidate PeerId");
            }
            let raw = public.try_into_ed25519()
                .map_err(|_| "candidate must have an Ed25519 key")?.to_bytes();
            let mut nonce = [0; 32];
            OsRng.try_fill_bytes(&mut nonce).map_err(|_| "challenge entropy unavailable")?;
            let deadline = now.checked_add(TTL).ok_or("challenge deadline overflow")?
                .min(authorization_deadline);
            let mut bytes = [0; LEN];
            bytes[..6].copy_from_slice(MAGIC);
            bytes[6..38].copy_from_slice(&authorization);
            bytes[38..70].copy_from_slice(&raw);
            bytes[70..102].copy_from_slice(&nonce);
            bytes[102..110].copy_from_slice(&now.to_be_bytes());
            bytes[110..118].copy_from_slice(&deadline.to_be_bytes());
            Self::parse(bytes, now)
        }

        pub(crate) fn parse(bytes: [u8; LEN], now: u64) -> Result<Self, &'static str> {
            if !bytes.starts_with(MAGIC) || bytes[6..38] == [0; 32]
                || bytes[70..102] == [0; 32] {
                return Err("invalid candidate challenge");
            }
            let result = Self { bytes };
            result.key()?;
            result.live(now)?;
            Ok(result)
        }

        pub(crate) fn bytes(&self) -> &[u8; LEN] { &self.bytes }
        pub(crate) fn hash(&self) -> [u8; 32] { *blake3::hash(&self.bytes).as_bytes() }
        fn issued(&self) -> u64 { u64::from_be_bytes(self.bytes[102..110].try_into().unwrap()) }
        fn deadline(&self) -> u64 { u64::from_be_bytes(self.bytes[110..118].try_into().unwrap()) }
        fn live(&self, now: u64) -> Result<(), &'static str> {
            let issued = self.issued();
            let deadline = self.deadline();
            if issued == 0 || deadline <= issued || deadline - issued > TTL
                || now < issued || now >= deadline {
                return Err("expired or invalid candidate challenge");
            }
            Ok(())
        }

        fn key(&self) -> Result<VerifyingKey, &'static str> {
            let key = VerifyingKey::from_bytes(self.bytes[38..70].try_into().unwrap())
                .map_err(|_| "invalid candidate signing key")?;
            if key.is_weak() { return Err("weak candidate signing key"); }
            Ok(key)
        }

        pub(crate) fn peer(&self) -> Result<PeerId, &'static str> {
            let key = ed25519::PublicKey::try_from_bytes(&self.bytes[38..70])
                .map_err(|_| "invalid candidate signing key")?;
            Ok(PublicKey::from(key).to_peer_id())
        }

        pub(crate) fn check_context(
            &self, pin: &[u8; 32], authorization: &[u8; 32], candidate: &PeerId,
            authorization_issued: u64, authorization_deadline: u64, now: u64,
        ) -> Result<(), &'static str> {
            self.live(now)?;
            if &self.hash() != pin || &self.bytes[6..38] != authorization.as_slice()
                || &self.peer()? != candidate || self.issued() < authorization_issued
                || self.deadline() > authorization_deadline {
                return Err("candidate challenge differs from current authorization or pin");
            }
            Ok(())
        }

        fn transcript(&self) -> Vec<u8> {
            [DOMAIN, self.bytes.as_slice()].concat()
        }

        pub(crate) fn sign(&self, key: &Keypair, now: u64) -> Result<[u8; 64], &'static str> {
            self.live(now)?;
            if key.public().to_peer_id() != self.peer()? {
                return Err("challenge targets a different node");
            }
            let signature: [u8; 64] = key.sign(&self.transcript())
                .map_err(|_| "cannot sign candidate challenge")?.try_into()
                .map_err(|_| "invalid candidate signature size")?;
            self.verify(&signature, now)?;
            Ok(signature)
        }

        pub(crate) fn verify(&self, signature: &[u8; 64], now: u64) -> Result<(), &'static str> {
            self.live(now)?;
            self.key()?.verify_strict(&self.transcript(), &Signature::from_bytes(signature))
                .map_err(|_| "invalid candidate consent signature")
        }
    }

    pub(crate) fn decode<const N: usize>(value: &std::ffi::OsStr) -> Result<[u8; N], &'static str> {
        let mut bytes = [0; N];
        hex::decode_to_slice(value.to_str().ok_or("invalid hex argument")?, &mut bytes)
            .map_err(|_| "invalid fixed-length hex argument")?;
        Ok(bytes)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn consent_is_bound_to_candidate_authorization_nonce_and_deadline() {
            let key = Keypair::generate_ed25519();
            let other = Keypair::generate_ed25519();
            let peer = key.public().to_peer_id();
            let c = Challenge::new([1; 32], peer, 100, 140).unwrap();
            let pin = c.hash();
            let sig = c.sign(&key, 101).unwrap();
            c.check_context(&pin, &[1; 32], &peer, 90, 140, 101).unwrap();
            c.verify(&sig, 139).unwrap();
            assert!(c.sign(&other, 101).is_err());
            assert!(c.verify(&sig, 99).is_err());
            assert!(c.verify(&sig, 140).is_err());
            assert!(c.check_context(&pin, &[2; 32], &peer, 90, 140, 101).is_err());
            assert!(c.check_context(&pin, &[1; 32], &other.public().to_peer_id(), 90, 140, 101).is_err());
            assert!(c.check_context(&pin, &[1; 32], &peer, 101, 140, 101).is_err());
            assert!(c.check_context(&pin, &[1; 32], &peer, 90, 139, 101).is_err());
            let next = Challenge::new([1; 32], peer, 100, 140).unwrap();
            assert!(next.verify(&sig, 101).is_err());
            assert!(next.check_context(&pin, &[1; 32], &peer, 90, 140, 101).is_err());
            let mut bad = sig;
            bad[0] ^= 1;
            assert!(c.verify(&bad, 101).is_err());
        }

        #[test]
        fn invalid_challenge_framing_and_time_fail_closed() {
            let peer = Keypair::generate_ed25519().public().to_peer_id();
            let c = Challenge::new([1; 32], peer, 100, 200).unwrap();
            for index in [0, 6, 70] {
                let mut bytes = *c.bytes();
                if index == 0 { bytes[0] ^= 1; }
                else { bytes[index..index+32].fill(0); }
                assert!(Challenge::parse(bytes, 100).is_err());
            }
            assert!(Challenge::new([1; 32], peer, 100, 100).is_err());
            assert!(Challenge::new([1; 32], peer, u64::MAX, u64::MAX).is_err());
            assert!(decode::<LEN>(std::ffi::OsStr::new("00")).is_err());
            assert!(Challenge::parse(*c.bytes(), 160).is_err());
        }
    }
}
