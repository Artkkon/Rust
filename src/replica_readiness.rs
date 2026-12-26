//! Offline ciphertext-readiness requests and node-signed receipts.
//! A receipt attests a read/hash check, not durable storage, fencing,
//! admission, distributed consensus or a proof of retrievability.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use std::io::Read;
use std::path::Path;

const REQUEST: &[u8; 6] = b"DHRQ\x00\x01";
const RECEIPT: &[u8; 6] = b"DHRA\x00\x01";
const HEADER: usize = 6 + 32 + 4 + 8 + 32 + 32 + 32 + 32 + 4;
const MAX_ENTRIES: usize = 1024;
const MAX_REQUEST: usize = HEADER + 64 * MAX_ENTRIES;
pub(super) const RECEIPT_LEN: usize = 6 + 32 + 32 + 64;
// DHDR v1: 200-byte header, up to 16 MiB plaintext and 16-byte tag.
const MAX_RECORD: u64 = 16 * 1024 * 1024 + 216;

pub(super) struct Request {
    bytes: Vec<u8>,
}

impl Request {
    /// Caller supplies an independently trusted replica key, membership
    /// commitment and writer epoch. Owner has already verified the report.
    pub(super) fn from_verified_report(
        report: &[u8],
        decision: [u8; 32],
        membership: [u8; 32],
        writer_epoch: u64,
        replica: [u8; 32],
    ) -> Result<Self, &'static str> {
        let mut nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| "request entropy unavailable")?;
        Self::from_report_with_nonce(report, decision, membership, writer_epoch, replica, nonce)
    }

    fn from_report_with_nonce(
        report: &[u8],
        decision: [u8; 32],
        membership: [u8; 32],
        writer_epoch: u64,
        replica: [u8; 32],
        nonce: [u8; 32],
    ) -> Result<Self, &'static str> {
        const REPORT_HEADER: usize = 243;
        const ENTRY: usize = 105;
        if report.len() < REPORT_HEADER || !report.starts_with(b"DHRI\x00\x01") {
            return Err("invalid verified inventory report");
        }
        let count = u32::from_be_bytes(
            report[239..243]
                .try_into()
                .map_err(|_| "invalid report count")?,
        ) as usize;
        if count == 0 || count > MAX_ENTRIES || report.len() != REPORT_HEADER + count * ENTRY {
            return Err("invalid report entries");
        }
        let old = u64::from_be_bytes(
            report[38..46]
                .try_into()
                .map_err(|_| "invalid report epoch")?,
        );
        let epoch = u32::try_from(old)
            .map_err(|_| "invalid report epoch")?
            .checked_add(1)
            .ok_or("rotation epoch exhausted")?;
        let mut bytes = Vec::with_capacity(HEADER + count * 64);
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
        let writer = u64::from_be_bytes(
            bytes[42..50]
                .try_into()
                .map_err(|_| "invalid writer epoch")?,
        );
        let count =
            u32::from_be_bytes(bytes[178..182].try_into().map_err(|_| "invalid count")?) as usize;
        if !(2..=0x7fff_ffff).contains(&epoch)
            || writer == 0
            || count == 0
            || count > MAX_ENTRIES
            || bytes.len() != HEADER + 64 * count
            || bytes[6..38] == [0; 32]
            || bytes[50..82] == [0; 32]
            || bytes[82..114] == [0; 32]
            || bytes[146..178] == [0; 32]
        {
            return Err("invalid readiness request context");
        }
        let key = VerifyingKey::from_bytes(
            bytes[114..146]
                .try_into()
                .map_err(|_| "invalid replica key")?,
        )
        .map_err(|_| "invalid replica key")?;
        if key.is_weak() {
            return Err("weak replica signing key");
        }
        let mut previous: Option<&[u8]> = None;
        for entry in bytes[HEADER..].chunks_exact(64) {
            if entry[..32] == [0; 32]
                || entry[32..] == [0; 32]
                || previous.is_some_and(|id| id >= &entry[..32])
            {
                return Err("invalid or duplicate ciphertext record");
            }
            previous = Some(&entry[..32]);
        }
        Ok(Self { bytes })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(super) fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.bytes).as_bytes()
    }
    fn key(&self) -> &[u8] {
        &self.bytes[114..146]
    }

    pub(super) fn check_report(
        &self,
        report: &[u8],
        decision: [u8; 32],
        membership: [u8; 32],
        writer_epoch: u64,
        replica: [u8; 32],
    ) -> Result<(), &'static str> {
        let nonce = self.bytes[146..178]
            .try_into()
            .map_err(|_| "invalid request nonce")?;
        let expected = Self::from_report_with_nonce(
            report,
            decision,
            membership,
            writer_epoch,
            replica,
            nonce,
        )?;
        if self.bytes != expected.bytes {
            return Err("readiness request differs from current verified rotation or membership");
        }
        Ok(())
    }

    pub(super) fn load(path: &Path, pin: &[u8; 32]) -> Result<Self, &'static str> {
        let bytes = read(path, MAX_REQUEST)?;
        if blake3::hash(&bytes).as_bytes() != pin {
            return Err("request differs from independently trusted hash");
        }
        Self::parse(bytes)
    }

    /// Check only ciphertext bytes. No DEK, tenant descriptor or root
    /// certificate is needed on the storage node. Stop concurrent writers.
    pub(super) fn attest(
        &self,
        key: &SigningKey,
        directory: &Path,
    ) -> Result<Vec<u8>, &'static str> {
        if self.key() != key.verifying_key().as_bytes() {
            return Err("request targets a different node identity");
        }
        for entry in self.bytes[HEADER..].chunks_exact(64) {
            let path = directory.join(format!("{}.dhdr", hex::encode(&entry[..32])));
            let file = crate::owner_file_access::open_regular(&path, true)?;
            let mut reader = file.take(MAX_RECORD + 1);
            let mut hasher = blake3::Hasher::new();
            let mut total = 0u64;
            let mut buffer = [0u8; 8192];
            loop {
                let n = reader
                    .read(&mut buffer)
                    .map_err(|_| "cannot read staged ciphertext")?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > MAX_RECORD {
                    return Err("staged ciphertext exceeds record limit");
                }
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
        if receipt.len() != RECEIPT_LEN
            || !receipt.starts_with(RECEIPT)
            || receipt[6..38] != self.hash()
            || &receipt[38..70] != self.key()
        {
            return Err("receipt does not match pinned readiness request and replica");
        }
        let key = VerifyingKey::from_bytes(self.key().try_into().map_err(|_| "invalid key")?)
            .map_err(|_| "invalid key")?;
        let signature = Signature::from_bytes(
            receipt[70..]
                .try_into()
                .map_err(|_| "invalid receipt signature")?,
        );
        key.verify_strict(&transcript(&receipt[..70]), &signature)
            .map_err(|_| "invalid readiness signature")
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut bytes = b"DecentralHost/ReplicaRotation/readiness/v1\x00".to_vec();
    bytes.extend_from_slice(body);
    bytes
}

pub(super) fn read(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read readiness record")?;
    if bytes.len() > max {
        return Err("readiness record exceeds limit");
    }
    Ok(bytes)
}

pub(super) fn verify_file(request: &Request, path: &Path) -> Result<(), &'static str> {
    request.verify(&read(path, RECEIPT_LEN)?)
}

pub(super) fn hash_arg(value: &std::ffi::OsStr) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value.to_str().ok_or("invalid hex argument")?, &mut bytes)
        .map_err(|_| "expected 64 hex characters")?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report(data: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 243 + 105];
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
        let data = vec![17; 216];
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let other = SigningKey::generate(&mut rand_crypto::rng());
        let make = || {
            Request::from_verified_report(
                &report(&data),
                [3; 32],
                [4; 32],
                7,
                key.verifying_key().to_bytes(),
            )
            .unwrap()
        };
        let request = make();
        assert!(request.attest(&key, dir.path()).is_err());
        let path = dir.path().join(format!("{}.dhdr", hex::encode([2u8; 32])));
        crate::owner_file_access::publish_new_private(&path, &data).unwrap();
        assert!(request.attest(&other, dir.path()).is_err());
        let receipt = request.attest(&key, dir.path()).unwrap();
        request.verify(&receipt).unwrap();
        assert!(make().verify(&receipt).is_err());
        let mut bad = receipt.clone();
        bad[RECEIPT_LEN - 1] ^= 1;
        assert!(request.verify(&bad).is_err());
        std::fs::write(path, vec![18; 216]).unwrap();
        assert!(request.attest(&key, dir.path()).is_err());
    }

    #[test]
    fn request_parser_rejects_duplicate_entries_and_wrong_pin() {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let request = Request::from_verified_report(
            &report(&[0; 216]),
            [3; 32],
            [4; 32],
            7,
            key.verifying_key().to_bytes(),
        )
        .unwrap();
        let mut duplicate = request.bytes.clone();
        duplicate[178..182].copy_from_slice(&2u32.to_be_bytes());
        duplicate.extend_from_slice(&request.bytes[HEADER..]);
        assert!(Request::parse(duplicate).is_err());
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("request.dhrq");
        crate::owner_file_access::publish_new_private(&path, request.bytes()).unwrap();
        assert!(Request::load(&path, &request.hash()).is_ok());
        assert!(Request::load(&path, &[0; 32]).is_err());
    }
}

/// Pre-transfer candidate consent and proof of possession. Separate from
/// post-storage readiness: no inventory, storage receipt or grant is issued.
pub(crate) mod repair_candidate {
    use ed25519_dalek::{Signature, VerifyingKey};
    use libp2p::{
        identity::{ed25519, Keypair, PublicKey},
        PeerId,
    };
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
            let raw = public
                .try_into_ed25519()
                .map_err(|_| "candidate must have an Ed25519 key")?
                .to_bytes();
            let mut nonce = [0; 32];
            OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|_| "challenge entropy unavailable")?;
            let deadline = now
                .checked_add(TTL)
                .ok_or("challenge deadline overflow")?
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
            if !bytes.starts_with(MAGIC) || bytes[6..38] == [0; 32] || bytes[70..102] == [0; 32] {
                return Err("invalid candidate challenge");
            }
            let result = Self { bytes };
            result.key()?;
            result.live(now)?;
            Ok(result)
        }

        pub(crate) fn bytes(&self) -> &[u8; LEN] {
            &self.bytes
        }
        pub(crate) fn hash(&self) -> [u8; 32] {
            *blake3::hash(&self.bytes).as_bytes()
        }
        fn issued(&self) -> u64 {
            u64::from_be_bytes(self.bytes[102..110].try_into().unwrap())
        }
        fn deadline(&self) -> u64 {
            u64::from_be_bytes(self.bytes[110..118].try_into().unwrap())
        }
        fn live(&self, now: u64) -> Result<(), &'static str> {
            let issued = self.issued();
            let deadline = self.deadline();
            if issued == 0
                || deadline <= issued
                || deadline - issued > TTL
                || now < issued
                || now >= deadline
            {
                return Err("expired or invalid candidate challenge");
            }
            Ok(())
        }

        fn key(&self) -> Result<VerifyingKey, &'static str> {
            let key = VerifyingKey::from_bytes(self.bytes[38..70].try_into().unwrap())
                .map_err(|_| "invalid candidate signing key")?;
            if key.is_weak() {
                return Err("weak candidate signing key");
            }
            Ok(key)
        }

        pub(crate) fn peer(&self) -> Result<PeerId, &'static str> {
            let key = ed25519::PublicKey::try_from_bytes(&self.bytes[38..70])
                .map_err(|_| "invalid candidate signing key")?;
            Ok(PublicKey::from(key).to_peer_id())
        }

        pub(crate) fn check_context(
            &self,
            pin: &[u8; 32],
            authorization: &[u8; 32],
            candidate: &PeerId,
            authorization_issued: u64,
            authorization_deadline: u64,
            now: u64,
        ) -> Result<(), &'static str> {
            self.live(now)?;
            if &self.hash() != pin
                || &self.bytes[6..38] != authorization.as_slice()
                || &self.peer()? != candidate
                || self.issued() < authorization_issued
                || self.deadline() > authorization_deadline
            {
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
            let signature: [u8; 64] = key
                .sign(&self.transcript())
                .map_err(|_| "cannot sign candidate challenge")?
                .try_into()
                .map_err(|_| "invalid candidate signature size")?;
            self.verify(&signature, now)?;
            Ok(signature)
        }

        pub(crate) fn verify(&self, signature: &[u8; 64], now: u64) -> Result<(), &'static str> {
            self.live(now)?;
            self.key()?
                .verify_strict(&self.transcript(), &Signature::from_bytes(signature))
                .map_err(|_| "invalid candidate consent signature")
        }
    }

    // Signed claim of a bounded, local disk check, not a reservation or a
    // proof that a potentially dishonest candidate actually ran the check.
    const CAPACITY_MAGIC: &[u8; 6] = b"DHCP\0\x01";
    const CAPACITY_DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/capacity-probe/v1\0";
    const CAPACITY_BODY: usize = 6 + 32 + 4 + 8 + 8;
    pub(crate) const CAPACITY_LEN: usize = CAPACITY_BODY + 64;

    fn checked_size(length: u32) -> Result<usize, &'static str> {
        let n = length as usize;
        if !(crate::dhdr_format::HEADER_LEN + 16..=crate::dhdr_format::MAX_RECORD).contains(&n) {
            return Err("invalid capacity probe record length");
        }
        Ok(n)
    }

    fn capacity_body(
        challenge: &Challenge,
        length: u32,
        available: u64,
        observed: u64,
    ) -> Result<[u8; CAPACITY_BODY], &'static str> {
        checked_size(length)?;
        challenge.live(observed)?;
        if available < u64::from(length) {
            return Err("insufficient reported free space after write probe");
        }
        let mut bytes = [0; CAPACITY_BODY];
        bytes[..6].copy_from_slice(CAPACITY_MAGIC);
        bytes[6..38].copy_from_slice(&challenge.hash());
        bytes[38..42].copy_from_slice(&length.to_be_bytes());
        bytes[42..50].copy_from_slice(&available.to_be_bytes());
        bytes[50..58].copy_from_slice(&observed.to_be_bytes());
        Ok(bytes)
    }

    fn capacity_message(body: &[u8]) -> Vec<u8> {
        [CAPACITY_DOMAIN, body].concat()
    }

    fn sign_capacity(
        challenge: &Challenge,
        key: &Keypair,
        length: u32,
        available: u64,
        observed: u64,
    ) -> Result<[u8; CAPACITY_LEN], &'static str> {
        if key.public().to_peer_id() != challenge.peer()? {
            return Err("capacity probe targets a different node");
        }
        let body = capacity_body(challenge, length, available, observed)?;
        let signature = key
            .sign(&capacity_message(&body))
            .map_err(|_| "cannot sign capacity probe")?;
        if signature.len() != 64 {
            return Err("invalid capacity signature size");
        }
        let mut proof = [0; CAPACITY_LEN];
        proof[..CAPACITY_BODY].copy_from_slice(&body);
        proof[CAPACITY_BODY..].copy_from_slice(&signature);
        verify_capacity(challenge, length, &proof, observed)?;
        Ok(proof)
    }

    pub(crate) fn verify_capacity(
        challenge: &Challenge,
        expected_length: u32,
        proof: &[u8; CAPACITY_LEN],
        now: u64,
    ) -> Result<(), &'static str> {
        challenge.live(now)?;
        let available = u64::from_be_bytes(proof[42..50].try_into().unwrap());
        let observed = u64::from_be_bytes(proof[50..58].try_into().unwrap());
        if observed > now
            || proof[..CAPACITY_BODY]
                != capacity_body(challenge, expected_length, available, observed)?
        {
            return Err("capacity proof differs from trusted challenge, size or time");
        }
        let signature = Signature::from_bytes(proof[CAPACITY_BODY..].try_into().unwrap());
        challenge
            .key()?
            .verify_strict(&capacity_message(&proof[..CAPACITY_BODY]), &signature)
            .map_err(|_| "invalid candidate capacity signature")
    }

    #[cfg(target_os = "linux")]
    fn available_space(directory: &std::path::Path) -> Result<u64, &'static str> {
        use std::os::fd::AsRawFd;
        let handle =
            crate::owner_file_access::check_private_parent(&directory.join("capacity-check"))?;
        let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: handle is a checked open directory; fstatvfs writes info on success.
        if unsafe { libc::fstatvfs(handle.as_raw_fd(), info.as_mut_ptr()) } != 0 {
            return Err("cannot query free bytes on candidate filesystem");
        }
        let info = unsafe { info.assume_init() };
        (info.f_bavail as u64)
            .checked_mul(info.f_frsize as u64)
            .ok_or("candidate free-space overflow")
    }

    #[cfg(windows)]
    fn available_space(directory: &std::path::Path) -> Result<u64, &'static str> {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "Kernel32")]
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                path: *const u16,
                available: *mut u64,
                total: *mut u64,
                free: *mut u64,
            ) -> i32;
        }
        let guard =
            crate::owner_file_access::check_private_parent(&directory.join("capacity-check"))?;
        let path = guard
            .path()
            .parent()
            .ok_or("missing checked capacity directory")?;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err("invalid capacity directory");
        }
        wide.push(0);
        let mut available = 0u64;
        // SAFETY: NUL-terminated checked directory path and valid output pointer.
        if unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err("cannot query free bytes on candidate volume");
        }
        Ok(available)
    }

    // Only use a dedicated existing empty private probe directory. The
    // actual write is bounded to one DHDR and uses the existing checked,
    // synced, exclusive publisher. Same-account mutation is out of scope.
    #[cfg(any(windows, target_os = "linux"))]
    fn probe_directory(directory: &std::path::Path, length: u32) -> Result<u64, &'static str> {
        use std::io::Read;
        let size = checked_size(length)?;
        let _guard =
            crate::owner_file_access::check_private_parent(&directory.join("capacity-check"))?;
        if std::fs::read_dir(directory)
            .map_err(|_| "cannot inspect candidate probe directory")?
            .next()
            .is_some()
        {
            return Err("capacity probe directory must be empty");
        }
        let required = u64::from(length)
            .checked_mul(2)
            .ok_or("capacity probe size overflow")?;
        if available_space(directory)? < required {
            return Err("insufficient free bytes for write probe and payload");
        }
        let mut nonce = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| "probe name entropy unavailable")?;
        let mut bytes = vec![0u8; size];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "probe data entropy unavailable")?;
        let path = directory.join(format!("capacity-{}.probe", hex::encode(nonce)));
        crate::owner_file_access::publish_new_private(&path, &bytes)?;
        // Only remove this exact newly published probe; never a pre-existing
        // file, journal or arbitrary caller-supplied path.
        let result = (|| {
            let mut observed = Vec::new();
            crate::owner_file_access::open_regular(&path, true)?
                .take(size as u64 + 1)
                .read_to_end(&mut observed)
                .map_err(|_| "cannot read back capacity probe")?;
            if observed != bytes {
                return Err("capacity write probe differs on readback");
            }
            let available = available_space(directory)?;
            if available < u64::from(length) {
                return Err("insufficient free bytes after probe write");
            }
            Ok(available)
        })();
        std::fs::remove_file(&path)
            .map_err(|_| "cannot remove capacity probe; inspect private directory")?;
        result
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn probe_and_sign(
        challenge: &Challenge,
        key: &Keypair,
        directory: &std::path::Path,
        length: u32,
    ) -> Result<[u8; CAPACITY_LEN], &'static str> {
        let now = crate::replica_lab::clock()?;
        challenge.live(now)?;
        if key.public().to_peer_id() != challenge.peer()? {
            return Err("capacity probe targets a different node");
        }
        let available = probe_directory(directory, length)?;
        sign_capacity(
            challenge,
            key,
            length,
            available,
            crate::replica_lab::clock()?,
        )
    }

    #[cfg(test)]
    mod capacity_tests {
        use super::*;

        #[test]
        fn capacity_proof_requires_exact_size_challenge_node_and_current_time() {
            let key = Keypair::generate_ed25519();
            let peer = key.public().to_peer_id();
            let c = Challenge::new([1; 32], peer, 100, 140).unwrap();
            let size = (crate::dhdr_format::HEADER_LEN + 16) as u32;
            let proof = sign_capacity(&c, &key, size, size as u64, 101).unwrap();
            verify_capacity(&c, size, &proof, 102).unwrap();
            assert!(verify_capacity(&c, size + 1, &proof, 102).is_err());
            assert!(verify_capacity(&c, size, &proof, 100).is_err());
            assert!(verify_capacity(&c, size, &proof, 140).is_err());
            assert!(sign_capacity(&c, &key, size, size as u64 - 1, 101).is_err());
            assert!(sign_capacity(&c, &key, 0, u64::MAX, 101).is_err());
            assert!(sign_capacity(&c, &key, u32::MAX, u64::MAX, 101).is_err());
            assert!(sign_capacity(&c, &Keypair::generate_ed25519(), size, u64::MAX, 101).is_err());
            let other = Challenge::new([1; 32], peer, 100, 140).unwrap();
            assert!(verify_capacity(&other, size, &proof, 102).is_err());
            for index in [0, 6, 38, 42, 50, CAPACITY_LEN - 1] {
                let mut bad = proof;
                bad[index] ^= 1;
                assert!(verify_capacity(&c, size, &bad, 102).is_err());
            }
        }

        #[cfg(any(windows, target_os = "linux"))]
        #[test]
        fn real_private_write_probe_leaves_no_file_and_preserves_existing_data() {
            let dir = crate::owner_file_access::private_test_dir();
            let size = (crate::dhdr_format::HEADER_LEN + 16) as u32;
            assert!(probe_directory(dir.path(), size).unwrap() >= size as u64);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
            let existing = dir.path().join("keep");
            crate::owner_file_access::publish_new_private(&existing, b"preserve").unwrap();
            assert!(probe_directory(dir.path(), size).is_err());
            assert_eq!(std::fs::read(existing).unwrap(), b"preserve");
            assert!(probe_directory(dir.path(), u32::MAX).is_err());
        }
    }

    /// A single bounded, persistent laboratory allocation per protected node.
    /// The file is never a workload record and is not accepted by transfer code.
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) mod reservation {
        use super::*;
        use crate::process_lock::ProcessLock;
        use std::{io::Read, path::Path};

        const MAGIC: &[u8; 6] = b"DHPS\0\x01";
        const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/reservation/v1\0";
        const BODY: usize = 6 + 32 + 4 + 8 + 32;
        pub(crate) const PROOF_LEN: usize = BODY + 64;
        const RECORD_HEADER: usize = LEN + PROOF_LEN;
        const LOCK: &str = "reservation.lock";
        const SLOT: &str = "reservation.dhps";
        const HEADROOM: u64 = 1024 * 1024;

        fn message(body: &[u8]) -> Vec<u8> {
            [DOMAIN, body].concat()
        }

        fn sign_proof(
            challenge: &Challenge,
            key: &Keypair,
            length: u32,
            padding_hash: &[u8; 32],
            observed: u64,
        ) -> Result<[u8; PROOF_LEN], &'static str> {
            checked_size(length)?;
            challenge.live(observed)?;
            if key.public().to_peer_id() != challenge.peer()? || padding_hash == &[0; 32] {
                return Err("invalid reservation signer or padding commitment");
            }
            let mut proof = [0; PROOF_LEN];
            proof[..6].copy_from_slice(MAGIC);
            proof[6..38].copy_from_slice(&challenge.hash());
            proof[38..42].copy_from_slice(&length.to_be_bytes());
            proof[42..50].copy_from_slice(&observed.to_be_bytes());
            proof[50..82].copy_from_slice(padding_hash);
            let signature = key
                .sign(&message(&proof[..BODY]))
                .map_err(|_| "cannot sign reservation")?;
            if signature.len() != 64 {
                return Err("invalid reservation signature size");
            }
            proof[BODY..].copy_from_slice(&signature);
            verify(challenge, length, &proof, observed)?;
            Ok(proof)
        }

        pub(crate) fn verify(
            challenge: &Challenge,
            length: u32,
            proof: &[u8; PROOF_LEN],
            now: u64,
        ) -> Result<(), &'static str> {
            checked_size(length)?;
            challenge.live(now)?;
            let observed = u64::from_be_bytes(proof[42..50].try_into().unwrap());
            challenge.live(observed)?;
            if observed > now
                || !proof.starts_with(MAGIC)
                || proof[6..38] != challenge.hash()
                || proof[38..42] != length.to_be_bytes()
                || proof[50..82] == [0; 32]
            {
                return Err("reservation differs from pinned challenge, length or time");
            }
            let signature = Signature::from_bytes(proof[BODY..].try_into().unwrap());
            challenge
                .key()?
                .verify_strict(&message(&proof[..BODY]), &signature)
                .map_err(|_| "invalid reservation signature")
        }

        struct Saved {
            challenge: Challenge,
            proof: [u8; PROOF_LEN],
            length: u32,
            observed: u64,
        }

        // Expired evidence is still authenticated at its original observation
        // time before it may be deleted. No unsigned filenames or timestamps
        // can authorize cleanup.
        fn read_slot(path: &Path, peer: &PeerId) -> Result<Saved, &'static str> {
            let max = RECORD_HEADER + crate::dhdr_format::MAX_RECORD;
            let file = crate::owner_file_access::open_regular(path, true)?;
            let mut bytes = Vec::new();
            file.take(max as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read reservation")?;
            if bytes.len() < RECORD_HEADER || bytes.len() > max {
                return Err("invalid reservation file length");
            }
            let proof: [u8; PROOF_LEN] = bytes[LEN..RECORD_HEADER].try_into().unwrap();
            let observed = u64::from_be_bytes(proof[42..50].try_into().unwrap());
            let length = u32::from_be_bytes(proof[38..42].try_into().unwrap());
            let size = checked_size(length)?;
            let challenge = Challenge::parse(bytes[..LEN].try_into().unwrap(), observed)?;
            if &challenge.peer()? != peer || bytes.len() != RECORD_HEADER + size {
                return Err("reservation belongs to another node or has wrong length");
            }
            verify(&challenge, length, &proof, observed)?;
            if proof[50..82] != *blake3::hash(&bytes[RECORD_HEADER..]).as_bytes() {
                return Err("reservation padding hash mismatch");
            }
            Ok(Saved {
                challenge,
                proof,
                length,
                observed,
            })
        }

        pub(crate) fn initialize(directory: &Path) -> Result<(), &'static str> {
            crate::owner_file_access::init_private_directory(directory)?;
            let _lock = ProcessLock::acquire(&directory.join(LOCK))
                .map_err(|_| "cannot initialize reservation lock")?;
            Ok(())
        }

        fn lock(directory: &Path) -> Result<ProcessLock, &'static str> {
            ProcessLock::acquire_existing(&directory.join(LOCK))
                .map_err(|_| "reservation directory missing, unsafe or busy")
        }

        fn existing(directory: &Path, peer: &PeerId) -> Result<Option<Saved>, &'static str> {
            let mut present = false;
            for entry in std::fs::read_dir(directory)
                .map_err(|_| "cannot enumerate reservation directory")?
            {
                let name = entry
                    .map_err(|_| "cannot inspect reservation entry")?
                    .file_name();
                if name == std::ffi::OsStr::new(LOCK) {
                    continue;
                }
                if name == std::ffi::OsStr::new(SLOT) && !present {
                    present = true;
                } else {
                    return Err(
                        "unexpected reservation entry; inspect manually without deleting evidence",
                    );
                }
            }
            if present {
                Ok(Some(read_slot(&directory.join(SLOT), peer)?))
            } else {
                Ok(None)
            }
        }

        fn reconcile(
            directory: &Path,
            peer: &PeerId,
            now: u64,
        ) -> Result<Option<Saved>, &'static str> {
            if now == 0 {
                return Err("invalid reservation clock");
            }
            let Some(saved) = existing(directory, peer)? else {
                return Ok(None);
            };
            if now < saved.observed {
                return Err("reservation clock moved backwards");
            }
            if now < saved.challenge.deadline() {
                return Ok(Some(saved));
            }
            // Only delete the canonical, authenticated placeholder. All
            // malformed, foreign and unknown files are preserved.
            let _guard = crate::owner_file_access::check_private_parent(&directory.join(SLOT))?;
            std::fs::remove_file(directory.join(SLOT))
                .map_err(|_| "cannot release expired reservation")?;
            #[cfg(target_os = "linux")]
            _guard
                .sync_all()
                .map_err(|_| "reservation removal sync failed; reconcile state")?;
            Ok(None)
        }

        /// Reopens persistent state and releases a verified expired allocation.
        /// True means a live allocation still exists, false means the slot is empty.
        pub(crate) fn sweep(
            directory: &Path,
            peer: &PeerId,
            now: u64,
        ) -> Result<bool, &'static str> {
            let _lock = lock(directory)?;
            Ok(reconcile(directory, peer, now)?.is_some())
        }

        fn reserve_at(
            directory: &Path,
            challenge: &Challenge,
            key: &Keypair,
            length: u32,
            now: u64,
        ) -> Result<[u8; PROOF_LEN], &'static str> {
            challenge.live(now)?;
            let size = checked_size(length)?;
            let peer = challenge.peer()?;
            if peer != key.public().to_peer_id() {
                return Err("reservation targets another node");
            }
            let _lock = lock(directory)?;
            if let Some(saved) = reconcile(directory, &peer, now)? {
                if saved.challenge.bytes() != challenge.bytes() || saved.length != length {
                    return Err("node already has a live reservation");
                }
                verify(challenge, length, &saved.proof, now)?;
                return Ok(saved.proof);
            }

            let needed = (size as u64)
                .checked_add(RECORD_HEADER as u64)
                .and_then(|n| n.checked_add(HEADROOM))
                .ok_or("reservation size overflow")?;
            if available_space(directory)? < needed {
                return Err("insufficient free disk space for reservation");
            }
            let mut padding = vec![0u8; size];
            OsRng
                .try_fill_bytes(&mut padding)
                .map_err(|_| "reservation entropy unavailable")?;
            let proof = sign_proof(
                challenge,
                key,
                length,
                blake3::hash(&padding).as_bytes(),
                now,
            )?;
            let mut bytes = Vec::with_capacity(RECORD_HEADER + size);
            bytes.extend_from_slice(challenge.bytes());
            bytes.extend_from_slice(&proof);
            bytes.extend_from_slice(&padding);
            let path = directory.join(SLOT);
            crate::owner_file_access::publish_new_private(&path, &bytes)?;
            let saved = read_slot(&path, &peer)?;
            if saved.proof != proof {
                return Err("published reservation differs; reconcile retained evidence");
            }
            Ok(proof)
        }

        pub(crate) fn reserve(
            directory: &Path,
            challenge: &Challenge,
            key: &Keypair,
            length: u32,
        ) -> Result<[u8; PROOF_LEN], &'static str> {
            let proof = reserve_at(
                directory,
                challenge,
                key,
                length,
                crate::replica_lab::clock()?,
            )?;
            // If publication crosses the deadline, leave the signed allocation
            // for safe reconciliation instead of reporting a stale success.
            verify(challenge, length, &proof, crate::replica_lab::clock()?)?;
            Ok(proof)
        }

        /// Manual owner-pinned handoff. The pin must be obtained independently
        /// after current DHPA verification; this is not a network bearer grant.
        pub(crate) mod staging {
            use super::*;

            const TICKET_MAGIC: &[u8; 6] = b"DHPT\0\x01";
            const RECEIPT_MAGIC: &[u8; 6] = b"DHPR\0\x01";
            const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/staged-ciphertext/v1\0";
            pub(crate) const TICKET_LEN: usize = 6 + LEN + PROOF_LEN + 32 + 4;
            const RECEIPT_BODY: usize = 6 + 32 + 8;
            pub(crate) const RECEIPT_LEN: usize = RECEIPT_BODY + 64;
            const HEADER: usize = TICKET_LEN + RECEIPT_LEN;
            const STAGED: &str = "staged.dhpt";

            pub(crate) struct Ticket {
                bytes: [u8; TICKET_LEN],
                challenge: Challenge,
                reservation: [u8; PROOF_LEN],
                record: [u8; 32],
                length: u32,
            }

            impl Ticket {
                pub(crate) fn new(
                    challenge: &Challenge,
                    reservation: &[u8; PROOF_LEN],
                    record: [u8; 32],
                    length: u32,
                    now: u64,
                ) -> Result<Self, &'static str> {
                    super::verify(challenge, length, reservation, now)?;
                    if record == [0; 32] {
                        return Err("invalid transfer record hash");
                    }
                    let mut bytes = [0; TICKET_LEN];
                    bytes[..6].copy_from_slice(TICKET_MAGIC);
                    bytes[6..6 + LEN].copy_from_slice(challenge.bytes());
                    bytes[6 + LEN..6 + LEN + PROOF_LEN].copy_from_slice(reservation);
                    bytes[TICKET_LEN - 36..TICKET_LEN - 4].copy_from_slice(&record);
                    bytes[TICKET_LEN - 4..].copy_from_slice(&length.to_be_bytes());
                    Ok(Self {
                        bytes,
                        challenge: Challenge::parse(*challenge.bytes(), now)?,
                        reservation: *reservation,
                        record,
                        length,
                    })
                }

                pub(crate) fn parse(
                    bytes: [u8; TICKET_LEN],
                    pin: &[u8; 32],
                    now: u64,
                ) -> Result<Self, &'static str> {
                    if !bytes.starts_with(TICKET_MAGIC) || blake3::hash(&bytes).as_bytes() != pin {
                        return Err("transfer ticket differs from independent pin");
                    }
                    let challenge = Challenge::parse(bytes[6..6 + LEN].try_into().unwrap(), now)?;
                    let reservation = bytes[6 + LEN..6 + LEN + PROOF_LEN].try_into().unwrap();
                    let record = bytes[TICKET_LEN - 36..TICKET_LEN - 4].try_into().unwrap();
                    let length = u32::from_be_bytes(bytes[TICKET_LEN - 4..].try_into().unwrap());
                    let result = Self::new(&challenge, &reservation, record, length, now)?;
                    if result.bytes != bytes {
                        return Err("noncanonical transfer ticket");
                    }
                    Ok(result)
                }

                pub(crate) fn bytes(&self) -> &[u8; TICKET_LEN] {
                    &self.bytes
                }
                pub(crate) fn hash(&self) -> [u8; 32] {
                    *blake3::hash(&self.bytes).as_bytes()
                }
                pub(crate) fn peer(&self) -> Result<PeerId, &'static str> {
                    self.challenge.peer()
                }

                pub(crate) fn record_hash(&self) -> &[u8; 32] {
                    &self.record
                }
                pub(crate) fn record_len(&self) -> u32 {
                    self.length
                }
                pub(crate) fn require_live(&self, now: u64) -> Result<(), &'static str> {
                    super::verify(&self.challenge, self.length, &self.reservation, now)
                }

                /// Network handoff has a separate independently conveyed pin.
                /// It includes the retained source ticket, exact staging ticket
                /// and source PeerId; the candidate is already inside DHPT.
                pub(crate) fn network_pin(
                    &self,
                    source: &PeerId,
                    source_ticket: &[u8; 32],
                ) -> Result<[u8; 32], &'static str> {
                    if source == &self.peer()? || source_ticket == &[0; 32] {
                        return Err("invalid network repair source");
                    }
                    let mut hash = blake3::Hasher::new();
                    hash.update(b"DecentralHost/ReplicaRepair/network-handoff/v1\0");
                    hash.update(&self.hash());
                    hash.update(source_ticket);
                    let bytes = source.to_bytes();
                    hash.update(&(bytes.len() as u32).to_be_bytes());
                    hash.update(&bytes);
                    Ok(*hash.finalize().as_bytes())
                }

                pub(crate) fn check_record(&self, bytes: &[u8]) -> Result<(), &'static str> {
                    if bytes.len() != checked_size(self.length)?
                        || blake3::hash(bytes).as_bytes() != &self.record
                    {
                        return Err("staged ciphertext differs from approved exact length or hash");
                    }
                    crate::dhdr_format::validate_payload(bytes)?;
                    if bytes[46] != 0 {
                        return Err("repair staging requires Standard payload");
                    }
                    Ok(())
                }
            }

            fn message(body: &[u8]) -> Vec<u8> {
                [DOMAIN, body].concat()
            }

            fn issue(
                ticket: &Ticket,
                key: &Keypair,
                now: u64,
            ) -> Result<[u8; RECEIPT_LEN], &'static str> {
                ticket.challenge.live(now)?;
                if key.public().to_peer_id() != ticket.peer()? {
                    return Err("staging receipt signer differs from approved candidate");
                }
                let mut receipt = [0; RECEIPT_LEN];
                receipt[..6].copy_from_slice(RECEIPT_MAGIC);
                receipt[6..38].copy_from_slice(&ticket.hash());
                receipt[38..46].copy_from_slice(&now.to_be_bytes());
                let sig = key
                    .sign(&message(&receipt[..RECEIPT_BODY]))
                    .map_err(|_| "cannot sign staging receipt")?;
                if sig.len() != 64 {
                    return Err("invalid staging signature length");
                }
                receipt[RECEIPT_BODY..].copy_from_slice(&sig);
                verify_receipt(ticket, &receipt, now)?;
                Ok(receipt)
            }

            pub(crate) fn verify_receipt(
                ticket: &Ticket,
                receipt: &[u8; RECEIPT_LEN],
                now: u64,
            ) -> Result<(), &'static str> {
                let observed = u64::from_be_bytes(receipt[38..46].try_into().unwrap());
                ticket.challenge.live(now)?;
                super::verify(
                    &ticket.challenge,
                    ticket.length,
                    &ticket.reservation,
                    observed,
                )?;
                if observed > now
                    || !receipt.starts_with(RECEIPT_MAGIC)
                    || receipt[6..38] != ticket.hash()
                {
                    return Err("staging receipt differs from approved ticket or time");
                }
                let sig = Signature::from_bytes(receipt[RECEIPT_BODY..].try_into().unwrap());
                ticket
                    .challenge
                    .key()?
                    .verify_strict(&message(&receipt[..RECEIPT_BODY]), &sig)
                    .map_err(|_| "invalid staging receipt signature")
            }

            fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
                let mut bytes = Vec::new();
                crate::owner_file_access::open_regular(path, true)?
                    .take(max as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "cannot read private staging file")?;
                if bytes.len() > max {
                    return Err("staging file exceeds limit");
                }
                Ok(bytes)
            }

            fn read_staged(
                directory: &Path,
                peer: &PeerId,
            ) -> Result<(Ticket, [u8; RECEIPT_LEN]), &'static str> {
                let bytes = read_bounded(
                    &directory.join(STAGED),
                    HEADER + crate::dhdr_format::MAX_RECORD,
                )?;
                if bytes.len() < HEADER {
                    return Err("truncated staged ciphertext");
                }
                let receipt: [u8; RECEIPT_LEN] = bytes[TICKET_LEN..HEADER].try_into().unwrap();
                let observed = u64::from_be_bytes(receipt[38..46].try_into().unwrap());
                let encoded: [u8; TICKET_LEN] = bytes[..TICKET_LEN].try_into().unwrap();
                let ticket = Ticket::parse(encoded, blake3::hash(&encoded).as_bytes(), observed)?;
                if &ticket.peer()? != peer {
                    return Err("staging record belongs to another node");
                }
                verify_receipt(&ticket, &receipt, observed)?;
                ticket.check_record(&bytes[HEADER..])?;
                Ok((ticket, receipt))
            }

            // Recognize only the canonical files; never adopt pending or
            // unrelated entries. The reservation lock is held by the caller.
            fn layout(directory: &Path) -> Result<(bool, bool), &'static str> {
                let mut slot = false;
                let mut staged = false;
                for entry in std::fs::read_dir(directory)
                    .map_err(|_| "cannot enumerate staging directory")?
                {
                    let name = entry
                        .map_err(|_| "cannot inspect staging entry")?
                        .file_name();
                    match name.to_str() {
                        Some(LOCK) => (),
                        Some(SLOT) if !slot => slot = true,
                        Some(STAGED) if !staged => staged = true,
                        _ => {
                            return Err(
                                "unexpected staging entry; preserve evidence for inspection",
                            )
                        }
                    }
                }
                Ok((slot, staged))
            }

            fn check_slot(directory: &Path, ticket: &Ticket) -> Result<(), &'static str> {
                let saved = read_slot(&directory.join(SLOT), &ticket.peer()?)?;
                if saved.challenge.bytes() != ticket.challenge.bytes()
                    || saved.proof != ticket.reservation
                    || saved.length != ticket.length
                {
                    return Err("staging requires the exact reserved allocation");
                }
                Ok(())
            }

            fn release_matching_slot(
                directory: &Path,
                ticket: &Ticket,
            ) -> Result<(), &'static str> {
                check_slot(directory, ticket)?;
                let _guard = crate::owner_file_access::check_private_parent(&directory.join(SLOT))?;
                std::fs::remove_file(directory.join(SLOT))
                    .map_err(|_| "staging saved but reservation cleanup failed; reconcile")?;
                #[cfg(target_os = "linux")]
                _guard
                    .sync_all()
                    .map_err(|_| "staging cleanup sync failed; reconcile")?;
                Ok(())
            }

            fn stage_at(
                directory: &Path,
                ticket: &Ticket,
                key: &Keypair,
                record: &[u8],
                now: u64,
            ) -> Result<[u8; RECEIPT_LEN], &'static str> {
                ticket.challenge.live(now)?;
                let peer = ticket.peer()?;
                if key.public().to_peer_id() != peer {
                    return Err("staging targets another node");
                }
                ticket.check_record(record)?;
                let _lock = lock(directory)?;
                let (slot, staged) = layout(directory)?;
                if staged {
                    let (old, receipt) = read_staged(directory, &peer)?;
                    if old.bytes != ticket.bytes {
                        return Err("different staging record already exists");
                    }
                    verify_receipt(ticket, &receipt, now)?;
                    if slot {
                        release_matching_slot(directory, ticket)?;
                    }
                    return Ok(receipt);
                }
                if !slot {
                    return Err("no live reservation for staging");
                }
                check_slot(directory, ticket)?;
                // Preserve the placeholder until the new immutable record
                // has been published and reread. This requires temporary
                // extra space; never release capacity to make room first.
                let needed = (record.len() as u64)
                    .checked_add(HEADER as u64)
                    .and_then(|n| n.checked_add(HEADROOM))
                    .ok_or("staging size overflow")?;
                if available_space(directory)? < needed {
                    return Err("insufficient extra space for safe staging");
                }
                let receipt = issue(ticket, key, now)?;
                let mut bytes = Vec::with_capacity(HEADER + record.len());
                bytes.extend_from_slice(ticket.bytes());
                bytes.extend_from_slice(&receipt);
                bytes.extend_from_slice(record);
                crate::owner_file_access::publish_new_private(&directory.join(STAGED), &bytes)?;
                let (saved, stored_receipt) = read_staged(directory, &peer)?;
                if saved.bytes != ticket.bytes || stored_receipt != receipt {
                    return Err("staging readback differs; preserve evidence");
                }
                release_matching_slot(directory, ticket)?;
                Ok(receipt)
            }

            /// Read-only preflight before sending READY on an authenticated
            /// connection. stage_at repeats all checks under the same lock
            /// before publishing, so this is not a reservation lease.
            pub(crate) fn preflight(
                directory: &Path,
                ticket: &Ticket,
                now: u64,
            ) -> Result<(), &'static str> {
                ticket.require_live(now)?;
                let _lock = lock(directory)?;
                let (slot, staged) = layout(directory)?;
                if staged {
                    let (old, receipt) = read_staged(directory, &ticket.peer()?)?;
                    if old.bytes != ticket.bytes {
                        return Err("different staging record already exists");
                    }
                    verify_receipt(ticket, &receipt, now)?;
                    if slot {
                        check_slot(directory, ticket)?;
                    }
                    return Ok(());
                }
                if !slot {
                    return Err("no live reservation for staging");
                }
                check_slot(directory, ticket)
            }

            pub(crate) fn stage_bytes(
                directory: &Path,
                ticket: &Ticket,
                key: &Keypair,
                record: &[u8],
            ) -> Result<[u8; RECEIPT_LEN], &'static str> {
                let receipt =
                    stage_at(directory, ticket, key, record, crate::replica_lab::clock()?)?;
                verify_receipt(ticket, &receipt, crate::replica_lab::clock()?)?;
                Ok(receipt)
            }

            pub(crate) fn stage(
                directory: &Path,
                ticket: &Ticket,
                key: &Keypair,
                input: &Path,
            ) -> Result<[u8; RECEIPT_LEN], &'static str> {
                let record = read_bounded(input, checked_size(ticket.length)?)?;
                stage_bytes(directory, ticket, key, &record)
            }

            /// Recover a committed staging receipt even after expiry. This
            /// authenticates historical bytes only, never current permission.
            /// Cleanup is allowed only for a matching signed placeholder.
            pub(crate) fn recover(
                directory: &Path,
                peer: &PeerId,
                pin: &[u8; 32],
            ) -> Result<[u8; RECEIPT_LEN], &'static str> {
                let _lock = lock(directory)?;
                let (slot, staged) = layout(directory)?;
                if !staged {
                    return Err("no staged ciphertext to recover");
                }
                let (ticket, receipt) = read_staged(directory, peer)?;
                if &ticket.hash() != pin {
                    return Err("staged record differs from independent ticket pin");
                }
                if slot {
                    release_matching_slot(directory, &ticket)?;
                }
                Ok(receipt)
            }

            /// Fresh read-only attestation of an already staged repair. This
            /// deliberately cannot renew DHPA, issue grants or change membership.
            pub(crate) mod fresh {
                use super::*;
                use std::ffi::{OsStr, OsString};

                const Q: &[u8; 6] = b"DHRY\0\x01";
                const A: &[u8; 6] = b"DHRZ\0\x01";
                const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/fresh-staging-read/v1\0";
                const TTL: u64 = 60;
                pub(crate) const Q_LEN: usize = 6 + 32 * 4 + 16;
                const A_BODY: usize = 6 + 32 + 8;
                pub(crate) const A_LEN: usize = A_BODY + 64;
                const USAGE: &str = "expected --ticket <DHPT> --expect-ticket <hash> --receipt <DHPR> --expect-peer-id <peer> [--challenge <DHRY> --expect-challenge <hash> --response <DHRZ>]";

                struct Request([u8; Q_LEN]);

                impl Request {
                    fn new(
                        ticket: &Ticket,
                        receipt: &[u8; RECEIPT_LEN],
                        now: u64,
                    ) -> Result<Self, &'static str> {
                        let mut nonce = [0; 32];
                        OsRng
                            .try_fill_bytes(&mut nonce)
                            .map_err(|_| "fresh readiness entropy unavailable")?;
                        let mut bytes = [0; Q_LEN];
                        bytes[..6].copy_from_slice(Q);
                        bytes[6..38].copy_from_slice(&ticket.hash());
                        bytes[38..70].copy_from_slice(blake3::hash(receipt).as_bytes());
                        bytes[70..102].copy_from_slice(ticket.challenge.key()?.as_bytes());
                        bytes[102..134].copy_from_slice(&nonce);
                        bytes[134..142].copy_from_slice(&now.to_be_bytes());
                        bytes[142..150].copy_from_slice(
                            &now.checked_add(TTL)
                                .ok_or("readiness deadline overflow")?
                                .to_be_bytes(),
                        );
                        let request = Self::parse(bytes, blake3::hash(&bytes).as_bytes(), now)?;
                        request.check(ticket, receipt, now)?;
                        Ok(request)
                    }
                    fn hash(&self) -> [u8; 32] {
                        *blake3::hash(&self.0).as_bytes()
                    }
                    fn issued(&self) -> u64 {
                        u64::from_be_bytes(self.0[134..142].try_into().unwrap())
                    }
                    fn live(&self, now: u64) -> Result<(), &'static str> {
                        let issued = self.issued();
                        let deadline = u64::from_be_bytes(self.0[142..150].try_into().unwrap());
                        if issued == 0
                            || deadline.checked_sub(issued) != Some(TTL)
                            || now < issued
                            || now >= deadline
                        {
                            return Err("expired or invalid fresh readiness challenge");
                        }
                        Ok(())
                    }
                    fn parse(
                        bytes: [u8; Q_LEN],
                        pin: &[u8; 32],
                        now: u64,
                    ) -> Result<Self, &'static str> {
                        if !bytes.starts_with(Q)
                            || blake3::hash(&bytes).as_bytes() != pin
                            || bytes[6..38] == [0; 32]
                            || bytes[38..70] == [0; 32]
                            || bytes[102..134] == [0; 32]
                        {
                            return Err("invalid fresh readiness challenge or independent pin");
                        }
                        let key = VerifyingKey::from_bytes(bytes[70..102].try_into().unwrap())
                            .map_err(|_| "invalid readiness key")?;
                        if key.is_weak() {
                            return Err("weak readiness key");
                        }
                        let request = Self(bytes);
                        request.live(now)?;
                        Ok(request)
                    }
                    fn check(
                        &self,
                        ticket: &Ticket,
                        receipt: &[u8; RECEIPT_LEN],
                        now: u64,
                    ) -> Result<(), &'static str> {
                        self.live(now)?;
                        let observed = u64::from_be_bytes(receipt[38..46].try_into().unwrap());
                        verify_receipt(ticket, receipt, observed)?;
                        if self.issued() < observed
                            || self.0[6..38] != ticket.hash()
                            || self.0[38..70] != *blake3::hash(receipt).as_bytes()
                            || self.0[70..102] != *ticket.challenge.key()?.as_bytes()
                        {
                            return Err("fresh readiness challenge differs from historical staging evidence");
                        }
                        Ok(())
                    }
                    fn verify(
                        &self,
                        ticket: &Ticket,
                        receipt: &[u8; RECEIPT_LEN],
                        response: &[u8; A_LEN],
                        now: u64,
                    ) -> Result<(), &'static str> {
                        self.check(ticket, receipt, now)?;
                        let observed = u64::from_be_bytes(response[38..46].try_into().unwrap());
                        self.live(observed)?;
                        if !response.starts_with(A)
                            || response[6..38] != self.hash()
                            || observed > now
                        {
                            return Err("fresh readiness response differs from challenge or time");
                        }
                        let sig = Signature::from_bytes(response[A_BODY..].try_into().unwrap());
                        ticket
                            .challenge
                            .key()?
                            .verify_strict(&[DOMAIN, &response[..A_BODY]].concat(), &sig)
                            .map_err(|_| "invalid fresh readiness signature")
                    }
                }

                /// Return the verified observation and original deadline to the
                /// owner-only transition preparation path. No renewal or grant.
                pub(crate) fn verify_bound(
                    ticket: &Ticket,
                    receipt: &[u8; RECEIPT_LEN],
                    challenge: [u8; Q_LEN],
                    pin: &[u8; 32],
                    response: &[u8; A_LEN],
                    now: u64,
                ) -> Result<(u64, u64), &'static str> {
                    let request = Request::parse(challenge, pin, now)?;
                    request.verify(ticket, receipt, response, now)?;
                    Ok((
                        u64::from_be_bytes(response[38..46].try_into().unwrap()),
                        u64::from_be_bytes(challenge[142..150].try_into().unwrap()),
                    ))
                }

                fn attest(
                    directory: &Path,
                    key: &Keypair,
                    request: &Request,
                    stage_pin: &[u8; 32],
                    clock: impl Fn() -> Result<u64, &'static str>,
                ) -> Result<[u8; A_LEN], &'static str> {
                    request.live(clock()?)?;
                    if &request.0[6..38] != stage_pin.as_slice() {
                        return Err("fresh readiness differs from independent staging pin");
                    }
                    let _lock = lock(directory)?;
                    let (slot, staged) = layout(directory)?;
                    if slot || !staged {
                        return Err("staging not fully reconciled; preserve evidence");
                    }
                    // Read and authenticate the complete immutable bundle under the lock.
                    let (ticket, receipt) = read_staged(directory, &key.public().to_peer_id())?;
                    let now = clock()?;
                    request.check(&ticket, &receipt, now)?;
                    let mut response = [0; A_LEN];
                    response[..6].copy_from_slice(A);
                    response[6..38].copy_from_slice(&request.hash());
                    response[38..46].copy_from_slice(&now.to_be_bytes());
                    let sig = key
                        .sign(&[DOMAIN, &response[..A_BODY]].concat())
                        .map_err(|_| "cannot sign fresh readiness")?;
                    if sig.len() != 64 {
                        return Err("invalid fresh readiness signature length");
                    }
                    response[A_BODY..].copy_from_slice(&sig);
                    request.verify(&ticket, &receipt, &response, clock()?)?;
                    Ok(response)
                }

                fn field(
                    args: &mut impl Iterator<Item = OsString>,
                    name: &str,
                ) -> Result<OsString, &'static str> {
                    if args.next().as_deref() != Some(OsStr::new(name)) {
                        return Err(USAGE);
                    }
                    args.next().ok_or(USAGE)
                }

                pub(crate) fn owner(
                    mut args: impl Iterator<Item = OsString>,
                    create: bool,
                ) -> Result<(), &'static str> {
                    let encoded = decode::<TICKET_LEN>(&field(&mut args, "--ticket")?)?;
                    let pin = decode::<32>(&field(&mut args, "--expect-ticket")?)?;
                    let receipt = decode::<RECEIPT_LEN>(&field(&mut args, "--receipt")?)?;
                    let peer: PeerId = field(&mut args, "--expect-peer-id")?
                        .to_str()
                        .ok_or(USAGE)?
                        .parse()
                        .map_err(|_| "invalid expected PeerId")?;
                    let observed = u64::from_be_bytes(receipt[38..46].try_into().unwrap());
                    let ticket = Ticket::parse(encoded, &pin, observed)?;
                    verify_receipt(&ticket, &receipt, observed)?;
                    if ticket.peer()? != peer {
                        return Err("historical staging targets a different candidate");
                    }
                    let now = crate::replica_lab::clock()?;
                    if create {
                        if args.next().is_some() {
                            return Err(USAGE);
                        }
                        let request = Request::new(&ticket, &receipt, now)?;
                        println!("Fresh staging challenge: {}", hex::encode(request.0));
                        println!(
                            "Retain independently: fresh staging challenge BLAKE3 {}",
                            hex::encode(request.hash())
                        );
                    } else {
                        let challenge = decode::<Q_LEN>(&field(&mut args, "--challenge")?)?;
                        let challenge_pin = decode::<32>(&field(&mut args, "--expect-challenge")?)?;
                        let response = decode::<A_LEN>(&field(&mut args, "--response")?)?;
                        if args.next().is_some() {
                            return Err(USAGE);
                        }
                        Request::parse(challenge, &challenge_pin, now)?
                            .verify(&ticket, &receipt, &response, now)?;
                        println!("Fresh staging read signature verified. No authorization or membership transition.");
                    }
                    Ok(())
                }

                pub(crate) fn node(
                    directory: &Path,
                    key: &Keypair,
                    mut args: impl Iterator<Item = OsString>,
                ) -> Result<(), &'static str> {
                    let stage_pin = decode::<32>(&field(&mut args, "--expect-ticket")?)?;
                    let challenge = decode::<Q_LEN>(&field(&mut args, "--challenge")?)?;
                    let pin = decode::<32>(&field(&mut args, "--expect-challenge")?)?;
                    if args.next().is_some() {
                        return Err(USAGE);
                    }
                    let request = Request::parse(challenge, &pin, crate::replica_lab::clock()?)?;
                    let response = attest(
                        directory,
                        key,
                        &request,
                        &stage_pin,
                        crate::replica_lab::clock,
                    )?;
                    println!("Fresh staging read response: {}", hex::encode(response));
                    println!(
                        "Signed local read claim only; no authorization, admission or activation."
                    );
                    Ok(())
                }

                #[cfg(test)]
                mod tests {
                    use super::*;
                    #[test]
                    fn fresh_read_after_expiry_rejects_replay_tampering_and_wrong_context() {
                        let base = crate::owner_file_access::private_test_dir();
                        let dir = base.path().join("reservation");
                        initialize(&dir).unwrap();
                        let key = Keypair::generate_ed25519();
                        let peer = key.public().to_peer_id();
                        let challenge = Challenge::new([1; 32], peer, 100, 140).unwrap();
                        let mut data = vec![0u8; crate::dhdr_format::HEADER_LEN + 16];
                        data[..6].copy_from_slice(crate::dhdr_format::MAGIC);
                        data[6..38].fill(1);
                        data[38..46].copy_from_slice(&1u64.to_be_bytes());
                        data[47..79].fill(2);
                        data[79] = 1;
                        data[88..120].fill(3);
                        data[120..152].fill(4);
                        let proof =
                            reserve_at(&dir, &challenge, &key, data.len() as u32, 101).unwrap();
                        let ticket = Ticket::new(
                            &challenge,
                            &proof,
                            *blake3::hash(&data).as_bytes(),
                            data.len() as u32,
                            102,
                        )
                        .unwrap();
                        let receipt = stage_at(&dir, &ticket, &key, &data, 103).unwrap();
                        let before = std::fs::read(dir.join(STAGED)).unwrap();
                        let request = Request::new(&ticket, &receipt, 1000).unwrap();
                        let response =
                            attest(&dir, &key, &request, &ticket.hash(), || Ok(1001)).unwrap();
                        assert!(request.verify(&ticket, &receipt, &response, 1001).is_ok());
                        assert!(request.verify(&ticket, &receipt, &response, 1060).is_err());
                        let another = Request::new(&ticket, &receipt, 1000).unwrap();
                        assert!(another.verify(&ticket, &receipt, &response, 1001).is_err());
                        assert!(request.verify(&ticket, &receipt, &response, 1000).is_err());
                        let mut bad = response;
                        bad[A_LEN - 1] ^= 1;
                        assert!(request.verify(&ticket, &receipt, &bad, 1001).is_err());
                        assert!(Request::parse(request.0, &[0; 32], 1001).is_err());
                        assert!(attest(&dir, &key, &request, &[0; 32], || Ok(1001)).is_err());
                        assert!(attest(
                            &dir,
                            &Keypair::generate_ed25519(),
                            &request,
                            &ticket.hash(),
                            || Ok(1001)
                        )
                        .is_err());
                        assert_eq!(std::fs::read(dir.join(STAGED)).unwrap(), before);
                        let mut corrupt = before;
                        *corrupt.last_mut().unwrap() ^= 1;
                        std::fs::write(dir.join(STAGED), &corrupt).unwrap();
                        assert!(attest(&dir, &key, &request, &ticket.hash(), || Ok(1001)).is_err());
                        assert_eq!(std::fs::read(dir.join(STAGED)).unwrap(), corrupt);
                    }
                }
            }

            #[cfg(test)]
            mod tests {
                use super::*;

                fn record() -> Vec<u8> {
                    let mut data = vec![0u8; crate::dhdr_format::HEADER_LEN + 16];
                    data[..6].copy_from_slice(crate::dhdr_format::MAGIC);
                    data[6..38].fill(1);
                    data[38..46].copy_from_slice(&1u64.to_be_bytes());
                    data[47..79].fill(2);
                    data[79] = 1;
                    data[88..120].fill(3);
                    data[120..152].fill(4);
                    data
                }

                #[test]
                fn staging_consumes_only_matching_reserve_and_retries_without_overwriting() {
                    let base = crate::owner_file_access::private_test_dir();
                    let dir = base.path().join("reservation");
                    initialize(&dir).unwrap();
                    let key = Keypair::generate_ed25519();
                    let peer = key.public().to_peer_id();
                    let challenge = Challenge::new([1; 32], peer, 100, 140).unwrap();
                    let data = record();
                    let proof = reserve_at(&dir, &challenge, &key, data.len() as u32, 101).unwrap();
                    let ticket = Ticket::new(
                        &challenge,
                        &proof,
                        *blake3::hash(&data).as_bytes(),
                        data.len() as u32,
                        102,
                    )
                    .unwrap();
                    let mut altered = data.clone();
                    *altered.last_mut().unwrap() ^= 1;
                    assert!(stage_at(&dir, &ticket, &key, &altered, 103).is_err());
                    assert!(
                        stage_at(&dir, &ticket, &Keypair::generate_ed25519(), &data, 103).is_err()
                    );
                    assert!(stage_at(&dir, &ticket, &key, &data, 140).is_err());
                    assert!(dir.join(SLOT).exists());
                    // Preserve a copy to simulate the commit-before-cleanup crash window.
                    let placeholder = std::fs::read(dir.join(SLOT)).unwrap();
                    let receipt = stage_at(&dir, &ticket, &key, &data, 103).unwrap();
                    let original = std::fs::read(dir.join(STAGED)).unwrap();
                    assert_eq!(&original[HEADER..], &data);
                    assert!(!dir.join(SLOT).exists());
                    assert_eq!(stage_at(&dir, &ticket, &key, &data, 104).unwrap(), receipt);
                    assert!(verify_receipt(&ticket, &receipt, 140).is_err());
                    assert!(sweep(&dir, &peer, 140).is_err());
                    crate::owner_file_access::publish_new_private(&dir.join(SLOT), &placeholder)
                        .unwrap();
                    assert!(recover(&dir, &peer, &[0; 32]).is_err());
                    assert!(dir.join(SLOT).exists());
                    assert_eq!(recover(&dir, &peer, &ticket.hash()).unwrap(), receipt);
                    assert!(!dir.join(SLOT).exists());
                    assert_eq!(std::fs::read(dir.join(STAGED)).unwrap(), original);
                }

                #[test]
                fn corrupted_or_foreign_stage_is_never_recovered_or_deleted() {
                    let base = crate::owner_file_access::private_test_dir();
                    let dir = base.path().join("reservation");
                    initialize(&dir).unwrap();
                    let key = Keypair::generate_ed25519();
                    let peer = key.public().to_peer_id();
                    let challenge = Challenge::new([1; 32], peer, 100, 140).unwrap();
                    let data = record();
                    let proof = reserve_at(&dir, &challenge, &key, data.len() as u32, 101).unwrap();
                    let ticket = Ticket::new(
                        &challenge,
                        &proof,
                        *blake3::hash(&data).as_bytes(),
                        data.len() as u32,
                        102,
                    )
                    .unwrap();
                    assert!(Ticket::parse(*ticket.bytes(), &[0; 32], 102).is_err());
                    let receipt = stage_at(&dir, &ticket, &key, &data, 103).unwrap();
                    let mut bad = receipt;
                    bad[RECEIPT_LEN - 1] ^= 1;
                    assert!(verify_receipt(&ticket, &bad, 104).is_err());
                    assert!(recover(
                        &dir,
                        &Keypair::generate_ed25519().public().to_peer_id(),
                        &ticket.hash()
                    )
                    .is_err());
                    let path = dir.join(STAGED);
                    let mut bytes = std::fs::read(&path).unwrap();
                    *bytes.last_mut().unwrap() ^= 1;
                    std::fs::write(&path, &bytes).unwrap();
                    assert!(recover(&dir, &peer, &ticket.hash()).is_err());
                    assert_eq!(std::fs::read(&path).unwrap(), bytes);
                }
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            fn length() -> u32 {
                (crate::dhdr_format::HEADER_LEN + 16) as u32
            }

            #[test]
            fn reservation_reopens_is_idempotent_and_excludes_other_challenges_until_expiry() {
                let base = crate::owner_file_access::private_test_dir();
                let dir = base.path().join("reservation");
                initialize(&dir).unwrap();
                let key = Keypair::generate_ed25519();
                let peer = key.public().to_peer_id();
                let challenge = Challenge::new([1; 32], peer, 100, 140).unwrap();
                let second = Challenge::new([2; 32], peer, 100, 160).unwrap();
                let proof = reserve_at(&dir, &challenge, &key, length(), 101).unwrap();
                assert_eq!(
                    std::fs::metadata(dir.join(SLOT)).unwrap().len(),
                    (RECORD_HEADER + length() as usize) as u64
                );
                verify(&challenge, length(), &proof, 102).unwrap();
                assert_eq!(
                    reserve_at(&dir, &challenge, &key, length(), 103).unwrap(),
                    proof
                );
                assert!(reserve_at(&dir, &second, &key, length(), 103).is_err());
                assert!(reserve_at(&dir, &challenge, &key, length() + 1, 103).is_err());
                assert!(sweep(&dir, &peer, 139).unwrap());
                assert!(sweep(&dir, &peer, 100).is_err());
                assert!(!sweep(&dir, &peer, 140).unwrap());
                assert!(!dir.join(SLOT).exists());
                assert!(dir.join(LOCK).exists());
                assert!(reserve_at(&dir, &challenge, &key, length(), 140).is_err());
                assert!(reserve_at(&dir, &second, &key, length(), 141).is_ok());
            }

            #[test]
            fn unknown_corrupt_foreign_and_busy_reservations_fail_without_cleanup() {
                let base = crate::owner_file_access::private_test_dir();
                let dir = base.path().join("reservation");
                initialize(&dir).unwrap();
                let key = Keypair::generate_ed25519();
                let peer = key.public().to_peer_id();
                let challenge = Challenge::new([1; 32], peer, 100, 140).unwrap();
                let lock_guard = lock(&dir).unwrap();
                assert!(reserve_at(&dir, &challenge, &key, length(), 101).is_err());
                drop(lock_guard);
                let proof = reserve_at(&dir, &challenge, &key, length(), 101).unwrap();
                assert!(verify(&challenge, length() + 1, &proof, 102).is_err());
                assert!(verify(&challenge, length(), &proof, 100).is_err());
                assert!(verify(&challenge, length(), &proof, 140).is_err());
                let other = Challenge::new([1; 32], peer, 100, 140).unwrap();
                assert!(verify(&other, length(), &proof, 102).is_err());
                let foreign = Keypair::generate_ed25519().public().to_peer_id();
                assert!(sweep(&dir, &foreign, 140).is_err());
                let unrelated = dir.join("workload.dhdr");
                crate::owner_file_access::publish_new_private(&unrelated, b"preserve").unwrap();
                assert!(sweep(&dir, &peer, 140).is_err());
                assert_eq!(std::fs::read(&unrelated).unwrap(), b"preserve");
                std::fs::remove_file(unrelated).unwrap();
                let path = dir.join(SLOT);
                let mut damaged = std::fs::read(&path).unwrap();
                *damaged.last_mut().unwrap() ^= 1;
                std::fs::write(&path, &damaged).unwrap();
                assert!(sweep(&dir, &peer, 140).is_err());
                assert_eq!(std::fs::read(path).unwrap(), damaged);
            }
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
            c.check_context(&pin, &[1; 32], &peer, 90, 140, 101)
                .unwrap();
            c.verify(&sig, 139).unwrap();
            assert!(c.sign(&other, 101).is_err());
            assert!(c.verify(&sig, 99).is_err());
            assert!(c.verify(&sig, 140).is_err());
            assert!(c
                .check_context(&pin, &[2; 32], &peer, 90, 140, 101)
                .is_err());
            assert!(c
                .check_context(&pin, &[1; 32], &other.public().to_peer_id(), 90, 140, 101)
                .is_err());
            assert!(c
                .check_context(&pin, &[1; 32], &peer, 101, 140, 101)
                .is_err());
            assert!(c
                .check_context(&pin, &[1; 32], &peer, 90, 139, 101)
                .is_err());
            let next = Challenge::new([1; 32], peer, 100, 140).unwrap();
            assert!(next.verify(&sig, 101).is_err());
            assert!(next
                .check_context(&pin, &[1; 32], &peer, 90, 140, 101)
                .is_err());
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
                if index == 0 {
                    bytes[0] ^= 1;
                } else {
                    bytes[index..index + 32].fill(0);
                }
                assert!(Challenge::parse(bytes, 100).is_err());
            }
            assert!(Challenge::new([1; 32], peer, 100, 100).is_err());
            assert!(Challenge::new([1; 32], peer, u64::MAX, u64::MAX).is_err());
            assert!(decode::<LEN>(std::ffi::OsStr::new("00")).is_err());
            assert!(Challenge::parse(*c.bytes(), 160).is_err());
        }
    }
}
