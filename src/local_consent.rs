//! Local review exercise only. No deployment, payment or RPC capability.
//! The ticket contains neither a tenant root nor an enrolled global device ID.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod challenge;

const MAGIC: &[u8; 6] = b"DHLC\0\x01";
const GRANT: &[u8] = b"DecentralHost/LocalReview/one-review-grant/v1\0";
const ACCEPT: &[u8] = b"DecentralHost/LocalReview/device-confirm/v1\0";
const BODY: usize = 6 + 16 + 8 + 32 + 32;
pub(crate) const LEN: usize = BODY + 128;
pub(crate) const TTL: u64 = 300;

pub(crate) fn now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "invalid clock")
}

pub(crate) fn read(path: &Path, max: usize, private: bool) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, private)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read local review input")?;
    if bytes.len() > max {
        return Err("oversized local review input");
    }
    Ok(bytes)
}

pub(crate) fn fixed<const N: usize>(s: &str) -> Result<[u8; N], &'static str> {
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| "invalid fixed-length hex field")?;
    if bytes == [0; N] {
        return Err("empty identifier");
    }
    Ok(bytes)
}

pub(crate) struct Grant {
    pub id: [u8; 16],
    pub reviewed: u64,
    pub digest: [u8; 32],
    pub device: [u8; 32],
}

impl Grant {
    fn body(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend(self.id);
        b.extend(self.reviewed.to_be_bytes());
        b.extend(self.digest);
        b.extend(self.device);
        b
    }

    pub fn message(&self, workload: &[u8; 32], epoch: u32) -> Vec<u8> {
        [GRANT, workload, &epoch.to_be_bytes(), &self.body()].concat()
    }

    pub fn confirmation(&self, cert: &Signature) -> Vec<u8> {
        [ACCEPT, self.body().as_slice(), &cert.to_bytes()].concat()
    }
}

pub(crate) struct Ticket {
    pub grant: Grant,
    pub cert: Signature,
    pub signature: Signature,
}

impl Ticket {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.grant.body();
        b.extend(self.cert.to_bytes());
        b.extend(self.signature.to_bytes());
        b
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != LEN || !bytes.starts_with(MAGIC) {
            return Err("invalid local review ticket");
        }
        Ok(Self {
            grant: Grant {
                id: bytes[6..22].try_into().unwrap(),
                reviewed: u64::from_be_bytes(bytes[22..30].try_into().unwrap()),
                digest: bytes[30..62].try_into().unwrap(),
                device: bytes[62..BODY].try_into().unwrap(),
            },
            cert: Signature::from_bytes(bytes[BODY..BODY + 64].try_into().unwrap()),
            signature: Signature::from_bytes(bytes[BODY + 64..].try_into().unwrap()),
        })
    }

    pub fn verify(
        &self,
        workload: &[u8; 32],
        epoch: u32,
        authority: &[u8; 32],
        report: &[u8],
        at: u64,
    ) -> Result<(), &'static str> {
        let g = &self.grant;
        if g.id == [0; 16]
            || *workload == [0; 32]
            || !(1..=0x7fff_ffff).contains(&epoch)
            || g.reviewed == 0
            || at < g.reviewed
            || at - g.reviewed >= TTL
        {
            return Err("invalid local review scope or time");
        }
        if g.digest != <[u8; 32]>::from(Sha256::digest(report)) {
            return Err("local review terms changed");
        }
        let root = VerifyingKey::from_bytes(authority).map_err(|_| "invalid workload authority")?;
        let key = VerifyingKey::from_bytes(&g.device).map_err(|_| "invalid review key")?;
        if root.is_weak() || key.is_weak() || root == key {
            return Err("invalid review key roles");
        }
        root.verify_strict(&g.message(workload, epoch), &self.cert)
            .map_err(|_| "untrusted local review grant")?;
        key.verify_strict(&g.confirmation(&self.cert), &self.signature)
            .map_err(|_| "invalid device confirmation")
    }
}
