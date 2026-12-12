//! DHAX lab only. Verifies a single slot's signatures, never its live state.
use super::wire::{self, Action};
use ed25519_dalek::{Signature, VerifyingKey};

type Id = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Key,
    Scope,
    Authority,
    Signature,
}

/// Supplied independently by the operator or lab fixture, never from transaction bytes.
#[derive(Clone)]
pub struct Pins<'a> {
    pub chain: &'a [u8],
    pub group: Id,
    pub slot: Id,
    pub owner: Id,
    pub current: Id,
    pub next: Id,
    pub cancel: Id,
}

pub struct Roles<'a> {
    pins: Pins<'a>,
    owner: VerifyingKey,
    current: VerifyingKey,
    next: VerifyingKey,
    cancel: VerifyingKey,
}

pub(super) fn strict_key(bytes: &Id) -> Result<VerifyingKey, Error> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::Key)?;
    let point = key.to_edwards();
    if point.compress().as_bytes() != bytes || key.is_weak() || !point.is_torsion_free() {
        return Err(Error::Key);
    }
    Ok(key)
}

fn check(key: &VerifyingKey, role: &[u8], body: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    let message = [b"DecentralHost/ABCI/lab/v1/".as_slice(), role, b"\0", body].concat();
    key.verify_strict(&message, &Signature::from_bytes(signature))
        .map_err(|_| Error::Signature)
}

impl<'a> Roles<'a> {
    pub fn new(pins: Pins<'a>) -> Result<Self, Error> {
        let keys = [pins.owner, pins.current, pins.next, pins.cancel];
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].contains(key) {
                return Err(Error::Key);
            }
        }
        Ok(Self {
            owner: strict_key(&pins.owner)?,
            current: strict_key(&pins.current)?,
            next: strict_key(&pins.next)?,
            cancel: strict_key(&pins.cancel)?,
            pins,
        })
    }

    /// Success authenticates exactly these bytes. It grants no activation rights.
    pub fn verify_signatures(&self, bytes: &[u8]) -> Result<(), Error> {
        let tx = wire::decode(bytes).map_err(|_| Error::Format)?;
        if tx.chain != self.pins.chain || tx.group != self.pins.group || tx.slot != self.pins.slot {
            return Err(Error::Scope);
        }
        if tx.previous.authority != self.pins.current {
            return Err(Error::Authority);
        }
        // Exact lengths and signature counts are enforced by the decoder.
        // Signatures cover the original bytes, including the version and kind.
        match tx.action {
            Action::Cancel { cancel } => {
                let body = &bytes[..bytes.len() - 64];
                check(&self.cancel, b"cancel", body, &cancel)
            }
            Action::Replace {
                next,
                owner,
                current,
                successor,
                ..
            } => {
                if next.authority != self.pins.next {
                    return Err(Error::Authority);
                }
                let body = &bytes[..bytes.len() - 3 * 64];
                check(&self.owner, b"owner", body, &owner)?;
                check(&self.current, b"current", body, &current)?;
                check(&self.next, b"next", body, &successor)
            }
        }
    }
}
