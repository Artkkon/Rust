//! Synthetic DHAX v1 only. Decoding never authenticates keys, signatures or state.
use std::io::Read;

type Id = [u8; 32];
type Signature = [u8; 64];
const CANCEL: u8 = 2;
const REPLACE: u8 = 1;
const COMMON: usize = 7 + 64 + 12 + 192 + 32 + 16;
const EXTRA: usize = 4 + 192;
pub const MAX_BYTES: usize = COMMON + 32 + EXTRA + 3 * 64;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Header,
    Length,
    Chain,
    Identifier,
    Epoch,
    Roster,
    Window,
    Successor,
}

#[derive(PartialEq, Eq)]
pub struct Roster {
    pub labels: [Id; 5],
    pub authority: Id,
}

#[derive(PartialEq, Eq)]
pub enum Action {
    Cancel {
        cancel: Signature,
    },
    Replace {
        next_epoch: u32,
        next: Roster,
        owner: Signature,
        current: Signature,
        successor: Signature,
    },
}

#[derive(PartialEq, Eq)]
pub struct Unverified<'a> {
    pub chain: &'a [u8],
    pub group: Id,
    pub slot: Id,
    pub key_epoch: u32,
    pub replica_epoch: u32,
    pub authorization_epoch: u32,
    pub previous: Roster,
    pub operation: Id,
    pub first: u64,
    pub last: u64,
    pub action: Action,
}

fn take<const N: usize>(src: &mut &[u8]) -> Result<[u8; N], Error> {
    let mut field = [0; N];
    src.read_exact(&mut field).map_err(|_| Error::Length)?;
    Ok(field)
}

fn roster(src: &mut &[u8]) -> Result<Roster, Error> {
    let mut labels = [[0; 32]; 5];
    for label in &mut labels {
        *label = take(src)?;
    }
    if labels[0] == [0; 32] || labels.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::Roster);
    }
    Ok(Roster {
        labels,
        authority: take(src)?,
    })
}

pub fn decode(bytes: &[u8]) -> Result<Unverified<'_>, Error> {
    let [b'D', b'H', b'A', b'X', 1, kind, n, tail @ ..] = bytes else {
        return Err(Error::Header);
    };
    let fixed = match *kind {
        CANCEL => COMMON + 64,
        REPLACE => COMMON + EXTRA + 3 * 64,
        _ => return Err(Error::Header),
    };
    let n = usize::from(*n);
    if !(1..=32).contains(&n) || bytes.len() != fixed + n {
        return Err(Error::Length);
    }
    let (chain, mut src) = tail.split_at(n);
    if !chain
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(Error::Chain);
    }
    let group = take(&mut src)?;
    let slot = take(&mut src)?;
    let key_epoch = u32::from_be_bytes(take(&mut src)?);
    let replica_epoch = u32::from_be_bytes(take(&mut src)?);
    let authorization_epoch = u32::from_be_bytes(take(&mut src)?);
    if ![key_epoch, replica_epoch, authorization_epoch]
        .iter()
        .all(|e| (1..=0x7fff_ffff).contains(e))
    {
        return Err(Error::Epoch);
    }
    let previous = roster(&mut src)?;
    let operation = take(&mut src)?;
    if slot == [0; 32] || operation == [0; 32] {
        return Err(Error::Identifier);
    }
    let first = u64::from_be_bytes(take(&mut src)?);
    let last = u64::from_be_bytes(take(&mut src)?);
    if first == 0 || last < first || last > i64::MAX as u64 || last - first >= 32 {
        return Err(Error::Window);
    }
    let action = if *kind == REPLACE {
        let next_epoch = u32::from_be_bytes(take(&mut src)?);
        if replica_epoch.checked_add(1) != Some(next_epoch) || next_epoch > 0x7fff_ffff {
            return Err(Error::Epoch);
        }
        let next = roster(&mut src)?;
        if previous.authority == next.authority
            || next
                .labels
                .iter()
                .filter(|l| previous.labels.contains(l))
                .count()
                != 4
        {
            return Err(Error::Successor);
        }
        Action::Replace {
            next_epoch,
            next,
            owner: take(&mut src)?,
            current: take(&mut src)?,
            successor: take(&mut src)?,
        }
    } else {
        Action::Cancel {
            cancel: take(&mut src)?,
        }
    };
    if !src.is_empty() {
        return Err(Error::Length);
    }
    Ok(Unverified {
        chain,
        group,
        slot,
        key_epoch,
        replica_epoch,
        authorization_epoch,
        previous,
        operation,
        first,
        last,
        action,
    })
}

#[cfg(test)]
fn append_roster(out: &mut Vec<u8>, roster: &Roster) {
    for label in &roster.labels {
        out.extend(label);
    }
    out.extend(roster.authority);
}

#[cfg(test)]
impl Unverified<'_> {
    /// Recheck the same invariants for synthetic values constructed by callers.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !(1..=32).contains(&self.chain.len()) {
            return Err(Error::Length);
        }
        let mut out = Vec::with_capacity(MAX_BYTES);
        out.extend(b"DHAX");
        let kind = match self.action {
            Action::Replace { .. } => REPLACE,
            Action::Cancel { .. } => CANCEL,
        };
        out.extend([1, kind, self.chain.len() as u8]);
        out.extend(self.chain);
        out.extend(self.group);
        out.extend(self.slot);
        for e in [self.key_epoch, self.replica_epoch, self.authorization_epoch] {
            out.extend(e.to_be_bytes());
        }
        append_roster(&mut out, &self.previous);
        out.extend(self.operation);
        out.extend(self.first.to_be_bytes());
        out.extend(self.last.to_be_bytes());
        match &self.action {
            Action::Cancel { cancel } => out.extend(cancel),
            Action::Replace {
                next_epoch,
                next,
                owner,
                current,
                successor,
            } => {
                out.extend(next_epoch.to_be_bytes());
                append_roster(&mut out, next);
                out.extend(owner);
                out.extend(current);
                out.extend(successor);
            }
        }
        decode(&out)?;
        Ok(out)
    }
}
