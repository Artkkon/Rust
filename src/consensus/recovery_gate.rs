//! Single-use private pipe for the stopped-engine lab only.
use super::{read_file, Head};
use crate::consensus::{
    freshness::{Decision, Observation, Trust, MAX_BATCH},
    Pins,
};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::Path,
    sync::mpsc,
    thread,
    time::Instant,
};

type Id = [u8; 32];

fn configure(raw: &[u8], pins: &Pins<'_>, validators: &[Id; 5], roster: Id) -> Option<Trust> {
    if raw.len() != 204 || !raw.starts_with(b"DHO1") {
        return None;
    }
    let epoch = u64::from_be_bytes(raw[4..12].try_into().ok()?);
    let mut keys = [[0; 32]; 6];
    for (key, bytes) in keys.iter_mut().zip(raw[12..].chunks_exact(32)) {
        key.copy_from_slice(bytes);
        if validators.contains(key)
            || [pins.owner, pins.current, pins.next, pins.cancel].contains(key)
        {
            return None;
        }
    }
    Trust::new(
        Sha256::digest(pins.chain).into(),
        pins.group,
        epoch,
        roster,
        keys[0],
        keys[1..].try_into().ok()?,
    )
}

fn exchange(nonce: Id, deadline: Instant) -> Option<Vec<u8>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    // A stalled peer must not hold the anchor lock indefinitely. This
    // command exits after one attempt, including on timeout.
    thread::Builder::new()
        .spawn(move || {
            let result = (|| -> io::Result<_> {
                let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
                let mut out = io::stdout().lock();
                writeln!(out, "DHREAD1 {hex}")?;
                out.flush()?;
                drop(out);
                let mut data = Vec::new();
                io::stdin()
                    .take((MAX_BATCH + 1) as u64)
                    .read_to_end(&mut data)?;
                Ok(data)
            })();
            let _ = sender.send(result);
        })
        .ok()?;
    receiver
        .recv_timeout(deadline.checked_duration_since(Instant::now())?)
        .ok()?
        .ok()
}

pub(super) fn check(
    pins: &Pins<'_>,
    validators: &[Id; 5],
    roster: Id,
    second: Head,
    successor: Id,
    config: &Path,
    archive: &Path,
    pin: Id,
) -> Result<(), &'static str> {
    let trust = configure(&read_file(config, 204)?, pins, validators, roster)
        .ok_or("invalid observer configuration")?;
    let candidate = Observation {
        height: second.height,
        block: second.block,
        app: second.app_hash,
        successor,
    };
    trust
        .reopen_archive(archive, pin, candidate)
        .map_err(|_| "invalid storage quorum archive")?;
    match trust.verify_live(candidate, exchange) {
        Some(Decision::Confirmed) => Ok(()),
        _ => Err("fresh observer quorum unavailable"),
    }
}
