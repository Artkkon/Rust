//! Synthetic DHAX lab boundary. Explicit local endpoints. No activation.
#![forbid(unsafe_code)]
mod check_tx;
mod proposal_wire {
    use super::machine::{Machine, MAX_TXS};
    include!("proposal_wire.rs");
}
mod durable;
mod freshness;
mod info;
mod init_chain;
mod transport;
pub use durable::{checkpoint_command, CHECKPOINT_USAGE};
mod machine {
    include!("machine.rs");
    pub(super) mod checkpoint {
        include!("machine/checkpoint.rs");
        pub mod session {
            use crate::consensus::{check_tx, init_chain, proposal_wire, transport};
            include!("session.rs");
            mod execution_wire {
                include!("execution_wire.rs");
            }
            pub mod server {
                include!("server.rs");
            }
        }
    }
}
mod preview;
mod roles;
pub use preview::{preview_command, PREVIEW_USAGE};
mod wire;
mod writer_lock;

use roles::{Pins, Roles};
use std::{ffi::OsString, fs, io::Read, path::Path, process::ExitCode};

pub const USAGE: &str = "demo-dhax-verify <trusted-public-pins.txt> <transaction.dhax>";

fn read_file(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let error = "DHAX input unavailable or outside size limit";
    let meta = fs::symlink_metadata(path).map_err(|_| error)?;
    if !meta.is_file() || meta.len() > max as u64 {
        return Err(error);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| error)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if bytes.len() > max {
        return Err(error);
    }
    Ok(bytes)
}

fn field(lines: &mut std::str::Lines<'_>, prefix: &str) -> Option<[u8; 32]> {
    let value = lines.next()?.strip_prefix(prefix)?;
    parse_id(value)
}

fn parse_id(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, dst) in bytes.iter_mut().enumerate() {
        *dst = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

fn parse_pins(text: &str) -> Option<Pins<'_>> {
    let mut lines = text.lines();
    let chain = lines.next()?.strip_prefix("chain=")?.as_bytes();
    if !(1..=32).contains(&chain.len())
        || !chain
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return None;
    }
    let pins = Pins {
        chain,
        group: field(&mut lines, "group=")?,
        slot: field(&mut lines, "slot=")?,
        owner: field(&mut lines, "owner=")?,
        current: field(&mut lines, "current=")?,
        next: field(&mut lines, "next=")?,
        cancel: field(&mut lines, "cancel=")?,
    };
    lines.next().is_none().then_some(pins)
}

fn verify(pins: &Path, transaction: &Path) -> Result<(), &'static str> {
    let raw = read_file(pins, 512)?;
    let invalid = "invalid DHAX public pins";
    let pins = parse_pins(std::str::from_utf8(&raw).map_err(|_| invalid)?).ok_or(invalid)?;
    let roles = Roles::new(pins).map_err(|_| invalid)?;
    let bytes = read_file(transaction, wire::MAX_BYTES)?;
    roles
        .verify_signatures(&bytes)
        .map_err(|_| "DHAX verification failed")
}

pub fn verify_command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = match (args.next(), args.next(), args.next()) {
        (Some(pins), Some(tx), None) => verify(Path::new(&pins), Path::new(&tx)),
        _ => Err(USAGE),
    };
    match result {
        Ok(()) => {
            println!("DHAX v1 lab signatures verified against supplied pins. State and finality unchecked. No activation.");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
