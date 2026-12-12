//! One synthetic slot, one transaction and one block starting from genesis.
use super::{
    field,
    machine::{Machine, Status},
    parse_pins, read_file, wire,
};
use std::{ffi::OsString, path::Path, process::ExitCode};

pub const PREVIEW_USAGE: &str =
    "demo-dhax-preview <trusted-public-pins.txt> <trusted-genesis.txt> <transaction.dhax>";

type Set = [[u8; 32]; 5];

pub(super) fn genesis(text: &str) -> Option<(Set, Set)> {
    let mut lines = text.lines();
    let mut validators = [[0; 32]; 5];
    for key in &mut validators {
        *key = field(&mut lines, "validator=")?;
    }
    Some((validators, labels(&mut lines)?))
}

pub(super) fn labels(lines: &mut std::str::Lines<'_>) -> Option<Set> {
    let mut labels = [[0; 32]; 5];
    for label in &mut labels {
        *label = field(lines, "label=")?;
    }
    lines.next().is_none().then_some(labels)
}

fn preview(pins: &Path, config: &Path, transaction: &Path) -> Result<String, &'static str> {
    let invalid = "invalid DHAX genesis or pins";
    let rejected = "DHAX proposal rejected at height 1";
    let raw = read_file(pins, 512)?;
    let pins = parse_pins(std::str::from_utf8(&raw).map_err(|_| invalid)?).ok_or(invalid)?;
    let slot = pins.slot;
    let config = read_file(config, 768)?;
    let (keys, labels) =
        genesis(std::str::from_utf8(&config).map_err(|_| invalid)?).ok_or(invalid)?;
    let mut machine = Machine::new(&keys, &[(pins, labels)]).map_err(|_| invalid)?;
    let bytes = read_file(transaction, wire::MAX_BYTES)?;
    let block = [bytes.as_slice()];
    if !machine.accepts_proposal(1, &block)
        || machine.execute(1, &block).map_err(|_| rejected)? != [0]
    {
        return Err(rejected);
    }
    let outcome = match machine.slot(&slot).ok_or(rejected)?.status {
        Status::Replaced(_) => "replaced",
        Status::Cancelled(_) => "cancelled",
        Status::Open => return Err(rejected),
    };
    let hash: String = machine
        .app_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(format!(
        "DHAX lab preview height={} outcome={outcome} AppHash={hash} (uncommitted)",
        machine.height()
    ))
}

pub fn preview_command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let result = match (args.next(), args.next(), args.next(), args.next()) {
        (Some(pins), Some(config), Some(tx), None) => {
            preview(Path::new(&pins), Path::new(&config), Path::new(&tx))
        }
        _ => Err(PREVIEW_USAGE),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
