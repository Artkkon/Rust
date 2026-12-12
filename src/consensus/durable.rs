//! Local first-block DHAC experiment. External hashes are assumptions, not proof.
use super::{
    machine::{
        checkpoint::{Head, Store},
        Machine,
    },
    parse_id, parse_pins,
    preview::genesis,
    read_file, wire,
};
use std::{ffi::OsString, path::Path, process::ExitCode};

pub const CHECKPOINT_USAGE: &str = "demo-dhax-checkpoint save|check <pins.txt> <genesis.txt> <directory> <block-id-hex> <apphash-hex> [transaction.dhax]";
const INVALID: &str = "invalid DHAX checkpoint inputs";
const STORAGE: &str =
    "DHAC storage error or head mismatch; preserve the directory and verify independently";

fn run(args: &[OsString]) -> Result<&'static str, &'static str> {
    let [mode, pins, config, dir, block, hash, tail @ ..] = args else {
        return Err(CHECKPOINT_USAGE);
    };
    let tx = match (mode.to_str(), tail) {
        (Some("save"), [file]) => Some(Path::new(file)),
        (Some("check"), []) => None,
        _ => return Err(CHECKPOINT_USAGE),
    };
    let expected = Head {
        height: 1,
        block: block
            .to_str()
            .and_then(parse_id)
            .filter(|id| *id != [0; 32])
            .ok_or(INVALID)?,
        app_hash: hash.to_str().and_then(parse_id).ok_or(INVALID)?,
    };
    let raw = read_file(Path::new(pins), 512)?;
    let pins = parse_pins(std::str::from_utf8(&raw).map_err(|_| INVALID)?).ok_or(INVALID)?;
    let config = read_file(Path::new(config), 768)?;
    let (keys, labels) =
        genesis(std::str::from_utf8(&config).map_err(|_| INVALID)?).ok_or(INVALID)?;
    let entries = [(pins, labels)];
    let root = Path::new(dir);
    if let Some(file) = tx {
        let bytes = read_file(file, wire::MAX_BYTES)?;
        let block = [bytes.as_slice()];
        // Reject invalid operations and unexpected results before any filesystem mutation.
        let mut reference = Machine::new(&keys, &entries).map_err(|_| INVALID)?;
        if reference.execute(1, &block).map_err(|_| INVALID)? != [0]
            || reference.app_hash() != expected.app_hash
        {
            return Err(INVALID);
        }
        let store = Store::create(root, &keys, &entries).map_err(|_| STORAGE)?;
        let (saved, codes) = store
            .commit(1, expected.block, &block)
            .map_err(|_| STORAGE)?;
        if codes != [0] || saved.head() != expected {
            return Err(STORAGE);
        }
        Ok("DHAC lab checkpoint saved at height 1. No activation.")
    } else {
        let _verified = Store::reopen(root, &keys, &entries, expected).map_err(|_| STORAGE)?;
        Ok("DHAC lab checkpoint matched supplied head at height 1. No activation.")
    }
}

pub fn checkpoint_command(args: impl Iterator<Item = OsString>) -> ExitCode {
    match run(&args.take(8).collect::<Vec<_>>()) {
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
