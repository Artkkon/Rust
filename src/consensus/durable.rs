//! Local sequential DHAC experiment. External hashes are assumptions, not proof.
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

pub const CHECKPOINT_USAGE: &str = "demo-dhax-checkpoint abci-validator-lab <pins.txt> <labels.txt> <absolute-cometbft-path> <exe-sha256> [replacement.dhax | (--prove-replace | --prove-offline-replace | --prove-replay-replace | --prove-rejoin-replace) replacement.dhax <absolute-dhre-export> <helper-sha256> | (--anchor-rejoin-replace | --restart-five | --crash-five | --crash-replace) replacement.dhax <absolute-dhre-export> <helper-sha256> <new-absolute-anchor-dir> | --catch-up-replace replacement.dhax cancellation-probe.dhax | --checked-rejoin replacement.dhax cancellation-probe.dhax <absolute-dhre-export> <helper-sha256> | (--cancel | --offline-cancel | --catch-up-cancel) cancellation.dhax [probe.dhax]]\ndemo-dhax-checkpoint save|check <pins.txt> <genesis.txt> <directory> <block-id-hex> <apphash-hex> [transaction.dhax]\ndemo-dhax-checkpoint init|abci-observe|abci-serve|abci-resume|abci-resume-db|reconcile|recover-five|recover-five-db|check-at|abci-info|abci-init|abci-check|abci-proposal|preview-next|advance <pins.txt> <genesis.txt> <directory> [head and block arguments]";
const INVALID: &str = "invalid DHAX checkpoint inputs";
const STORAGE: &str =
    "DHAC storage error or head mismatch; preserve the directory and verify independently";

fn id(value: &OsString) -> Result<[u8; 32], &'static str> {
    value.to_str().and_then(parse_id).ok_or(INVALID)
}

fn head(fields: &[OsString]) -> Result<Head, &'static str> {
    let [height, block, hash] = fields else {
        return Err(CHECKPOINT_USAGE);
    };
    let text = height.to_str().ok_or(INVALID)?;
    let height = text.parse::<u64>().map_err(|_| INVALID)?;
    if height > i64::MAX as u64 || height.to_string() != text {
        return Err(INVALID);
    }
    let block = id(block)?;
    if (height == 0) != (block == [0; 32]) {
        return Err(INVALID);
    }
    Ok(Head {
        height,
        block,
        app_hash: id(hash)?,
    })
}

fn report(action: &str, head: Head) -> String {
    let hash: String = head.app_hash.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "DHAC lab {action} height={} AppHash={hash}. No activation.",
        head.height
    )
}

mod recovery {
    use super::Head;
    type Id = [u8; 32];
    include!("recovery.rs");
}

#[path = "observer.rs"]
mod observer;
#[path = "recovery_gate.rs"]
mod recovery_gate;
#[path = "restart.rs"]
mod restart;
#[path = "validators.rs"]
mod validators;

fn run(args: &[OsString]) -> Result<String, &'static str> {
    let [mode, pins, config, dir, params @ ..] = args else {
        return Err(CHECKPOINT_USAGE);
    };
    let raw = read_file(Path::new(pins), 512)?;
    let pins = parse_pins(std::str::from_utf8(&raw).map_err(|_| INVALID)?).ok_or(INVALID)?;
    let config = read_file(Path::new(config), 768)?;
    if mode == "abci-validator-lab" {
        use validators::{Fifth, Plan, ProofMode};
        let transaction = |path: &OsString| read_file(Path::new(path), wire::MAX_BYTES);
        let (digest, plan) = match params {
            [digest] => (digest, Plan::Empty),
            [digest, flag, tx, helper, sha, anchor]
                if flag == "--anchor-rejoin-replace"
                    || flag == "--restart-five"
                    || flag == "--crash-five"
                    || flag == "--crash-replace" =>
            {
                (
                    digest,
                    Plan::ProveReplace {
                        mode: if flag == "--crash-replace" {
                            ProofMode::CrashReplace(anchor.into())
                        } else if flag == "--crash-five" {
                            ProofMode::Crash(anchor.into())
                        } else if flag == "--restart-five" {
                            ProofMode::Restart(anchor.into())
                        } else {
                            ProofMode::AnchoredRejoin(anchor.into())
                        },
                        bytes: transaction(tx)?,
                        helper: helper.into(),
                        digest: id(sha)?,
                    },
                )
            }
            [digest, flag, tx, helper, sha]
                if flag == "--prove-replace"
                    || flag == "--prove-offline-replace"
                    || flag == "--prove-replay-replace"
                    || flag == "--prove-rejoin-replace" =>
            {
                (
                    digest,
                    Plan::ProveReplace {
                        mode: match flag.to_str() {
                            Some("--prove-rejoin-replace") => ProofMode::Rejoin,
                            Some("--prove-replay-replace") => ProofMode::ReplayFifth,
                            Some("--prove-offline-replace") => ProofMode::Offline,
                            Some("--prove-replace") => ProofMode::Online,
                            _ => return Err(CHECKPOINT_USAGE),
                        },
                        bytes: transaction(tx)?,
                        helper: helper.into(),
                        digest: id(sha)?,
                    },
                )
            }
            [digest, flag, tx, probe] if flag == "--catch-up-replace" => (
                digest,
                Plan::RejoinReplace {
                    bytes: transaction(tx)?,
                    cancellation: transaction(probe)?,
                    exporter: None,
                },
            ),
            [digest, flag, tx, probe, helper, sha] if flag == "--checked-rejoin" => (
                digest,
                Plan::RejoinReplace {
                    bytes: transaction(tx)?,
                    cancellation: transaction(probe)?,
                    exporter: Some((helper.into(), id(sha)?)),
                },
            ),
            [digest, tx]
                if tx != "--crash-replace"
                    && tx != "--crash-five"
                    && tx != "--restart-five"
                    && tx != "--anchor-rejoin-replace"
                    && tx != "--prove-rejoin-replace"
                    && tx != "--checked-rejoin"
                    && tx != "--prove-replay-replace"
                    && tx != "--prove-offline-replace"
                    && tx != "--prove-replace"
                    && tx != "--catch-up-replace"
                    && tx != "--cancel"
                    && tx != "--offline-cancel"
                    && tx != "--catch-up-cancel" =>
            {
                (digest, Plan::Replace(transaction(tx)?))
            }
            [digest, flag, tx, rest @ ..]
                if (flag == "--cancel"
                    || flag == "--offline-cancel"
                    || flag == "--catch-up-cancel")
                    && rest.len() <= 1 =>
            {
                (
                    digest,
                    Plan::Cancel {
                        bytes: transaction(tx)?,
                        fifth: if flag == "--catch-up-cancel" {
                            Fifth::Rejoin
                        } else if flag == "--offline-cancel" {
                            Fifth::Offline
                        } else {
                            Fifth::Online
                        },
                        probe: rest.first().map(transaction).transpose()?,
                    },
                )
            }
            _ => return Err(CHECKPOINT_USAGE),
        };
        let labels =
            super::preview::labels(&mut std::str::from_utf8(&config).map_err(|_| INVALID)?.lines())
                .ok_or(INVALID)?;
        let label = match &plan {
            Plan::ProveReplace {
                mode: ProofMode::CrashReplace(_),
                ..
            } => "replacement-recovered-verified-by-height-3",
            Plan::ProveReplace {
                mode: ProofMode::Crash(_),
                ..
            } => "five-recovered-lost-ack-verified-by-height-4",
            Plan::ProveReplace {
                mode: ProofMode::Restart(_),
                ..
            } => "five-restarted-verified-by-height-4",
            Plan::ProveReplace {
                mode: ProofMode::AnchoredRejoin(_),
                ..
            } => "node4-rejoined-five-anchor-checked",
            Plan::ProveReplace {
                mode: ProofMode::Rejoin,
                ..
            } => "node4-rejoined-five-verified-by-height-3",
            Plan::ProveReplace {
                mode: ProofMode::ReplayFifth,
                ..
            } => "four-verified-node4-app-replayed",
            Plan::ProveReplace {
                mode: ProofMode::Offline,
                ..
            } => "four-replaced-verified-by-height-3-node4-at-1",
            Plan::ProveReplace { .. } => "five-replaced-verified-by-height-3",
            Plan::RejoinReplace {
                exporter: Some(_), ..
            } => "node4-engine-app-aligned-after-rejoin",
            Plan::RejoinReplace { .. } => "node4-caught-up-five-replaced-stale-cancel-rejected",
            Plan::Cancel {
                fifth: Fifth::Rejoin,
                ..
            } => "node4-caught-up-five-cancelled",
            Plan::Cancel {
                fifth: Fifth::Offline,
                probe: Some(_),
                ..
            } => "four-cancelled-probe-rejected-node4-at-1",
            Plan::Cancel {
                fifth: Fifth::Offline,
                ..
            } => "four-cancelled-node4-at-1",
            Plan::Cancel { probe: Some(_), .. } => "five-validators-cancelled-probe-rejected",
            Plan::Cancel { .. } => "five-validators-cancelled",
            _ => "five-validators-reopened",
        };
        let result = validators::run(Path::new(dir), id(digest)?, pins, labels, &plan)?;
        return Ok(report(label, result));
    }
    let (keys, labels) =
        genesis(std::str::from_utf8(&config).map_err(|_| INVALID)?).ok_or(INVALID)?;
    let entries = [(pins, labels)];
    let root = Path::new(dir);

    match (mode.to_str(), params) {
        (Some("abci-observe"), [_, _, _, exe, digest]) => {
            let current = head(&params[..3])?;
            if current.height != 0 {
                return Err(INVALID);
            }
            let store = Store::reopen(root, &keys, &entries, current).map_err(|_| STORAGE)?;
            observer::run(Path::new(exe), id(digest)?, store, keys, entries.into())?;
            return Ok(report("observer-handshake", current));
        }
        (
            Some("recover-five-db"),
            [_, _, _, _, _, _, _, _, _, tx, homes, helper, digest, anchor, observers, archive, pin],
        ) => {
            let first = head(&params[..3])?;
            let second = head(&params[3..6])?;
            let third = head(&params[6..9])?;
            let bytes = read_file(Path::new(tx), wire::MAX_BYTES)?;
            let roster = validators::verify_replacement_history(
                Path::new(helper),
                id(digest)?,
                Path::new(homes),
                entries[0].0.chain,
                &keys,
                [first, second, third],
                &bytes,
            )
            .map_err(|_| "stopped engine history verification failed")?;
            let count = validators::with_recovery_anchor(
                Path::new(anchor),
                [root, Path::new(homes)],
                entries[0].0.chain,
                roster,
                second,
                third.block,
                || {
                    recovery_gate::check(
                        &entries[0].0,
                        &keys,
                        roster,
                        second,
                        third.block,
                        Path::new(observers),
                        Path::new(archive),
                        id(pin)?,
                    )?;
                    Store::recover_five(root, &keys, &entries, first, second, &bytes, |_| {})
                        .map_err(|_| STORAGE)
                },
            )?;
            return Ok(report(
                &format!("five-fresh-history-verified writes={count}"),
                second,
            ));
        }
        (Some("recover-five"), [_, _, _, _, _, _, tx]) => {
            let prior = head(&params[..3])?;
            let next = head(&params[3..6])?;
            let bytes = read_file(Path::new(tx), wire::MAX_BYTES)?;
            let count = Store::recover_five(root, &keys, &entries, prior, next, &bytes, |_| {})
                .map_err(|_| STORAGE)?;
            return Ok(report(&format!("five-recovered writes={count}"), next));
        }
        (Some("reconcile"), [_, _, _, _, _, _]) => {
            let prior = head(&params[..3])?;
            let next = head(&params[3..])?;
            let found =
                Store::reconcile(root, &keys, &entries, prior, next).map_err(|_| STORAGE)?;
            return Ok(report(
                if found == prior {
                    "matches-prior"
                } else {
                    "matches-next"
                },
                found,
            ));
        }
        (Some("abci-serve"), [_, _, _, _, _, _])
        | (Some("abci-resume"), [_, _, _, _, _, _, _])
        | (Some("abci-resume-db"), [_, _, _, _, _, _, _, _]) => {
            use super::machine::checkpoint::session::{server::Server, Session};
            use std::io::Write;
            let current = head(&params[..3])?;
            let next = head(&params[3..6])?;
            let store = if let Some(path) = params.get(6) {
                let engine = match params.get(7) {
                    Some(data) => restart::export(
                        Path::new(path),
                        Path::new(data),
                        entries[0].0.chain,
                        current,
                    )?,
                    None => restart::snapshot(Path::new(path))?,
                };
                let prior = Store::resume_prior(root, &keys, &entries, current, next)
                    .map_err(|_| STORAGE)?;
                let app = if prior.is_some() { current } else { next };
                let decision = restart::decide(app, current, next, engine)?;
                match (prior, decision) {
                    (Some(store), restart::Decision::Serve) => store,
                    (None, restart::Decision::Aligned) => {
                        return Ok(report("already-aligned", next))
                    }
                    (None, restart::Decision::Saved) => {
                        return Ok(report("engine-needs-saved-response", next))
                    }
                    _ => return Err(STORAGE),
                }
            } else {
                Store::reopen(root, &keys, &entries, current).map_err(|_| STORAGE)?
            };
            let session = Session::pinned(store, next).map_err(|_| INVALID)?;
            let server = Server::bind(session, entries.into()).map_err(|_| STORAGE)?;
            {
                let mut out = std::io::stdout().lock();
                writeln!(
                    out,
                    "ABCI_SERVER {}",
                    server.address().map_err(|_| STORAGE)?
                )
                .map_err(|_| STORAGE)?;
                out.flush().map_err(|_| STORAGE)?;
            }
            server.serve_network().map_err(|_| STORAGE)?;
            return Ok(report("committed", next));
        }
        (Some(action @ ("abci-check" | "abci-proposal")), [_, _, _]) => {
            let store = Store::reopen(root, &keys, &entries, head(params)?).map_err(|_| STORAGE)?;
            let endpoint = if action == "abci-check" {
                super::info::Endpoint::CheckTx
            } else {
                super::info::Endpoint::Proposal
            };
            super::info::serve(&store, endpoint).map_err(|_| "ABCI admission exchange failed")?;
            return Ok("ABCI admission exchange completed. No activation.".to_owned());
        }
        (Some("abci-init"), [_, _, _]) => {
            let current = head(params)?;
            if current.height != 0 {
                return Err(INVALID);
            }
            let store = Store::reopen(root, &keys, &entries, current).map_err(|_| STORAGE)?;
            super::info::serve(
                &store,
                super::info::Endpoint::InitChain {
                    chain: entries[0].0.chain,
                    keys,
                },
            )
            .map_err(|_| "ABCI InitChain exchange failed")?;
            return Ok("ABCI InitChain and Flush completed. No activation.".to_owned());
        }
        (Some("abci-info"), [_, _, _]) => {
            let store = Store::reopen(root, &keys, &entries, head(params)?).map_err(|_| STORAGE)?;
            super::info::serve(&store, super::info::Endpoint::Info)
                .map_err(|_| "ABCI Info exchange failed")?;
            return Ok("ABCI Info and Flush completed. No activation.".to_owned());
        }
        (Some("init"), []) => {
            let store = Store::create(root, &keys, &entries).map_err(|_| STORAGE)?;
            return Ok(report("initialized", store.head()));
        }
        (Some(action @ ("check-at" | "preview-next" | "advance")), [_, _, _, rest @ ..]) => {
            let current = head(&params[..3])?;
            let store = Store::reopen(root, &keys, &entries, current).map_err(|_| STORAGE)?;
            if action == "check-at" && rest.is_empty() {
                return Ok(report("verified", store.head()));
            }
            let (payload, input) = rest.split_last().ok_or(CHECKPOINT_USAGE)?;
            let bytes = if payload == "--empty" {
                None
            } else {
                Some(read_file(Path::new(payload), wire::MAX_BYTES)?)
            };
            let transaction = bytes.as_deref();
            let txs = transaction.as_slice();
            return match (action, input) {
                ("preview-next", [new_block]) => store
                    .preview_next(id(new_block)?, txs)
                    .map(|h| report("uncommitted", h))
                    .map_err(|_| INVALID),
                ("advance", [_, _, _]) => store
                    .advance(head(input)?, txs)
                    .map(|h| report("saved", h))
                    .map_err(|_| STORAGE),
                _ => Err(CHECKPOINT_USAGE),
            };
        }
        (Some("save" | "check"), _) => {}
        _ => return Err(CHECKPOINT_USAGE),
    }
    let [block, hash, tail @ ..] = params else {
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
        Ok("DHAC lab checkpoint saved at height 1. No activation.".to_owned())
    } else {
        let _verified = Store::reopen(root, &keys, &entries, expected).map_err(|_| STORAGE)?;
        Ok("DHAC lab checkpoint matched supplied head at height 1. No activation.".to_owned())
    }
}

pub fn checkpoint_command(args: impl Iterator<Item = OsString>) -> ExitCode {
    // Keep one extra argument beyond the longest valid command to reject suffixes.
    match run(&args.take(22).collect::<Vec<_>>()) {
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
