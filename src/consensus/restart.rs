//! Local, independently supplied engine summary. No engine DB access.
use super::{
    parse_id, read_file,
    recovery::{plan, Engine, LastBlock},
    Head, Path, INVALID, STORAGE,
};

fn height(raw: &str) -> Result<u64, &'static str> {
    let h = raw.parse::<u64>().map_err(|_| INVALID)?;
    if h > i64::MAX as u64 || h.to_string() != raw {
        return Err(INVALID);
    }
    Ok(h)
}

pub(super) fn snapshot(path: &Path) -> Result<Engine, &'static str> {
    let data = read_file(path, 512)?;
    let mut lines = std::str::from_utf8(&data).map_err(|_| INVALID)?.lines();
    let mut field = |key: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(key))
            .ok_or(INVALID)
    };
    if !field("DHRE1")?.is_empty() {
        return Err(INVALID);
    }
    let base = height(field("base=")?)?;
    let stored = height(field("stored=")?)?;
    let tip_block = parse_id(field("tip=")?).ok_or(INVALID)?;
    let state = Head {
        height: height(field("state-height=")?)?,
        block: parse_id(field("state-block=")?).ok_or(INVALID)?,
        app_hash: parse_id(field("state-apphash=")?).ok_or(INVALID)?,
    };
    let saved_response = match field("response=")? {
        "none" => None,
        pair => {
            let (h, hash) = pair.split_once(',').ok_or(INVALID)?;
            Some((height(h)?, parse_id(hash).ok_or(INVALID)?))
        }
    };
    if lines.next().is_some() {
        return Err(INVALID);
    }
    Ok(Engine {
        base,
        stored,
        tip_block,
        state,
        saved_response,
    })
}

pub(super) enum Decision {
    Serve,
    Aligned,
    Saved,
}

/// A one-block server can replay either one historical block or the
/// extra stored block. It must never ask the application to do both.
pub(super) fn decide(
    app: Head,
    prior: Head,
    next: Head,
    engine: Engine,
) -> Result<Decision, &'static str> {
    if engine.stored != next.height
        || engine.tip_block != next.block
        || (engine.state != prior && engine.state != next)
        || engine
            .saved_response
            .is_some_and(|r| r != (next.height, next.app_hash))
    {
        return Err(STORAGE);
    }
    let work = plan(app, engine).map_err(|_| STORAGE)?;
    match (work.historical, work.last) {
        (None, LastBlock::NoExtraBlock) => Ok(Decision::Aligned),
        (None, LastBlock::SavedResponse) => Ok(Decision::Saved),
        (None, LastBlock::RealApplication) => Ok(Decision::Serve),
        (Some((a, b)), LastBlock::NoExtraBlock) if a == next.height && b == a => {
            Ok(Decision::Serve)
        }
        _ => Err(STORAGE),
    }
}
