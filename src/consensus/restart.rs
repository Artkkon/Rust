//! One bounded DHRE1 summary from a file or a trusted offline helper.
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
    parse(&read_file(path, LIMIT)?)
}

const LIMIT: usize = 512;
const EXPORT: &str = "offline DHRE1 export failed; keep the engine stopped and verify inputs";

pub(super) fn export(
    exe: &Path,
    data: &Path,
    chain: &[u8],
    prior: Head,
) -> Result<Engine, &'static str> {
    if !exe.is_absolute() || !exe.is_file() || !data.is_dir() {
        return Err(INVALID);
    }
    #[cfg(windows)]
    if !exe
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(INVALID);
    }
    let hex = |id: [u8; 32]| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut command = std::process::Command::new(exe);
    command
        .arg(data)
        .arg(std::str::from_utf8(chain).map_err(|_| INVALID)?)
        .arg(hex(prior.block))
        .arg(hex(prior.app_hash));
    parse(&bounded_output(&mut command)?)
}

pub(super) fn bounded_output(command: &mut std::process::Command) -> Result<Vec<u8>, &'static str> {
    use std::{
        io::Read,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| EXPORT)?;
    // The trusted helper has no descendants. Its complete output fits in a
    // pipe. A stalled or excessively verbose helper must not block startup.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err(EXPORT),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(EXPORT);
            }
        }
    }
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or(EXPORT)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| EXPORT)?;
    if bytes.len() > LIMIT {
        return Err(EXPORT);
    }
    Ok(bytes)
}

fn parse(data: &[u8]) -> Result<Engine, &'static str> {
    let mut lines = std::str::from_utf8(data).map_err(|_| INVALID)?.lines();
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
