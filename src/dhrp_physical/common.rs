//! Test-only, out-of-band orchestration. The operator publishes complete
//! public inputs atomically in a new private directory. No socket supplies
//! trust anchors and there is no fallback to previous runs or node state.
use crate::{demo_payload_transport, owner_file_access};
use libp2p::PeerId;
use std::{env, io::Read, net::Ipv4Addr, path::PathBuf, time::Duration};

pub(super) type Result<T> = std::result::Result<T, &'static str>;

pub(super) fn setting(name: &str) -> Result<String> {
    env::var(name).map_err(|_| "missing laboratory setting")
}

pub(super) fn ip(name: &str) -> Result<Ipv4Addr> {
    let value = setting(name)?;
    if value == "127.0.0.1" {
        return Ok(Ipv4Addr::LOCALHOST);
    }
    demo_payload_transport::parse_lan_ip(&value)
}

pub(super) fn port(name: &str) -> Result<u16> {
    setting(name)?
        .parse()
        .ok()
        .filter(|n| *n != 0)
        .ok_or("expected nonzero TCP port")
}

pub(super) fn peer(text: &str) -> Result<PeerId> {
    let id: PeerId = text.parse().map_err(|_| "invalid lab peer")?;
    if id.to_string() != text {
        return Err("noncanonical lab peer");
    }
    Ok(id)
}

pub(super) struct Run(pub(super) PathBuf);

impl Run {
    pub(super) fn create(role: &str) -> Result<Self> {
        let path = PathBuf::from(env::var_os("DH_DHRP_RUN").ok_or("missing fresh DH_DHRP_RUN")?);
        if !path.is_absolute() || path.file_name().is_none() {
            return Err("absolute fresh laboratory directory required");
        }
        owner_file_access::init_private_directory(&path)?;
        let run = Self(path);
        run.publish("lab.role", role)?;
        Ok(run)
    }

    pub(super) fn publish(&self, name: &str, data: impl AsRef<[u8]>) -> Result<()> {
        owner_file_access::publish_new_private(&self.0.join(name), data.as_ref())
    }

    fn read(&self, name: &str) -> Result<String> {
        let path = self.0.join(name);
        let mut bytes = Vec::new();
        owner_file_access::open_regular(&path, true)?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read control file")?;
        if bytes.is_empty()
            || bytes.len() > 4096
            || !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return Err("expected one bounded ASCII line without a newline");
        }
        String::from_utf8(bytes).map_err(|_| "invalid control token")
    }

    pub(super) async fn input(&self, name: &'static str) -> Result<String> {
        println!("LAB WAIT {name}");
        let path = self.0.join(name);
        while !path
            .try_exists()
            .map_err(|_| "cannot inspect control file")?
        {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        self.read(name)
    }
}

// Files copied directly by a shell can inherit incompatible ACLs or be
// observed mid-write. Accept only the named public inputs via local stdin.
#[test]
#[ignore = "operator import into a fresh running lab only"]
fn import_public() -> Result<()> {
    let path = PathBuf::from(env::var_os("DH_DHRP_RUN").ok_or("missing lab path")?);
    if !path.is_absolute() {
        return Err("absolute lab path required");
    }
    let dir = Run(path);
    let allowed: &[&str] = match dir.read("lab.role")?.as_str() {
        "owner" => &[
            "host1.peer",
            "host2.peer",
            "issue",
            "host1.ready",
            "host2.ready",
            "first.stopped",
            "replay.ready",
            "fetch.ready",
        ],
        "host1" => &["ticket", "roster.pin", "approve.pin"],
        "host2" => &["ticket", "roster.pin", "fetch.peer", "approve.pin"],
        _ => return Err("not a DHRP laboratory directory"),
    };
    let mut input = String::new();
    std::io::stdin()
        .lock()
        .take(8193)
        .read_to_string(&mut input)
        .map_err(|_| "invalid public input")?;
    let fields = parse_inputs(&input, allowed)?;
    // Publish release markers last regardless of input order.
    for name in allowed {
        if let Some((_, value)) = fields.iter().find(|(n, _)| n == name) {
            dir.publish(name, value)?;
        }
    }
    Ok(())
}

fn parse_inputs<'a>(input: &'a str, allowed: &[&str]) -> Result<Vec<(&'a str, &'a str)>> {
    if input.is_empty() || input.len() > 8192 {
        return Err("invalid control bundle length");
    }
    let mut fields = Vec::new();
    for line in input.lines() {
        let (name, value) = line.split_once('=').ok_or("expected name=value")?;
        if !allowed.contains(&name)
            || fields.iter().any(|(n, _)| *n == name)
            || value.is_empty()
            || value.len() > 4096
            || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err("invalid public control field");
        }
        fields.push((name, value));
    }
    Ok(fields)
}

#[test]
fn operator_controls_are_bounded_and_cannot_supply_output_paths() {
    let allowed = &["ticket", "approve.pin"];
    assert_eq!(
        parse_inputs("ticket=a b\r\napprove.pin=c\r\n", allowed).unwrap(),
        vec![("ticket", "a b"), ("approve.pin", "c")]
    );
    for invalid in [
        "",
        "ticket=",
        "ticket=x\nticket=y",
        "../ticket=x",
        "complete=x",
        "fetch.ready=x",
        "ticket=a\tb",
        "ticket=a\0b",
        "ticket=é",
    ] {
        assert!(parse_inputs(invalid, allowed).is_err());
    }
    assert!(parse_inputs(&format!("ticket={}", "x".repeat(4097)), allowed).is_err());
}

pub(super) async fn limited(task: impl std::future::Future<Output = Result<()>>) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(600), task)
        .await
        .map_err(|_| "lab phase timed out")?
}
