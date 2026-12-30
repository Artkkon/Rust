//! A single native process for a disposable signed read. The only input
//! channel is the trusted coordinator's bounded approval record on stdin.
use super::path::quic_addr as address;
use super::{
    super::{
        fixture::{self, Prepared, Role},
        pin, stun,
    },
    path::Pin,
    Error, Route, Source,
};
use libp2p::PeerId;
use serde::Deserialize;
use std::{
    ffi::OsString,
    io::{BufRead, Write},
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, time::timeout};

mod receipt;

const USAGE: &str = "demo-quic-session auto|loopback <workload-hex> client|publisher [<approved-client-peer>] [--allow-relay|--receipt-lab]";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Approval {
    role: String,
    address: String,
    peer: String,
    issuer: Option<String>,
    relay: Option<String>,
    start_at_ms: Option<u64>,
}

fn read_record(reader: impl BufRead) -> Result<Approval, Error> {
    bounded_record(reader)
}
fn bounded_record<T: serde::de::DeserializeOwned>(reader: impl BufRead) -> Result<T, Error> {
    let mut line = Vec::new();
    reader.take(514).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err("missing or oversized approval".into());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > 512 {
        return Err("oversized approval".into());
    }
    serde_json::from_slice(&line).map_err(|_| "invalid session approval".into())
}

struct Session {
    socket: UdpSocket,
    local: SocketAddrV4,
    external: SocketAddrV4,
    input: Prepared,
    client: Option<PeerId>,
    allow_relay: bool,
    workload: String,
}

impl Session {
    fn pairing(&self) -> serde_json::Value {
        let mut record = serde_json::json!({
            "role": if self.client.is_some(){"publisher"}else{"client"},
            "address":address(self.external).to_string(),
            "peer":self.input.peer.to_string(),
        });
        if let Some(key) = &self.input.publisher {
            record["issuer"] = key.clone().into();
        }
        record
    }

    fn approve(&self, other: Approval) -> Result<(Route, String), Error> {
        let local = self.local.ip().is_loopback();
        let remote = Pin::parse(&format!("{}/p2p/{}", other.address, other.peer), local)?;
        let via = other
            .relay
            .as_deref()
            .map(|s| Pin::parse(s, local))
            .transpose()?;
        let me = self.input.peer;
        let listen = address(self.local);
        let public = address(self.external);
        if remote.peer == me
            || remote.addr == listen
            || remote.addr == public
            || self.allow_relay != via.is_some()
            || via.as_ref().is_some_and(|p| {
                p.peer == me
                    || p.peer == remote.peer
                    || p.addr == remote.addr
                    || p.addr == listen
                    || p.addr == public
            })
        {
            return Err("invalid or unapproved route".into());
        }
        let issuer = match (&self.client, &self.input.publisher, other.issuer) {
            (Some(client), Some(issuer), None)
                if other.role == "client" && *client == remote.peer =>
            {
                issuer.clone()
            }
            (None, None, Some(issuer)) if other.role == "publisher" => issuer,
            _ => return Err("incorrect session role or issuer".into()),
        };
        let route = Route {
            listen,
            remote: remote.addr,
            local_peer: me,
            remote_peer: remote.peer,
            serving: self.client.is_some(),
            via,
            #[cfg(test)]
            disconnect_before_ack: false,
        };
        Ok((route, issuer))
    }

    async fn wait(&self) -> Result<(Route, String), Error> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new().spawn(move || {
            let _ = tx.send(read_record(std::io::stdin().lock()));
        })?;
        let approved = async {
            let other = rx.await??;
            let at = other.start_at_ms;
            let pair = self.approve(other)?;
            if let Some(ms) = at {
                let target = UNIX_EPOCH
                    .checked_add(Duration::from_millis(ms))
                    .ok_or("invalid start time")?;
                let wait = target
                    .duration_since(SystemTime::now())
                    .map_err(|_| "expired start time")?;
                if wait > Duration::from_secs(30) {
                    return Err("start time too distant".into());
                }
                tokio::time::sleep(wait).await;
                if target
                    .elapsed()
                    .is_ok_and(|d| d > Duration::from_millis(1500))
                {
                    return Err("missed session window".into());
                }
            }
            Ok(pair)
        };
        if self.local.ip().is_loopback() {
            approved.await
        } else {
            stun::hold(&self.socket, self.external, approved).await
        }
    }

    async fn execute(self) -> Result<(), Error> {
        let mut signals = crate::node_shutdown::Signals::install()?;
        println!("PAIR {}", self.pairing());
        std::io::stdout().flush()?;
        let approval = tokio::select! {
            result=timeout(Duration::from_secs(90),self.wait())=>result.map_err(|_|"approval expired")?,
            _=signals.wait()=>Err("approval interrupted".into()),
        };
        let root = self.input.tmp.path().join("lab");
        let grant = root.join("read.dhqr");
        let state = fixture::state_directory(&root);
        let instance = self.local.port().to_string();
        drop(self.socket);
        let result = match approval {
            Ok((route, issuer)) => {
                let source = Source::Signed {
                    workload: &self.workload,
                    issuer: &issuer,
                    grant: route.serving.then_some(grant.as_path()),
                };
                super::run_in(route, &instance, &state, &root, source).await
            }
            Err(error) => Err(error),
        };
        self.input.tmp.close()?;
        println!("CLEAN");
        result
    }
}

#[tokio::main(flavor = "current_thread")]
pub(crate) async fn run(args: Vec<OsString>) -> Result<(), Error> {
    let args = args
        .iter()
        .map(|v| v.to_str().ok_or(USAGE))
        .collect::<Result<Vec<_>, _>>()?;
    let (args, allow_relay, receipt_lab) = match args.as_slice() {
        [rest @ .., "--allow-relay"] => (rest, true, false),
        [rest @ .., "--receipt-lab"] => (rest, true, true),
        rest => (rest, false, false),
    };
    let [mode, workload, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    pin(workload).map_err(|_| USAGE)?;
    let (role, client) = match rest {
        ["client"] => (Role::Client, None),
        ["publisher", peer] => {
            let client = super::literal_peer(peer).map_err(|_| USAGE)?;
            super::grant::peer_key(client)?;
            (
                Role::Publisher {
                    client,
                    workload: workload.to_string(),
                },
                Some(client),
            )
        }
        _ => return Err(USAGE.into()),
    };
    let (socket, local, external) = candidate(mode).await?;
    let input = fixture::prepare(role, &local.port().to_string())?;
    let session = Session {
        socket,
        local,
        external,
        input,
        client,
        allow_relay,
        workload: workload.to_string(),
    };
    if receipt_lab {
        receipt::execute(session, mode).await
    } else {
        session.execute().await
    }
}

async fn candidate(mode: &str) -> Result<(UdpSocket, SocketAddrV4, SocketAddrV4), Error> {
    Ok(match mode {
        "auto" => stun::candidate(Ipv4Addr::UNSPECIFIED).await?,
        "loopback" => {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let std::net::SocketAddr::V4(addr) = socket.local_addr()? else {
                return Err(USAGE.into());
            };
            (socket, addr, addr)
        }
        _ => return Err(USAGE.into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_approval_requires_complete_and_unambiguous_json() {
        let fields = r#""role":"client","address":"a","peer":"b""#;
        for extra in ["", ",\"peer\":\"other\"", ",\"path\":\"local\""] {
            let line = format!("{{{fields}{extra}}}\r\n");
            assert_eq!(read_record(line.as_bytes()).is_ok(), extra.is_empty());
            assert!(read_record(line.trim_end().as_bytes()).is_err());
        }
        let too_long = format!("{{{fields}}}{}\n", " ".repeat(512));
        assert!(read_record(too_long.as_bytes()).is_err());
    }
}
