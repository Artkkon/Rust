//! Loopback by default. A one-shot operator relay requires separate opt-in.
mod meter;
mod probe;
mod worker;

use dh_relay_lab::Result;
use libp2p::{multiaddr::Protocol, Multiaddr};
use std::{env, net::Ipv4Addr, process::ExitCode, time::Duration};

fn loopback(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(port))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => tokio::time::timeout(Duration::from_secs(30), probe::run())
            .await
            .unwrap_or(Err("probe deadline")),
        [arg] if arg == "--worker" => tokio::time::timeout(Duration::from_secs(25), worker::run())
            .await
            .unwrap_or(Err("relay deadline")),
        [arg] if arg == "--serve-once" => worker::serve_once().await,
        _ => Err("usage: dh-relay-lab [--serve-once]"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("FAILED {reason}");
            ExitCode::FAILURE
        }
    }
}
