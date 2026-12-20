//! Two ephemeral clients, neither of which opens a direct TCP listener.
use crate::{loopback, meter::Meter, worker};
use dh_relay_lab::{Endpoint, Relay, Result, Role, PAYLOAD_BYTES};
use libp2p::{identity::Keypair, multiaddr::Protocol};
use std::{env, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
    time::{timeout, Instant},
};

// Only the port and temporary pin cross the private ready pipe. No host input.
fn endpoint(line: &str) -> Result<Relay> {
    let (port, id) = line
        .strip_suffix('\n')
        .and_then(|s| s.split_once(' '))
        .ok_or("relay readiness")?;
    let port = port.parse::<u16>().map_err(|_| "relay port")?;
    let id = id.parse().map_err(|_| "relay pin")?;
    if port == 0 {
        return Err("unbound relay");
    }
    Relay::pinned(loopback(port).with(Protocol::P2p(id)))
}

pub async fn run() -> Result<()> {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let src = a.public().to_peer_id();
    let dst = b.public().to_peer_id();
    let mut child = Command::new(env::current_exe().map_err(|_| "executable")?)
        .arg("--worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "relay spawn")?;
    let mut control = child.stdin.take().ok_or("control pipe")?;
    control
        .write_all(format!("{src} {dst}\n").as_bytes())
        .await
        .map_err(|_| "write pins")?;
    let stdout = child.stdout.take().ok_or("ready pipe")?;
    let mut line = String::new();
    let mut report = BufReader::new(stdout.take(192));
    report
        .read_line(&mut line)
        .await
        .map_err(|_| "read ready")?;
    let relay = endpoint(&line)?;
    let mut sender = Endpoint::new(a, relay.clone(), dst, Role::Send)?;
    let mut receiver = Endpoint::new(b, relay, src, Role::Receive)?;
    println!(
        "READY scope=loopback peers=2 max_circuits=1 max_circuit_secs={} max_circuit_bytes={}",
        worker::MAX_SECONDS,
        worker::MAX_BYTES
    );
    let mut meter = Meter::start(child.id().ok_or("relay exited")?)?;
    meter.finish("idle").await?;
    timeout(Duration::from_secs(6), receiver.reserve())
        .await
        .map_err(|_| "reservation timeout")??;
    meter.finish("reserve").await?;
    let start = Instant::now();
    timeout(Duration::from_secs(7), async {
        tokio::try_join!(sender.send(), receiver.receive())
    })
    .await
    .map_err(|_| "exchange timeout")??;
    let micros = start.elapsed().as_micros();
    meter.finish("exchange").await?;
    drop(control);
    if !child.wait().await.map_err(|_| "relay wait")?.success() {
        return Err("relay did not confirm circuit");
    }
    line.clear();
    report
        .read_line(&mut line)
        .await
        .map_err(|_| "read traffic")?;
    let (rx, tx) = line.trim_end().split_once(' ').ok_or("missing traffic")?;
    let rx = rx
        .parse::<std::num::NonZeroU64>()
        .map_err(|_| "invalid rx")?;
    let tx = tx
        .parse::<std::num::NonZeroU64>()
        .map_err(|_| "invalid tx")?;
    println!("TRAFFIC relay_tcp_rx_bytes={rx} relay_tcp_tx_bytes={tx}");
    println!(
        "DELIVERED route=p2p-circuit request_bytes={PAYLOAD_BYTES} echo_bytes={PAYLOAD_BYTES} dial_and_echo_us={micros}"
    );
    Ok(())
}
