//! Opt-in outbound-only pair, never started by the default local lab.
use dh_relay_lab::{Endpoint, Relay, Result, Role, PAYLOAD_BYTES};
use libp2p::identity::Keypair;
use std::{
    env,
    io::{self, BufRead, Read, Write},
    process::ExitCode,
    time::Duration,
};
use tokio::time::{timeout, Instant};

fn input(prompt: &str) -> Result<String> {
    println!("{prompt}");
    io::stdout().flush().map_err(|_| "prompt")?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(192)
        .read_line(&mut line)
        .map_err(|_| "input")?;
    if !line.ends_with('\n') || !line.is_ascii() {
        return Err("missing or invalid input");
    }
    Ok(line.trim().to_owned())
}

async fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let role = match args.as_slice() {
        [arg] if arg == "send" => Role::Send,
        [arg] if arg == "receive" => Role::Receive,
        _ => return Err("usage: dh-relay-pair send | receive"),
    };
    let key = Keypair::generate_ed25519();
    println!(
        "LOCAL_PEER {} (temporary, share privately)",
        key.public().to_peer_id()
    );
    let relay = Relay::pinned(
        input("Enter the approved relay /ip4/<ip>/tcp/<port>/p2p/<verified-id>")?
            .parse()
            .map_err(|_| "bad relay address")?,
    )?;
    let sending = matches!(role, Role::Send);
    let other = input(if sending {
        "Wait for RESERVED on the receiver, then enter its verified temporary PeerId"
    } else {
        "Enter the sender's verified temporary PeerId"
    })?
    .parse()
    .map_err(|_| "bad remote pin")?;

    // No transport exists until both pins have been supplied.
    let mut endpoint = Endpoint::new(key, relay, other, role)?;
    let start = Instant::now();
    let result = exchange(&mut endpoint, sending, start).await;
    if result.is_err() {
        let role = if sending { "send" } else { "receive" };
        eprintln!(
            "DIAGNOSTIC role={role} {} elapsed_ms={}",
            endpoint.diagnostic(),
            start.elapsed().as_millis()
        );
    }
    result
}

async fn exchange(endpoint: &mut Endpoint, sending: bool, start: Instant) -> Result<()> {
    if sending {
        timeout(Duration::from_secs(25), endpoint.send())
            .await
            .map_err(|_| "exchange timeout")??;
        println!("DELIVERED route=p2p-circuit request_bytes={PAYLOAD_BYTES} echo_bytes={PAYLOAD_BYTES} dial_and_echo_us={}",
            start.elapsed().as_micros());
    } else {
        timeout(Duration::from_secs(20), endpoint.reserve())
            .await
            .map_err(|_| "reservation timeout")??;
        timeout(Duration::from_secs(90), endpoint.receive())
            .await
            .map_err(|_| "receive timeout")??;
        endpoint.drain().await;
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("FAILED {reason}");
            ExitCode::FAILURE
        }
    }
}
