//! A default child and an explicitly requested operator session share the same limits.
mod once;
mod traffic;
use crate::loopback;
use dh_relay_lab::{allow, Result};
use futures::StreamExt;
use libp2p::{
    connection_limits::{self, ConnectionLimits},
    core::upgrade,
    identity::Keypair,
    multiaddr::Protocol,
    noise, relay,
    swarm::SwarmEvent,
    tcp, yamux, Multiaddr, PeerId, SwarmBuilder, Transport,
};
use std::{
    io::{self, BufRead, Read, Write},
    sync::Arc,
    time::Duration,
};
use tokio::sync::oneshot;

pub const MAX_BYTES: u64 = 64 * 1024;
pub const MAX_SECONDS: u64 = 10;

// See the Infallible guard note in lib.rs.
#[allow(unreachable_code)]
mod behaviour {
    use dh_relay_lab::Allow;
    use libp2p::{connection_limits, relay, swarm::NetworkBehaviour};

    #[derive(NetworkBehaviour)]
    pub(super) struct Server {
        pub(super) allowed: Allow,
        pub(super) limits: connection_limits::Behaviour,
        pub(super) relay: relay::Behaviour,
    }
}
use behaviour::{Server, ServerEvent};

impl Server {
    fn new(me: PeerId, sender: PeerId, receiver: PeerId) -> Self {
        let limits = ConnectionLimits::default()
            .with_max_pending_incoming(Some(2))
            .with_max_pending_outgoing(Some(0))
            .with_max_established(Some(2))
            .with_max_established_per_peer(Some(1))
            .with_max_established_outgoing(Some(0));
        let config = relay::Config {
            max_reservations: 1,
            max_reservations_per_peer: 1,
            // Both the 25s child and 120s manual session end before renewal.
            reservation_duration: Duration::from_secs(240),
            max_circuits: 1,
            max_circuits_per_peer: 1,
            max_circuit_duration: Duration::from_secs(MAX_SECONDS),
            max_circuit_bytes: MAX_BYTES,
            ..Default::default()
        };
        Self {
            allowed: allow(sender, receiver),
            limits: connection_limits::Behaviour::new(limits),
            relay: relay::Behaviour::new(me, config),
        }
    }
}

fn pins(line: &str) -> Result<(PeerId, PeerId)> {
    let (a, b) = line
        .strip_suffix('\n')
        .and_then(|s| s.split_once(' '))
        .ok_or("bad pins")?;
    let a = a.parse().map_err(|_| "bad sender")?;
    let b = b.parse().map_err(|_| "bad receiver")?;
    if a == b {
        return Err("duplicate pins");
    }
    Ok((a, b))
}

// A blocking stdin read must not hold up the runtime after the child deadline.
// Closing the private pipe also stops the worker if the parent disappears.
pub async fn run() -> Result<()> {
    let (init, start) = oneshot::channel();
    let (stop, end) = oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let mut input = io::stdin().lock();
            let mut line = String::new();
            if input.by_ref().take(128).read_line(&mut line).is_ok() {
                let _ = init.send(pins(&line));
                let _ = stop.send(matches!(input.read(&mut [0]), Ok(0)));
            }
        })
        .map_err(|_| "control thread")?;
    let (sender, receiver) = start.await.map_err(|_| "control pipe")??;
    session(sender, receiver, Mode::Child, end).await
}

pub async fn serve_once() -> Result<()> {
    let (setup, end) = once::operator().await?;
    tokio::time::timeout(
        Duration::from_secs(120),
        session(
            setup.sender,
            setup.receiver,
            Mode::Operator(setup.bind),
            end,
        ),
    )
    .await
    .unwrap_or(Err("operator deadline"))
}

enum Mode {
    Child,
    Operator(Multiaddr),
}

async fn session(
    sender: PeerId,
    receiver: PeerId,
    mode: Mode,
    mut end: oneshot::Receiver<bool>,
) -> Result<()> {
    let manual = matches!(mode, Mode::Operator(_));
    let bind = match mode {
        Mode::Child => loopback(0),
        Mode::Operator(addr) => addr,
    };
    let key = Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    let totals = Arc::new(traffic::Traffic::default());
    let tracker = Arc::clone(&totals);
    let tcp = tcp::tokio::Transport::new(tcp::Config::default())
        .map(move |socket, _| tracker.track(socket))
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&key).map_err(|_| "relay Noise")?)
        .multiplex(yamux::Config::default());
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_other_transport(|_| tcp)
        .map_err(|_| "relay transport")?
        .with_behaviour(|_| Server::new(me, sender, receiver))
        .map_err(|_| "relay behaviour")?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(15))
                .with_max_negotiating_inbound_streams(4)
        })
        .build();
    let listener = swarm.listen_on(bind.clone()).map_err(|_| "relay bind")?;
    let mut interface = bind;
    let requested = interface.pop().ok_or("missing TCP port")?;
    let mut reserved = false;
    let mut routed = false;
    loop {
        tokio::select! {
            result = &mut end => {
                return match result {
                    _ if manual => Err("operator stopped"),
                    Ok(true) if reserved && routed => {
                        let (rx, tx) = totals.totals();
                        let mut pipe = io::stdout().lock();
                        writeln!(pipe, "{rx} {tx}").and_then(|_| pipe.flush()).map_err(|_| "traffic pipe")
                    }
                    _ => Err("incomplete relay session"),
                };
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::NewListenAddr { listener_id, address } => {
                    let Some(Protocol::Tcp(port)) = address.iter().last() else {
                        return Err("relay port");
                    };
                    if listener_id != listener || port == 0
                        || (requested != Protocol::Tcp(0) && requested != Protocol::Tcp(port))
                        || address != interface.clone().with(Protocol::Tcp(port))
                    {
                        return Err("unexpected relay listener");
                    }
                    // Only advertise the actual socket, with no external address override.
                    swarm.add_external_address(address.clone());
                    let mut pipe = io::stdout().lock();
                    if manual {
                        writeln!(pipe, "LOCAL_RELAY {address}/p2p/{me} (temporary, share privately)")
                            .map_err(|_| "relay output")?;
                        writeln!(pipe, "Press Enter to stop; limit 120 seconds").map_err(|_| "relay output")?;
                    } else {
                        writeln!(pipe, "{port} {me}").map_err(|_| "ready pipe")?;
                    }
                    pipe.flush().map_err(|_| "ready pipe")?;
                }
                SwarmEvent::Behaviour(ServerEvent::Relay(event)) => match event {
                    relay::Event::ReservationReqAccepted { src_peer_id, renewed: false }
                        if !reserved && src_peer_id == receiver => {
                            reserved = true;
                            if manual { println!("RELAY_RESERVED"); }
                        }
                    relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id }
                        if reserved && !routed && src_peer_id == sender && dst_peer_id == receiver => {
                            routed = true;
                            if manual { println!("RELAY_CIRCUIT"); }
                        }
                    relay::Event::CircuitClosed { error, .. } if manual && routed => {
                        if let Some(reason) = error.as_ref().and_then(limit_reason) {
                            return Err(reason);
                        }
                        break;
                    }
                    relay::Event::ReservationClosed { .. } | relay::Event::ReservationTimedOut { .. }
                        if manual && reserved && !routed => return Err("reservation ended"),
                    relay::Event::ReservationReqAccepted { .. } | relay::Event::CircuitReqAccepted { .. }
                        => return Err("unexpected relay participants"),
                    // Reject extra work without tearing down the admitted session.
                    relay::Event::CircuitReqDenied { status: relay::StatusCode::ResourceLimitExceeded, .. }
                        if routed => {
                            if manual { println!("RELAY_REFUSED circuit_limit"); }
                        }
                    relay::Event::ReservationReqDenied { status: relay::StatusCode::ResourceLimitExceeded, .. }
                        if reserved => {
                            if manual { println!("RELAY_REFUSED reservation_limit"); }
                        }
                    relay::Event::CircuitReqDenied { .. } | relay::Event::ReservationReqDenied { .. }
                        => return Err("relay refused request"),
                    _ => {}
                },
                SwarmEvent::ConnectionClosed { .. } if manual && routed => break,
                SwarmEvent::ListenerClosed { .. } | SwarmEvent::ListenerError { .. }
                    => return Err("relay listener stopped"),
                _ => {}
            }
        }
    }
    // A closed channel alone cannot prove delivery. Only the sender verifies the echo.
    let (rx, tx) = totals.totals();
    println!("RELAY_ENDED relay_tcp_rx_bytes={rx} relay_tcp_tx_bytes={tx}");
    Ok(())
}

// libp2p-relay 0.22.0 reports the byte cap as an untyped I/O error.
// This is diagnostic only. The relay library itself enforces both caps.
fn limit_reason(error: &io::Error) -> Option<&'static str> {
    match error.kind() {
        io::ErrorKind::TimedOut => Some("relay circuit duration limit"),
        io::ErrorKind::Other if error.to_string() == "Max circuit bytes reached." => {
            Some("relay circuit byte limit")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
