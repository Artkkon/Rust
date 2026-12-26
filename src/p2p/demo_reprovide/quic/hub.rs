//! An opt-in, single-circuit relay for a specific ordered pair.
//! No hosting or snapshot protocol, directory or persistent node identity.
use super::{
    path::{self, quic_addr, Pin},
    Error,
};
use futures::StreamExt;
use libp2p::{
    allow_block_list::{AllowedPeers, Behaviour as Allow},
    connection_limits::{self, ConnectionLimits},
    identity::Keypair,
    multiaddr::Protocol,
    relay, request_response as rr,
    swarm::{dial_opts::DialOpts, NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, SwarmBuilder,
};
use std::{ffi::OsString, io::Write, net::Ipv4Addr, time::Duration};

#[derive(NetworkBehaviour)]
struct Hub {
    allowed: Allow<AllowedPeers>,
    limits: connection_limits::Behaviour,
    relay: relay::Behaviour,
    ready: path::Ready,
}

fn single(expected: Pin) -> impl FnMut(PeerId, &Multiaddr, std::time::Instant) -> bool {
    let mut used = false;
    move |id, addr, _| {
        if used || !expected.matches(id, addr) {
            return false;
        }
        used = true;
        true
    }
}

impl Hub {
    fn new(me: PeerId, host: &Pin, client: &Pin) -> Self {
        let mut allowed = Allow::default();
        allowed.allow_peer(host.peer);
        allowed.allow_peer(client.peer);
        let limits = ConnectionLimits::default()
            .with_max_pending_incoming(Some(4))
            .with_max_pending_outgoing(Some(2))
            .with_max_established(Some(2))
            .with_max_established_per_peer(Some(1));
        let mut config = relay::Config {
            max_reservations: 1,
            max_reservations_per_peer: 1,
            reservation_duration: Duration::from_secs(120),
            max_circuits: 1,
            max_circuits_per_peer: 1,
            max_circuit_duration: Duration::from_secs(30),
            max_circuit_bytes: 512 * 1024,
            ..Default::default()
        };
        // Apply both role checks before accepting anything, not just at event time.
        config
            .reservation_rate_limiters
            .push(Box::new(single(host.clone())));
        config
            .circuit_src_rate_limiters
            .push(Box::new(single(client.clone())));
        Self {
            allowed,
            limits: connection_limits::Behaviour::new(limits),
            relay: relay::Behaviour::new(me, config),
            ready: path::readiness(rr::ProtocolSupport::Inbound),
        }
    }
}

pub(crate) fn run(args: Vec<OsString>) -> Result<(), Error> {
    let usage =
        "demo-quic-relay auto|loopback <pinned-host-QUIC-address> <pinned-client-QUIC-address>";
    let [mode, host, client] = args.as_slice() else {
        return Err(usage.into());
    };
    let local = match mode.to_str() {
        Some("loopback") => true,
        Some("auto") => false,
        _ => return Err(usage.into()),
    };
    let host = Pin::parse(host.to_str().ok_or(usage)?, local)?;
    let client = Pin::parse(client.to_str().ok_or(usage)?, local)?;
    if host.peer == client.peer || host.addr == client.addr {
        return Err(usage.into());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut stop = crate::node_shutdown::Signals::install()?;
            let session = tokio::time::timeout(Duration::from_secs(65), serve(local, host, client));
            tokio::select! {
                result = session => result.map_err(|_| "relay deadline")?,
                _ = stop.wait() => Err("relay interrupted".into()),
            }
        })
}

async fn serve(local: bool, host: Pin, client: Pin) -> Result<(), Error> {
    let (listen, public) = if local {
        let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let std::net::SocketAddr::V4(addr) = sock.local_addr()? else {
            return Err("IPv4 required".into());
        };
        (quic_addr(addr), quic_addr(addr))
    } else {
        let (_socket, local, mapped) = super::super::stun::candidate(Ipv4Addr::UNSPECIFIED).await?;
        (quic_addr(local), quic_addr(mapped))
    };
    if [&host, &client]
        .iter()
        .any(|p| p.addr == public || p.addr == listen)
    {
        return Err("relay endpoint collision".into());
    }
    serve_on(
        local,
        host,
        client,
        Keypair::generate_ed25519(),
        listen,
        public,
    )
    .await
}

pub(super) async fn serve_on(
    local: bool,
    host: Pin,
    client: Pin,
    key: Keypair,
    listen: Multiaddr,
    public: Multiaddr,
) -> Result<(), Error> {
    let me = key.public().to_peer_id();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic_config(|mut c| {
            // Cover out-of-band approval and the initial direct attempt.
            c.handshake_timeout = Duration::from_secs(40);
            c
        })
        .with_behaviour(|_| Hub::new(me, &host, &client))?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(35))
                .with_max_negotiating_inbound_streams(4)
        })
        .with_connection_timeout(Duration::from_secs(41))
        .build();
    swarm.add_external_address(public.clone());
    let listener = swarm.listen_on(listen.clone())?;
    let mut pending = None;
    let mut reserved = false;
    let mut announced = false;
    let mut circuit = false;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if listener_id == listener && address == listen => {
                println!("RELAY {}", public.clone().with(Protocol::P2p(me)));
                std::io::stdout().flush()?;
                if !local {
                    for p in [&host, &client] {
                        swarm
                            .dial(
                                DialOpts::peer_id(p.peer)
                                    .addresses(vec![p.addr.clone()])
                                    .override_role()
                                    .allocate_new_port()
                                    .build(),
                            )
                            .map_err(|_| "relay contact failed")?;
                    }
                }
            }
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                if endpoint.is_relayed()
                    || ![&host, &client]
                        .iter()
                        .any(|p| p.matches(peer_id, endpoint.get_remote_address()))
                {
                    return Err("unapproved relay link".into());
                }
                println!("RELAY LINK AUTHENTICATED");
            }
            SwarmEvent::Behaviour(HubEvent::Ready(rr::Event::Message {
                peer,
                message:
                    rr::Message::Request {
                        request, channel, ..
                    },
                ..
            })) if peer == client.peer && pending.is_none() && !announced => {
                pending = Some((channel, request));
            }
            SwarmEvent::Behaviour(HubEvent::Ready(rr::Event::ResponseSent { peer, .. }))
                if peer == client.peer => {}
            SwarmEvent::Behaviour(HubEvent::Relay(relay::Event::ReservationReqAccepted {
                src_peer_id,
                renewed: false,
            })) if src_peer_id == host.peer && !reserved => {
                reserved = true;
                println!("RELAY HOST RESERVED");
            }
            SwarmEvent::Behaviour(HubEvent::Relay(relay::Event::CircuitReqAccepted {
                src_peer_id,
                dst_peer_id,
            })) => {
                if !announced || circuit || src_peer_id != client.peer || dst_peer_id != host.peer {
                    return Err("unexpected relay circuit".into());
                }
                circuit = true;
                println!("RELAY CIRCUIT ACCEPTED");
            }
            SwarmEvent::Behaviour(HubEvent::Relay(relay::Event::CircuitClosed { .. }))
            | SwarmEvent::ConnectionClosed { .. }
                if circuit =>
            {
                // Only the two endpoints can verify application delivery.
                println!("RELAY SESSION ENDED");
                return Ok(());
            }
            SwarmEvent::Behaviour(HubEvent::Ready(_))
            | SwarmEvent::ConnectionClosed { .. }
            | SwarmEvent::ListenerError { .. }
            | SwarmEvent::ListenerClosed { .. }
            | SwarmEvent::OutgoingConnectionError { .. } => return Err("relay link failed".into()),
            _ => {}
        }
        // Never guess reservation latency. Echo one readiness challenge only
        // after the pinned host's reservation has actually been accepted.
        if reserved {
            if let Some((channel, nonce)) = pending.take() {
                swarm
                    .behaviour_mut()
                    .ready
                    .send_response(channel, nonce)
                    .map_err(|_| "readiness channel closed")?;
                announced = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;
    #[test]
    fn one_use_per_role_and_endpoint() {
        let id = Keypair::generate_ed25519().public().to_peer_id();
        let addr = quic_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15203));
        let mut permit = single(Pin {
            peer: id,
            addr: addr.clone(),
        });
        let now = std::time::Instant::now();
        assert!(!permit(PeerId::random(), &addr, now));
        assert!(!permit(id, &Multiaddr::empty(), now));
        assert!(permit(id, &addr, now));
        assert!(!permit(id, &addr, now));
    }
}
