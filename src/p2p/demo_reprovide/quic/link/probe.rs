//! Disposable two-party exercise for the pinned helper. No on-disk node,
//! approval updates, address handoff after startup, or relay for data.
use super::{
    connected, meet, path, Approval, Backup, Candidate, End, Error, Link, Local, Mode, Pin,
    Progress,
};
use futures::StreamExt;
use libp2p::{identity::Keypair, swarm::SwarmEvent};
use std::time::Duration;
use tokio::time::{sleep, timeout};

// Only the explicitly selected interface and its declared RFC 1918 subnet
// participate. This policy is confined to the bounded diagnostic.
#[derive(Clone, Copy)]
pub(super) struct Lan {
    pub(super) ip: std::net::Ipv4Addr,
    first: u32,
    last: u32,
}

impl Lan {
    pub(super) fn parse(text: &str) -> Result<Self, Error> {
        use std::net::Ipv4Addr;
        let bad = "expected a private IPv4 host and subnet prefix";
        let (host, width) = text.split_once('/').ok_or(bad)?;
        let ip = host.parse::<Ipv4Addr>().map_err(|_| bad)?;
        let prefix: u32 = width.parse().map_err(|_| bad)?;
        if !(8..=30).contains(&prefix) || format!("{ip}/{prefix}") != text {
            return Err(bad.into());
        }
        let mask = u32::MAX << (32 - prefix);
        let first = u32::from(ip) & mask;
        let last = first | !mask;
        if !Ipv4Addr::from(first).is_private()
            || !Ipv4Addr::from(last).is_private()
            || !(first + 1..last).contains(&u32::from(ip))
        {
            return Err(bad.into());
        }
        Ok(Self { ip, first, last })
    }

    pub(super) fn approval(self, value: &str) -> Result<Approval, Error> {
        let peer = Pin::parse_scoped(value, |ip| {
            ip != self.ip && ip.is_private() && (self.first + 1..self.last).contains(&u32::from(ip))
        })
        .map_err(|_| "expected a distinct pinned QUIC host in the selected private subnet")?;
        Ok(Approval::direct(peer))
    }
}

pub(super) fn approval(value: &str, local: bool, mode: Option<Backup>) -> Result<Approval, Error> {
    let count = match mode {
        Some(Backup::MeetDual) => 3,
        Some(Backup::Meet) => 2,
        None => 1,
        _ => return Err("unsupported diagnostic".into()),
    };
    if value.contains(['\n', '\r'])
        || value.split(' ').count() != count
        || value.split(' ').any(str::is_empty)
    {
        return Err("unexpected contact count".into());
    }
    let peer = Pin::parse(value.split(' ').next().ok_or("missing partner")?, local)?.peer;
    Approval::parse(&value.replace(' ', "\n"), peer, local, mode)
        .ok_or_else(|| "invalid diagnostic contacts".into())
}

// Begin at the same exchange used after a direct timeout. This isolates
// re-registration even on networks where the initial direct path works.
pub(super) async fn meet_only(
    key: &Keypair,
    here: Local,
    approved: &Approval,
    state: &mut Progress,
) -> Result<End, Error> {
    let partner = &approved.direct;
    let via = approved.via.as_ref().ok_or("missing meeting contact")?;
    let route = super::super::Route {
        listen: path::quic_addr(here.bind),
        remote: partner.addr.clone(),
        local_peer: key.public().to_peer_id(),
        remote_peer: partner.peer,
        serving: false,
        via: None,
        #[cfg(test)]
        disconnect_before_ack: false,
    };
    let control = Link::new(state.route.protocol(), false, true);
    let mut swarm = path::build(key, &route, control, path::Channel::Control)?;
    let listener = swarm.listen_on(route.listen.clone())?;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr {
                listener_id,
                address,
            } if listener_id == listener && address == route.listen => break,
            SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } => {
                return Err("meeting listener unavailable".into())
            }
            _ => {}
        }
    }
    meet::follow(
        &mut swarm,
        key,
        here,
        partner,
        via,
        approved.standby.as_ref(),
        state,
    )
    .await
}

pub(super) async fn exercise(
    key: &Keypair,
    initial: Local,
    approved: Approval,
    mode: Mode,
) -> Result<(), Error> {
    let moving = match mode {
        Mode::Move => true,
        Mode::Follow => false,
        Mode::Probe if approved.standby.is_none() => false,
        _ => return Err("unsupported meeting role".into()),
    };
    let peer = &approved.direct;
    let local = initial.bind.ip().is_loopback();
    if approved.conflicts(key.public().to_peer_id(), initial, peer) {
        return Err("self contact".into());
    }
    let baseline = (initial.public, peer.addr.clone());
    let mut state = Progress::new(Mode::Probe);
    let here = if moving || mode == Mode::Probe {
        // Keep polling for the whole observation window so the other
        // participant can receive its own answer before we disconnect.
        let first = meet_only(key, initial, &approved, &mut state);
        let observation = if approved.standby.is_some() { 26 } else { 12 };
        if timeout(Duration::from_secs(observation), first)
            .await
            .is_ok()
            || state.history.endpoints.as_ref() != Some(&baseline)
            || state.route.peer_epoch().is_none()
        {
            return Err("initial meeting not confirmed".into());
        }
        if mode == Mode::Probe {
            println!("[WAN] MEET PEER PROOF VERIFIED");
            return Ok(());
        }
        println!("[WAN] TEST MEETING INTERRUPTED");
        sleep(Duration::from_secs(12)).await;
        let next = Candidate::reserve(0, local).await?;
        let here = Local {
            bind: next.bind,
            public: next.public,
        };
        if here.bind.port() == initial.bind.port()
            || here.public == initial.public
            || approved.conflicts(key.public().to_peer_id(), here, peer)
        {
            return Err("no distinct test mapping".into());
        }
        println!("[WAN] TEST MAPPING CHANGED");
        here
    } else {
        initial
    };

    let result = meet_only(key, here, &approved, &mut state).await?;
    if !matches!(result, End::Reprobe) || state.history.endpoints.as_ref() != Some(&baseline) {
        return Err("no agreed change from initial pair".into());
    }
    println!("[WAN] MEET RETRY AGREED");
    sleep(Duration::from_secs(2)).await;
    let until = state.hint.as_ref().map(|h| h.until);
    let socket = Candidate::rebind(here.bind.port(), local, until).await?;
    if socket.bind != here.bind || socket.public != here.public {
        return Err("mapping changed before direct attempt".into());
    }
    drop(socket);
    let target = state.target(peer, here.public);
    if !state.refreshed || (&target == peer) != moving {
        return Err("missing or unexpected updated contact".into());
    }
    match connected(key, here, &target, [None, None], &mut state, Mode::Probe).await? {
        End::Complete => Ok(()),
        _ => Err("direct confirmation failed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::MAX_CONTACT;
    use super::*;
    use libp2p::multiaddr::Protocol;

    #[test]
    fn lan_requires_a_canonical_host_in_a_fully_private_subnet() {
        for valid in [
            "10.1.2.3/8",
            "172.16.0.1/12",
            "192.168.10.2/30",
            "192.168.1.0/23",
        ] {
            assert!(Lan::parse(valid).is_ok());
        }
        for bad in [
            "0.0.0.0/24",
            "127.0.0.1/24",
            "100.64.1.1/24",
            "169.254.1.1/24",
            "192.0.2.1/24",
            "224.1.2.3/24",
            "10.0.0.1/7",
            "172.16.0.1/11",
            "192.168.1.2/15",
            "10.2.3.0/24",
            "10.2.3.255/24",
            "10.2.3.1/31",
            "10.2.3.1/32",
            "10.2.3.1/0",
            "10.2.3.1/999",
            "10.2.3.1/024",
            "10.2.3.1",
            "10.2.3.1/24 ",
            "10.2.3.1/+24",
            "host/24",
            "::1/64",
        ] {
            assert!(Lan::parse(bad).is_err());
        }
    }

    #[test]
    fn lan_only_accepts_one_distinct_host_and_never_relaxes_other_modes() {
        let lan = Lan::parse("172.22.8.65/26").unwrap();
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let pin = |ip, port| format!("/ip4/{ip}/udp/{port}/quic-v1/p2p/{peer}");
        let valid = pin("172.22.8.126", 4100);
        let approved = lan.approval(&valid).unwrap();
        assert_eq!(approved.direct.peer, peer);
        assert!(approved.helpers().iter().all(Option::is_none));
        for local in [true, false] {
            assert!(approval(&valid, local, None).is_err());
            assert!(Pin::parse(&valid, local).is_err());
        }
        for wrong in [
            "172.22.8.65",
            "172.22.8.64",
            "172.22.8.127",
            "172.22.8.129",
            "192.168.1.2",
            "127.0.0.1",
            "224.0.0.1",
            "192.0.2.1",
        ] {
            assert!(lan.approval(&pin(wrong, 4100)).is_err());
        }
        for wrong in [
            pin("172.22.8.99", 1023),
            valid.replace("/4100/", "/04100/"),
            valid.replace("udp", "tcp"),
            valid.replace("quic-v1", "quic"),
            valid.replace(&peer.to_string(), "unknown"),
            format!("{valid}/p2p-circuit"),
            format!("{valid} {valid}"),
            format!("{valid}\n{valid}"),
        ] {
            assert!(lan.approval(&wrong).is_err());
        }
    }

    #[test]
    fn lan_reconnect_keeps_the_exact_authorized_identity_address_and_port() {
        use libp2p::core::ConnectedPoint;
        let lan = Lan::parse("10.2.3.1/24").unwrap();
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let contact = format!("/ip4/10.2.3.2/udp/4100/quic-v1/p2p/{peer}");
        let target = lan.approval(&contact).unwrap().direct;
        let bind = std::net::SocketAddrV4::new(lan.ip, 4101);
        let here = Local { bind, public: bind };
        let route = Progress::new(Mode::Check).route;
        let incoming = |socket: &str| ConnectedPoint::Listener {
            local_addr: path::quic_addr(bind),
            send_back_addr: path::quic_addr(socket.parse().unwrap()),
        };
        let expected = incoming("10.2.3.2:4100");
        assert!(route.candidate(&target, here, peer, &expected).is_some());
        let other = Keypair::generate_ed25519().public().to_peer_id();
        assert!(route.candidate(&target, here, other, &expected).is_none());
        for changed in ["10.2.3.3:4100", "10.2.3.2:4102", "192.0.2.1:4100"] {
            assert!(route
                .candidate(&target, here, peer, &incoming(changed))
                .is_none());
        }
        assert!(route.local_epoch().is_none());
    }

    #[test]
    fn both_contacts_are_explicit_distinct_and_bounded() {
        let pin = |port| {
            path::quic_addr(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                port,
            ))
            .with(Protocol::P2p(
                Keypair::generate_ed25519().public().to_peer_id(),
            ))
            .to_string()
        };
        let p = pin(4100);
        let h = pin(4101);
        let pair = format!("{p} {h}");
        assert!(approval(&pair, true, Some(Backup::Meet))
            .unwrap()
            .via
            .is_some());
        assert!(approval(&pair, true, None).is_err());
        assert!(approval(&pair, false, Some(Backup::Meet)).is_err());
        assert!(approval(&p, true, None).unwrap().via.is_none());
        let standby = pin(4102);
        let dual = format!("{pair} {standby}");
        assert!(approval(&dual, true, Some(Backup::MeetDual))
            .unwrap()
            .standby
            .is_some());
        assert!(approval(&dual, true, Some(Backup::Meet)).is_err());
        assert!(approval(&pair, true, Some(Backup::MeetDual)).is_err());
        assert!(approval(&format!("{pair} {h}"), true, Some(Backup::MeetDual)).is_err());
        for value in [
            p.clone(),
            format!("{p} {p}"),
            format!("{p} {}", pin(4100)),
            format!("{p} {}", p.replace("/4100/", "/4101/")),
            format!("{pair} {p}"),
            format!("{pair} "),
            format!("{p} {}", "x".repeat(MAX_CONTACT + 1)),
        ] {
            assert!(approval(&value, true, Some(Backup::Meet)).is_err());
        }
    }
}
