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
