//! Disposable two-party exercise for the pinned helper. No on-disk node,
//! approval updates, address handoff after startup, or second fallback.
use super::{
    connected, meet, path, Approval, Candidate, End, Error, Link, Local, Mode, Pin, Progress,
    MAX_CONTACT,
};
use futures::StreamExt;
use libp2p::{identity::Keypair, swarm::SwarmEvent};
use std::time::Duration;
use tokio::time::{sleep, timeout};

pub(super) fn approval(value: &str, local: bool, meeting: bool) -> Result<Approval, Error> {
    let (other, helper) = if meeting {
        let (p, h) = value.split_once(' ').ok_or("expected partner and helper")?;
        if p.len() > MAX_CONTACT || h.len() > MAX_CONTACT {
            return Err("oversized contact".into());
        }
        (p, Some(Pin::parse(h, local)?))
    } else {
        (value, None)
    };
    let direct = Pin::parse(other, local)?;
    if helper
        .as_ref()
        .is_some_and(|h| h.peer == direct.peer || h.addr == direct.addr)
    {
        return Err("duplicate contact".into());
    }
    Ok(Approval {
        direct,
        via: helper,
    })
}

fn distinct(key: &Keypair, local: Local, contact: &Pin) -> bool {
    contact.peer != key.public().to_peer_id()
        && contact.addr != path::quic_addr(local.public)
        && contact.addr != path::quic_addr(local.bind)
}

// Begin at the same exchange used after a direct timeout. This isolates
// re-registration even on networks where the initial direct path works.
async fn meet_only(
    key: &Keypair,
    here: Local,
    partner: &Pin,
    via: &Pin,
    state: &mut Progress,
) -> Result<End, Error> {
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
    meet::follow(&mut swarm, key, here, partner, via, state).await
}

pub(super) async fn exercise(
    key: &Keypair,
    initial: Local,
    approved: Approval,
    moving: bool,
) -> Result<(), Error> {
    let peer = approved.direct;
    let via = approved.via.ok_or("missing meeting contact")?;
    let local = initial.bind.ip().is_loopback();
    if !distinct(key, initial, &peer) || !distinct(key, initial, &via) {
        return Err("self contact".into());
    }
    let baseline = (initial.public, peer.addr.clone());
    let mut state = Progress::new(Mode::Probe);
    let here = if moving {
        let first = meet_only(key, initial, &peer, &via, &mut state);
        if timeout(Duration::from_secs(12), first).await.is_ok()
            || state.last_pair.as_ref() != Some(&baseline)
        {
            return Err("initial meeting not confirmed".into());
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
            || !distinct(key, here, &peer)
            || !distinct(key, here, &via)
        {
            return Err("no distinct test mapping".into());
        }
        println!("[WAN] TEST MAPPING CHANGED");
        here
    } else {
        initial
    };

    let result = meet_only(key, here, &peer, &via, &mut state).await?;
    if !matches!(result, End::Reprobe) || state.last_pair.as_ref() != Some(&baseline) {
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
    let target = state.target(&peer, here.public);
    if !state.refreshed || (target == peer) != moving {
        return Err("missing or unexpected updated contact".into());
    }
    match connected(key, here, &target, None, &mut state, Mode::Probe).await? {
        End::Complete => Ok(()),
        _ => Err("direct confirmation failed".into()),
    }
}

#[cfg(test)]
mod tests {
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
        assert!(approval(&pair, true, true).unwrap().via.is_some());
        assert!(approval(&pair, true, false).is_err());
        assert!(approval(&pair, false, true).is_err());
        assert!(approval(&p, true, false).unwrap().via.is_none());
        for value in [
            p.clone(),
            format!("{p} {p}"),
            format!("{p} {}", pin(4100)),
            format!("{p} {}", p.replace("/4100/", "/4101/")),
            format!("{pair} {p}"),
            format!("{pair} "),
            format!("{p} {}", "x".repeat(MAX_CONTACT + 1)),
        ] {
            assert!(approval(&value, true, true).is_err());
        }
    }
}
