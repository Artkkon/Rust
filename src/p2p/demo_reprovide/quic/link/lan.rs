//! Explicit private IPv4 scope for one pinned direct heartbeat.
//! No helper, discovery, interface selection or WAN fallback.
use super::{Approval, Error, Pin};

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

#[cfg(test)]
mod tests {
    use super::super::{observe, read_contact, Backup, NodeLink, Scope, MAX_CONTACT};
    use super::*;
    use libp2p::{identity::Keypair, PeerId};
    use std::{ffi::OsString, time::Duration};
    use tokio::{sync::watch, time::timeout};

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    #[test]
    fn lan_node_requires_all_three_settings_and_rejects_mixed_modes() {
        let me = peer();
        let other = peer();
        let path = std::env::temp_dir().join("dh-test.pin").into_os_string();
        let empty = [None, None, None, None];
        let lan: [Option<OsString>; 3] = [
            Some("10.2.3.4/24".into()),
            Some(other.to_string().into()),
            Some(path.clone()),
        ];
        let parse = |values| NodeLink::parse(me, empty.clone(), values);
        let link = parse(lan.clone()).unwrap();
        assert_eq!(link.peer, other);
        assert_eq!(link.scope.bind_ip().unwrap().octets(), [10, 2, 3, 4]);
        assert!(!link.roaming && link.backup.is_none());
        for i in 0..3 {
            for missing in [None, Some(OsString::new())] {
                let mut values = lan.clone();
                values[i] = missing;
                assert!(parse(values).is_none());
            }
        }
        for (i, bad) in [
            (0, "10.2.3.0/24"),
            (1, &me.to_string()),
            (2, "relative.pin"),
        ] {
            let mut values = lan.clone();
            values[i] = Some(bad.into());
            assert!(parse(values).is_none());
        }
        let wan = [
            Some(other.to_string().into()),
            Some(path),
            Some("1".into()),
            Some("meet-dual".into()),
        ];
        for i in 0..4 {
            let mut mixed = empty.clone();
            mixed[i] = wan[i].clone();
            assert!(NodeLink::parse(me, mixed, lan.clone()).is_none());
        }
        assert!(NodeLink::parse(me, wan.clone(), lan).is_none());
        let public = NodeLink::parse(me, wan, [None, None, None]).unwrap();
        assert!(public.scope.bind_ip().is_none());
        assert!(public.roaming && public.backup == Some(Backup::MeetDual));
    }

    #[test]
    fn lan_node_file_checks_the_expected_identity_and_exactly_one_private_contact() {
        let scope = Scope::Lan(Lan::parse("10.2.3.4/24").unwrap());
        let remote = peer();
        let valid = format!("/ip4/10.2.3.5/udp/4100/quic-v1/p2p/{remote}");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval");
        for end in ["", "\n", "\r\n"] {
            std::fs::write(&path, format!("{valid}{end}")).unwrap();
            let (approval, _) = read_contact(&path, remote, scope, None).unwrap();
            assert_eq!(approval.direct.full().to_string(), valid);
            assert!(approval.helpers().iter().all(Option::is_none));
            assert!(read_contact(&path, peer(), scope, None).is_none());
            assert!(read_contact(&path, remote, scope, Some(Backup::Meet)).is_none());
            assert!(read_contact(&path, remote, Scope::Wan, None).is_none());
        }
        for invalid in [
            format!("{valid}\n\n"),
            format!("{valid}\n{valid}"),
            format!("\u{feff}{valid}"),
            format!("{valid}{}", " ".repeat(MAX_CONTACT)),
            valid.replace("10.2.3.5", "10.2.4.5"),
            valid.replace("10.2.3.5", "192.0.2.1"),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(read_contact(&path, remote, scope, None).is_none());
        }
    }

    #[tokio::test]
    async fn lan_node_revokes_on_wrong_peer_and_accepts_a_fresh_approval() {
        let id = peer();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval");
        let value = format!("/ip4/10.2.3.5/udp/4100/quic-v1/p2p/{id}");
        let scope = Scope::Lan(Lan::parse("10.2.3.4/24").unwrap());
        std::fs::write(&path, &value).unwrap();
        let (tx, mut rx) = watch::channel(None);
        let watcher = observe(path.clone(), id, scope, None, tx);
        let check = async {
            rx.changed().await.unwrap();
            assert!(rx.borrow().is_some());
            std::fs::write(&path, value.replace(&id.to_string(), &peer().to_string())).unwrap();
            rx.changed().await.unwrap();
            assert!(rx.borrow().is_none());
            std::fs::write(&path, value.replace("/4100/", "/4101/")).unwrap();
            rx.changed().await.unwrap();
            let approved = rx.borrow().clone().unwrap();
            assert_eq!(approved.direct.peer, id);
            assert_eq!(
                approved.direct.addr.to_string(),
                "/ip4/10.2.3.5/udp/4101/quic-v1"
            );
        };
        tokio::select! {
            _ = watcher => panic!("watcher stopped"),
            result = timeout(Duration::from_secs(14), check) => result.unwrap(),
        }
    }
}
