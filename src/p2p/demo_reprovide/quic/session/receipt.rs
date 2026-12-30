//! Explicit four-process exercise. Neither relay can supply a peer pin,
//! grant or issuer. No path to this mode from normal signed sessions.
use super::super::{
    ack_lab::pair,
    grant::{self, Policy},
};
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PairApproval {
    role: String,
    address: String,
    receipt_address: String,
    peer: String,
    issuer: Option<String>,
    relay: String,
    receipt_relay: String,
}

struct Plan {
    first: Route,
    second: Route,
    policy: Policy,
}

fn approve(
    s: &Session,
    local: SocketAddrV4,
    external: SocketAddrV4,
    other: PairApproval,
) -> Result<Plan, Error> {
    let loopback = s.local.ip().is_loopback();
    let second_peer = Pin::parse(
        &format!("{}/p2p/{}", other.receipt_address, other.peer),
        loopback,
    )?;
    let b = Pin::parse(&other.receipt_relay, loopback)?;
    let (first, issuer) = s.approve(Approval {
        role: other.role,
        address: other.address,
        peer: other.peer,
        issuer: other.issuer,
        relay: Some(other.relay),
        start_at_ms: None,
    })?;
    let a = first.via.as_ref().ok_or("missing first relay")?;
    let (host, client) = if first.serving {
        (first.local_peer, first.remote_peer)
    } else {
        (first.remote_peer, first.local_peer)
    };
    let policy = Policy::new(host, client, &s.workload, &issuer)?;
    if a.peer == b.peer
        || b.peer == host
        || b.peer == client
        || second_peer.peer != first.remote_peer
    {
        return Err("reused participant in receipt exercise".into());
    }
    for relay in [a, &b] {
        if hex::encode(grant::peer_key(relay.peer)?.to_bytes()) == issuer {
            return Err("relay cannot issue the read".into());
        }
    }
    // Six distinct advertised endpoints. Mapped ports may differ from
    // local ones. Matching public IPv4 alone is not a collision.
    let advertised = [
        address(s.external),
        address(external),
        first.remote.clone(),
        second_peer.addr.clone(),
        a.addr.clone(),
        b.addr.clone(),
    ];
    for (i, addr) in advertised.iter().enumerate() {
        if advertised[..i].contains(addr)
            || (i >= 2 && (addr == &first.listen || addr == &address(local)))
        {
            return Err("overlapping receipt endpoints".into());
        }
    }
    let second = Route {
        listen: address(local),
        remote: second_peer.addr,
        local_peer: first.local_peer,
        remote_peer: first.remote_peer,
        serving: first.serving,
        via: Some(b),
        #[cfg(test)]
        disconnect_before_ack: false,
    };
    Ok(Plan {
        first,
        second,
        policy,
    })
}

async fn wait(
    s: &Session,
    socket: &UdpSocket,
    local: SocketAddrV4,
    external: SocketAddrV4,
) -> Result<Plan, Error> {
    let mut record = s.pairing();
    record["receiptAddress"] = address(external).to_string().into();
    println!("PAIR_AB {record}");
    std::io::stdout().flush()?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new().spawn(move || {
        let _ = tx.send(bounded_record::<PairApproval>(std::io::stdin().lock()));
    })?;
    let approved = async { approve(s, local, external, rx.await??) };
    if local.ip().is_loopback() {
        approved.await
    } else {
        stun::hold(
            &s.socket,
            s.external,
            stun::hold(socket, external, approved),
        )
        .await
    }
}

pub(super) async fn execute(s: Session, mode: &str) -> Result<(), Error> {
    let mut stop = crate::node_shutdown::Signals::install()?;
    let (socket, local, external) = candidate(mode).await?;
    let plan = tokio::select! {
        result=timeout(Duration::from_secs(90),wait(&s,&socket,local,external))=>result.unwrap_or_else(|_|Err("receipt approval expired".into())),
        _=stop.wait()=>Err("receipt approval interrupted".into()),
    };
    let instance = s.local.port().to_string();
    let root = s.input.tmp.path().join("lab");
    let exchange = async {
        let Plan {
            first,
            second,
            policy,
        } = plan?;
        println!("PAIR_AB_APPROVED");
        // Establish B first. Keep the actual circuit, and recheck A's mapping
        // at handoff. No signed read starts on an untested backup.
        drop(socket);
        println!("PREFLIGHT B START");
        let b = pair::standby(&second, &root, &instance);
        let standby = if local.ip().is_loopback() {
            b.await?
        } else {
            stun::hold(&s.socket, s.external, b).await?
        };
        drop(s.socket);
        println!("PREFLIGHT A START");
        let committed = pair::release(&first, standby, &root, &instance, &policy).await?;
        committed.confirm(&second, &root, &instance, policy).await
    };
    let result = tokio::select! {
        result=timeout(Duration::from_secs(55),exchange)=>result.unwrap_or_else(|_|Err("receipt exercise expired".into())),
        _=stop.wait()=>Err("receipt exercise interrupted".into()),
    };
    s.input.tmp.close()?;
    println!("CLEAN");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    #[tokio::test]
    async fn mapped_contacts_are_distinct_and_both_relays_are_pinned_before_release() {
        // Only the socket below is real. Parse public-looking contacts without
        // ever starting STUN or dialing an address.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let private = |port| SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 1), port);
        let mapped = |port| SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 200), port);
        let addr = |port| address(mapped(port)).to_string();
        let local = Session {
            socket,
            local: private(31000),
            external: mapped(61000),
            input: fixture::prepare(Role::Client, "31000").unwrap(),
            client: None,
            allow_relay: true,
            workload: hex::encode([1; 32]),
        };
        let (host, a, b, issuer) = (peer(), peer(), peer(), peer());
        let approved = serde_json::json!({
            "role":"publisher","address":addr(61002),"receiptAddress":addr(61003),
            "peer":host.to_string(),"issuer":hex::encode(grant::peer_key(issuer).unwrap().to_bytes()),
            "relay":format!("{}/p2p/{a}",addr(61004)),
            "receiptRelay":format!("{}/p2p/{b}",addr(61005)),
        });
        let check = |v: &serde_json::Value| -> Result<Plan, Error> {
            let line = format!("{v}\r\n");
            let input = bounded_record::<PairApproval>(line.as_bytes())?;
            approve(&local, private(31001), mapped(61001), input)
        };
        let plan = check(&approved).unwrap();
        assert_eq!(plan.first.via.unwrap().peer, a);
        assert_eq!(plan.second.via.unwrap().peer, b);
        assert_eq!(plan.second.listen, address(private(31001)));
        for (field, value) in [
            (
                "issuer",
                hex::encode(grant::peer_key(a).unwrap().to_bytes()),
            ),
            (
                "issuer",
                hex::encode(grant::peer_key(b).unwrap().to_bytes()),
            ),
            ("receiptAddress", addr(61000)),
            ("receiptAddress", addr(61002)),
            ("receiptRelay", format!("{}/p2p/{b}", addr(61001))),
            ("receiptRelay", format!("{}/p2p/{b}", addr(61002))),
            (
                "receiptRelay",
                format!("/ip4/100.64.1.1/udp/47111/quic-v1/p2p/{b}"),
            ),
            (
                "receiptRelay",
                format!("/ip4/127.0.0.1/udp/47111/quic-v1/p2p/{b}"),
            ),
            ("relay", format!("{}/p2p/{}", addr(61004), local.input.peer)),
            ("role", "client".to_string()),
        ] {
            let mut bad = approved.clone();
            bad[field] = value.into();
            assert!(check(&bad).is_err(), "accepted invalid field {field}");
        }
        let missing_end = approved.to_string();
        let duplicate = missing_end.replacen('{', "{\"role\":\"publisher\",", 1) + "\n";
        let exact = format!("{missing_end:<512}\n");
        assert!(bounded_record::<PairApproval>(exact.as_bytes()).is_ok());
        let too_long = format!("{missing_end:<513}\n");
        for line in [missing_end, duplicate, too_long] {
            assert!(bounded_record::<PairApproval>(line.as_bytes()).is_err());
        }
    }
}
