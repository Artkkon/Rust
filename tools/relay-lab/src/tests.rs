use super::*;

fn address(ip: &str, port: u16, tail: &str) -> Multiaddr {
    format!("/ip4/{ip}/tcp/{port}{tail}").parse().unwrap()
}

fn peer() -> PeerId {
    Keypair::generate_ed25519().public().to_peer_id()
}

#[test]
fn pins_unicast_tcp_with_peer() {
    let p = peer();
    for port in [1u16, 9001, u16::MAX] {
        let r = Relay::pinned(address("127.0.0.1", port, &format!("/p2p/{p}"))).unwrap();
        assert_eq!(r.peer, p);
        assert_eq!(r.addr.iter().last(), Some(Protocol::P2p(p)));
    }
}

#[test]
fn rejects_missing_or_ambiguous_routes() {
    let p = peer();
    let pin = format!("/p2p/{p}");
    for a in [
        address("127.0.0.1", 9001, ""),
        address("127.0.0.1", 0, &pin),
        address("0.0.0.0", 9001, &pin),
        address("224.0.0.1", 9001, &pin),
        address("169.254.7.7", 9001, &pin),
        address("127.0.0.1", 9001, &format!("{pin}/p2p-circuit")),
        address("127.0.0.1", 9001, &format!("{pin}/p2p/{p}")),
    ] {
        assert!(Relay::pinned(a).is_err());
    }
}

#[test]
fn via_appends_one_circuit_to_the_pinned_relay() {
    let addr = address("127.0.0.1", 9001, &format!("/p2p/{}", peer()));
    let r = Relay::pinned(addr.clone()).unwrap();
    assert_eq!(r.via(), addr.with(Protocol::P2pCircuit));
}

#[test]
fn endpoints_require_three_distinct_identities() {
    let key = Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    let remote = peer();
    for (id, other) in [(me, remote), (remote, me), (remote, remote)] {
        let r = Relay::pinned(address("127.0.0.1", 9001, &format!("/p2p/{id}"))).unwrap();
        assert!(Endpoint::new(key.clone(), r, other, Role::Receive).is_err());
    }
}
