use super::*;

fn peer() -> PeerId {
    Keypair::generate_ed25519().public().to_peer_id()
}

#[test]
fn pins_preserve_role_order() {
    let (a, b) = (peer(), peer());
    assert_eq!(pins(&format!("{a} {b}\n")).unwrap(), (a, b));
}

#[test]
fn pins_reject_incomplete_extra_or_duplicate_input() {
    let (a, b) = (peer(), peer());
    for line in [
        format!("{a}"),
        format!("{a} {b}"),
        format!("{a} {b} extra\n"),
        format!("{a} {b}\nextra\n"),
        format!("{a} {a}\n"),
        format!("{a} ?\n"),
    ] {
        assert!(pins(&line).is_err());
    }
}

#[test]
fn allowed_contains_only_two_peers() {
    let (me, sender, receiver) = (peer(), peer(), peer());
    let server = Server::new(me, sender, receiver);
    let allowed = server.allowed.allowed_peers();
    assert_eq!(allowed.len(), 2);
    assert!(allowed.contains(&sender) && allowed.contains(&receiver));
    assert!(!allowed.contains(&me));
}
