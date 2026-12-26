//! Test-only Noise KK with independent local credentials.
use snow::{Builder, HandshakeState, TransportState};
#[cfg(test)]
use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;

pub(super) const HELLO: usize = 48;
pub(super) const QUERY: usize = 232 + 16;
pub(super) const REPLY: usize = 201 + 16;
// No keys or algorithm choices come from the peer.
fn handshake(
    slot: u8,
    roster: &[u8],
    initiator: bool,
    local: &StaticSecret,
    pin: &[u8; 32],
) -> HandshakeState {
    assert!(slot < 5);
    assert_eq!(roster.len(), 32);
    let prologue = [
        b"DecentralHost/RecoveryLab/observer/v1\0".as_slice(),
        roster,
        &[slot],
    ]
    .concat();
    let builder = Builder::new("Noise_KK_25519_ChaChaPoly_SHA256".parse().unwrap())
        .prologue(&prologue)
        .expect("valid local prologue")
        .local_private_key(local.as_bytes())
        .expect("valid local private key")
        .remote_public_key(pin)
        .expect("valid pinned public key");
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .unwrap()
}

fn hello(state: &mut HandshakeState) -> [u8; HELLO] {
    let mut buf = [0; HELLO];
    assert_eq!(state.write_message(&[], &mut buf).unwrap(), HELLO);
    buf
}

pub(super) fn start(
    slot: u8,
    roster: &[u8],
    local: &StaticSecret,
    pin: &[u8; 32],
) -> (HandshakeState, [u8; HELLO]) {
    let mut state = handshake(slot, roster, true, local, pin);
    let first = hello(&mut state);
    (state, first)
}

pub(super) fn respond(
    slot: u8,
    roster: &[u8],
    first: &[u8; HELLO],
    local: &StaticSecret,
    pin: &[u8; 32],
) -> Option<(TransportState, [u8; HELLO])> {
    let mut state = handshake(slot, roster, false, local, pin);
    state.read_message(first, &mut []).ok()?;
    let second = hello(&mut state);
    Some((state.into_transport_mode().ok()?, second))
}

pub(super) fn finish(mut state: HandshakeState, second: &[u8]) -> Option<TransportState> {
    if second.len() != HELLO {
        return None;
    }
    state.read_message(second, &mut []).ok()?;
    state.into_transport_mode().ok()
}

pub(super) fn seal(session: &mut TransportState, data: &[u8]) -> Vec<u8> {
    let mut encrypted = vec![0; data.len() + 16];
    assert_eq!(
        session.write_message(data, &mut encrypted).unwrap(),
        encrypted.len()
    );
    encrypted
}

pub(super) fn open(session: &mut TransportState, frame: &[u8], expected: usize) -> Option<Vec<u8>> {
    if frame.len() != expected {
        return None;
    }
    let mut data = vec![0; expected - 16];
    let len = session.read_message(frame, &mut data).ok()?;
    (len == data.len()).then_some(data)
}

#[test]
fn rejects_unpinned_keys_wrong_context_and_forged_response() {
    let roster = [7; 32];
    let client_key = StaticSecret::random_from_rng(&mut rand_crypto::rng());
    let server_key = StaticSecret::random_from_rng(&mut rand_crypto::rng());
    let wrong = StaticSecret::random_from_rng(&mut rand_crypto::rng());
    let cp = PublicKey::from(&client_key).to_bytes();
    let sp = PublicKey::from(&server_key).to_bytes();
    let respond =
        |slot, r: &[u8], first: &[u8; HELLO]| self::respond(slot, r, first, &server_key, &cp);
    let mut alien = handshake(0, &roster, true, &wrong, &sp);
    assert!(respond(0, &roster, &hello(&mut alien)).is_none());
    let (client, first) = start(0, &roster, &client_key, &sp);
    let mut fake_server = handshake(0, &roster, false, &wrong, &cp);
    assert!(fake_server.read_message(&first, &mut []).is_err());
    assert!(respond(1, &roster, &first).is_none());
    assert!(respond(0, &[8; 32], &first).is_none());
    let (_, mut second) = respond(0, &roster, &first).unwrap();
    second[47] ^= 1;
    assert!(finish(client, &second).is_none());
}

#[test]
fn encrypted_frames_are_bound_to_session_direction_and_counter() {
    let ck = StaticSecret::random_from_rng(&mut rand_crypto::rng());
    let sk = StaticSecret::random_from_rng(&mut rand_crypto::rng());
    let pair = || {
        let (client, first) = start(1, &[3; 32], &ck, PublicKey::from(&sk).as_bytes());
        let (server, second) =
            respond(1, &[3; 32], &first, &sk, PublicKey::from(&ck).as_bytes()).unwrap();
        (finish(client, &second).unwrap(), server)
    };
    let (mut client, mut server) = pair();
    let raw = [9; 232];
    let frame = seal(&mut client, &raw);
    assert!(!frame.windows(raw.len()).any(|w| w == raw));
    assert_eq!(open(&mut server, &frame, QUERY).unwrap(), raw);
    assert!(open(&mut server, &frame, QUERY).is_none());
    assert!(open(&mut client, &frame, QUERY).is_none());
    assert!(open(&mut pair().1, &frame, QUERY).is_none());
    let (mut client, mut server) = pair();
    let mut changed = seal(&mut server, &[8; 201]);
    changed[1] ^= 1;
    assert!(open(&mut client, &changed, REPLY).is_none());
}
