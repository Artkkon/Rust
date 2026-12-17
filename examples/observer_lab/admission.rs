//! Private lab only. Prove a pinned role to the relay, then authenticate end-to-end.
use super::*;

const MAGIC: &[u8; 4] = b"DHA1";
const OBSERVER: &[u8] = b"DecentralHost/RelayAdmission/observer/v1\0";
const PROBER: &[u8] = b"DecentralHost/RelayAdmission/client/v1\0";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Probe,
    Snapshot,
}

impl Mode {
    fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::Probe => MAGIC,
            Self::Snapshot => b"DHA2",
        }
    }

    fn domain(self, client: bool) -> &'static [u8] {
        match (self, client) {
            (Self::Probe, false) => OBSERVER,
            (Self::Probe, true) => PROBER,
            (Self::Snapshot, false) => b"DecentralHost/RelaySnapshot/observer/v1\0",
            (Self::Snapshot, true) => b"DecentralHost/RelaySnapshot/client/v1\0",
        }
    }

    fn paired(self) -> [u8; 4] {
        match self {
            Self::Probe => PAIRED,
            Self::Snapshot => *b"DHS2",
        }
    }

    fn channel_domain(self) -> &'static [u8] {
        match self {
            Self::Probe => b"DecentralHost/RelayAdmission/channel/v1\0",
            Self::Snapshot => b"DecentralHost/RelaySnapshot/channel/v1\0",
        }
    }
}

pub(crate) struct Gate {
    roster: Roster,
    target: usize,
    mode: Mode,
}

impl Gate {
    pub(crate) fn load(dir: &Path, digest: &str, target: usize) -> io::Result<Self> {
        Self::load_mode(dir, digest, target, Mode::Probe)
    }

    pub(crate) fn load_snapshot(dir: &Path, digest: &str, target: usize) -> io::Result<Self> {
        Self::load_mode(dir, digest, target, Mode::Snapshot)
    }

    fn load_mode(dir: &Path, digest: &str, target: usize, mode: Mode) -> io::Result<Self> {
        let roster = Roster::parse(&read_cards(dir)?)?;
        if target >= CLIENT || hex(&roster.digest) != digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relay roster pin or observer slot",
            ));
        }
        Ok(Self {
            roster,
            target,
            mode,
        })
    }

    pub(super) fn is_snapshot(&self) -> bool {
        self.mode == Mode::Snapshot
    }

    pub(super) fn paired(&self) -> [u8; 4] {
        self.mode.paired()
    }

    fn verify(&self, client: bool, nonce: &Key, sig: &[u8; 64]) -> io::Result<()> {
        let domain = self.mode.domain(client);
        let index = if client { CLIENT } else { self.target };
        let msg = [domain, &self.roster.digest, &[self.target as u8], nonce].concat();
        self.roster.signing[index]
            .verify_strict(&msg, &Signature::from_bytes(sig))
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "invalid role proof"))
    }

    pub(super) fn check(
        &self,
        s: &mut TcpStream,
        client: bool,
        nonce: &Key,
        until: Instant,
    ) -> io::Result<()> {
        let end = until.min(Instant::now() + TIME);
        send(s, &[self.mode.magic().as_slice(), nonce].concat(), end)?;
        self.verify(client, nonce, &receive::<64>(s, end)?)?;
        remaining(end)?;
        Ok(())
    }
}

fn context(st: &Station, nonce: &Key, mode: Mode) -> Key {
    Sha256::new()
        .chain_update(mode.channel_domain())
        .chain_update(st.roster.digest)
        .chain_update(nonce)
        .finalize()
        .into()
}

const STARTUP: Duration = Duration::from_secs(300);

fn retryable(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(kind, ConnectionRefused | TimedOut | WouldBlock)
}

// Retry TCP establishment only. A connected socket is handed off exactly once.
// In particular an admission failure must never consume the next relay round.
fn wait_for_relay(addr: SocketAddrV4, deadline: Instant) -> io::Result<TcpStream> {
    let mut attempts = 0;
    loop {
        let timeout = remaining(deadline)?.min(Duration::from_secs(3));
        attempts += 1;
        match TcpStream::connect_timeout(&addr.into(), timeout) {
            Ok(stream) => {
                remaining(deadline)?;
                println!("TCP CONNECTED attempts={attempts}");
                io::stdout().flush()?;
                return Ok(stream);
            }
            Err(e) if retryable(e.kind()) => {
                if attempts == 1 {
                    println!("WAITING RELAY");
                    io::stdout().flush()?;
                }
                std::thread::sleep(remaining(deadline)?.min(Duration::from_secs(2)));
            }
            Err(e) => return Err(e),
        }
    }
}

// Sign only the locally selected target and role. Never accept role selection on the wire.
fn enter(
    st: &Station,
    target: usize,
    addr: SocketAddrV4,
    wait: bool,
    mode: Mode,
    round_end: Option<Instant>,
) -> io::Result<(TcpStream, Key)> {
    require(target < CLIENT && addr.port() != 0 && (st.index == target || st.index == CLIENT))?;
    let domain = mode.domain(st.index == CLIENT);
    let start = Instant::now();
    let limit = round_end.unwrap_or(start + TIME);
    let mut s = if wait {
        wait_for_relay(addr, start + STARTUP)?
    } else {
        TcpStream::connect_timeout(&addr.into(), remaining(limit)?)?
    };
    // A client may connect first and sit in the queue until observer admission.
    let now = Instant::now();
    let end = if wait { now + TIME } else { limit };
    let challenge_end = if wait && st.index == CLIENT {
        now + WAIT
    } else {
        end
    };
    let challenge = receive::<36>(&mut s, challenge_end)?;
    let end = if wait { Instant::now() + TIME } else { end };
    require(&challenge[..4] == mode.magic())?;
    let nonce: Key = challenge[4..].try_into().unwrap();
    let proof = st.sign(domain, target, &nonce);
    send(&mut s, &proof[32..], end)?;
    Ok((s, context(st, &nonce, mode)))
}

pub(crate) fn join(st: &Station, addr: SocketAddrV4, wait: bool) -> io::Result<()> {
    let (mut s, ctx) = enter(st, st.index, addr, wait, Mode::Probe, None)?;
    require(receive::<4>(&mut s, Instant::now() + WAIT)? == PAIRED)?;
    let (stream, session, end) = respond(st, s, &ctx)?;
    answer_probe(st, stream, session, end)
}

pub(crate) fn probe(st: &Station, target: usize, addr: SocketAddrV4, wait: bool) -> io::Result<()> {
    require(st.index == CLIENT)?;
    let (mut s, ctx) = enter(st, target, addr, wait, Mode::Probe, None)?;
    require(receive::<4>(&mut s, Instant::now() + TIME)? == PAIRED)?;
    let end = Instant::now() + TIME;
    let (stream, session) = initiate(st, target, s, &ctx, end)?;
    send_probe(st, target, stream, session, end)
}

// Snapshot admission is deliberately incompatible with probe admission.
pub(crate) fn snapshot_join_session(
    st: &Station,
    addr: SocketAddrV4,
) -> io::Result<(TcpStream, snow::TransportState, Instant)> {
    let (mut s, ctx) = enter(st, st.index, addr, false, Mode::Snapshot, None)?;
    require(receive::<4>(&mut s, Instant::now() + WAIT)? == Mode::Snapshot.paired())?;
    respond(st, s, &ctx)
}

pub(crate) fn snapshot_client_session(
    st: &Station,
    target: usize,
    addr: SocketAddrV4,
) -> io::Result<(TcpStream, snow::TransportState, Instant)> {
    snapshot_client_until(st, target, addr, None)
}

// A confirmation round shares one deadline across all slots and phases.
// Single inspections retain their independent per-phase timeouts.
pub(crate) fn snapshot_client_until(
    st: &Station,
    target: usize,
    addr: SocketAddrV4,
    round_end: Option<Instant>,
) -> io::Result<(TcpStream, snow::TransportState, Instant)> {
    require(st.index == CLIENT)?;
    let (mut s, ctx) = enter(st, target, addr, false, Mode::Snapshot, round_end)?;
    let deadline = || round_end.unwrap_or_else(|| Instant::now() + TIME);
    require(receive::<4>(&mut s, deadline())? == Mode::Snapshot.paired())?;
    let end = deadline();
    let (stream, session) = initiate(st, target, s, &ctx, end)?;
    Ok((stream, session, end))
}

pub(crate) fn unavailable(kind: io::ErrorKind) -> bool {
    retryable(kind)
        || matches!(
            kind,
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
        )
}

// Only the result of the TCP dial can select the alternate route. Once connected,
// even EOF or a timeout is terminal. Never try the ungated relay protocol.
pub(crate) fn probe_auto(
    st: &Station,
    target: usize,
    direct: SocketAddrV4,
    via: SocketAddrV4,
) -> io::Result<()> {
    require(
        st.index == CLIENT
            && target < CLIENT
            && direct.port() != 0
            && via.port() != 0
            && direct != via,
    )?;
    match TcpStream::connect_timeout(&direct.into(), Duration::from_secs(3)) {
        Ok(stream) => {
            println!("ROUTE DIRECT");
            let end = Instant::now() + TIME;
            let (stream, session) = initiate(st, target, stream, &st.channel_context(), end)?;
            send_probe(st, target, stream, session, end)
        }
        Err(e) if unavailable(e.kind()) => {
            println!("DIRECT UNAVAILABLE {:?}", e.kind());
            println!("ROUTE GATED_RELAY");
            io::stdout().flush()?;
            probe(st, target, via, true)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_only_for_unavailable_direct_addresses() {
        use io::ErrorKind::*;
        for e in [
            ConnectionRefused,
            TimedOut,
            WouldBlock,
            HostUnreachable,
            NetworkUnreachable,
        ] {
            assert!(unavailable(e));
        }
        for e in [
            UnexpectedEof,
            PermissionDenied,
            InvalidInput,
            ConnectionReset,
            InvalidData,
            AddrNotAvailable,
            Interrupted,
            Other,
        ] {
            assert!(!unavailable(e));
        }
    }
    #[test]
    fn startup_retries_only_temporary_connect_errors() {
        use io::ErrorKind::*;
        for e in [ConnectionRefused, TimedOut, WouldBlock] {
            assert!(retryable(e));
        }
        for e in [
            InvalidInput,
            InvalidData,
            PermissionDenied,
            UnexpectedEof,
            ConnectionReset,
        ] {
            assert!(!retryable(e));
        }
    }
    #[test]
    fn expired_startup_does_not_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        assert_eq!(
            wait_for_relay(addr, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn expired_snapshot_round_never_dials_relay() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        for i in 0..=CLIENT {
            let home = data.join(i.to_string());
            init(&home, i).unwrap();
            export(&home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let client = Station::load(&data.join("5"), Some((data, &digest))).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let result = snapshot_client_until(&client, 0, addr, Some(Instant::now()));
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::TimedOut));
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn snapshot_relay_renews_challenge_after_observer_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        for i in 0..=CLIENT {
            let home = data.join(i.to_string());
            init(&home, i).unwrap();
            export(&home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let gate = Gate::load_snapshot(data, &digest, 0).unwrap();
        let load =
            |i: usize| Station::load(&data.join(i.to_string()), Some((data, &digest))).unwrap();
        let observer = load(0);
        let wrong = load(1);
        let left = TcpListener::bind("127.0.0.1:0").unwrap();
        let right = TcpListener::bind("127.0.0.1:0").unwrap();
        let domain = Mode::Snapshot.domain(false);
        let mut previous: Option<(Key, Vec<u8>)> = None;
        for _ in 0..2 {
            let mut socket = TcpStream::connect_timeout(&left.local_addr().unwrap(), TIME).unwrap();
            let end = Instant::now() + TIME;
            std::thread::scope(|scope| {
                let relay = scope.spawn(|| exchange(&left, &right, end, Some(&gate)));
                let challenge = receive::<36>(&mut socket, end).unwrap();
                assert_eq!(&challenge[..4], Mode::Snapshot.magic());
                let nonce: Key = challenge[4..].try_into().unwrap();
                let proof = if let Some((old, stale)) = previous.take() {
                    assert!(nonce != old, "relay reused an admission challenge");
                    stale
                } else {
                    // Save a valid slot0 proof but submit slot1 in round one.
                    let valid = observer.sign(domain, 0, &nonce);
                    gate.verify(false, &nonce, valid[32..].try_into().unwrap())
                        .unwrap();
                    previous = Some((nonce, valid));
                    wrong.sign(domain, 1, &nonce)
                };
                send(&mut socket, &proof[32..], end).unwrap();
                let error = relay.join().unwrap().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert!(error.to_string().contains("stage=admit-observer"));
            });
        }
    }

    #[test]
    fn snapshot_queued_client_survives_observer_rejection() {
        queued_client(QueueCase::KeepFirst);
    }

    #[test]
    fn snapshot_closed_queued_client_costs_one_round() {
        queued_client(QueueCase::CloseFirst);
    }

    #[test]
    fn snapshot_second_queued_client_survives_first_disconnect() {
        queued_client(QueueCase::CloseFirstWithSecondWaiting);
    }

    #[test]
    fn snapshot_queued_client_deadline_then_fresh_round() {
        queued_client(QueueCase::Deadline);
    }

    enum QueueCase {
        Deadline,
        KeepFirst,
        CloseFirst,
        CloseFirstWithSecondWaiting,
    }

    fn assert_pending(queued: &TcpStream) {
        queued.set_nonblocking(true).unwrap();
        assert_eq!(
            queued.peek(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        queued.set_nonblocking(false).unwrap();
    }

    fn assert_queued_timeout(client: &Station, addr: SocketAddrV4) {
        // Withhold the observer. Only the real client can close this connection.
        let deadline = Instant::now() + Duration::from_millis(500);
        let result = snapshot_client_until(client, 0, addr, Some(deadline));
        let finished = Instant::now();
        let err = result.err().expect("client admitted without observer");
        assert_timeout(err, finished, deadline, Duration::from_secs(2));
    }

    fn assert_timeout(err: io::Error, finished: Instant, deadline: Instant, slack: Duration) {
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{err}"
        );
        // Allow for OS timer granularity and scheduling, but not a fresh 8s timeout.
        assert!(
            finished + Duration::from_millis(20) >= deadline,
            "premature timeout"
        );
        assert!(
            finished < deadline + slack,
            "client ignored shared deadline"
        );
    }

    fn snapshot_fixture(data: &Path) -> (Vec<std::path::PathBuf>, Station, Gate) {
        let homes: Vec<_> = (0..=CLIENT).map(|i| data.join(i.to_string())).collect();
        for (i, home) in homes.iter().enumerate() {
            init(home, i).unwrap();
            export(home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        for home in &homes {
            Station::load(home, Some((data, &digest))).unwrap();
        }
        snapshot::sample(&homes[0]).unwrap();
        let client = Station::load(&homes[CLIENT], None).unwrap();
        let gate = Gate::load_snapshot(data, &digest, 0).unwrap();
        (homes, client, gate)
    }

    #[test]
    fn snapshot_pairing_wait_keeps_round_deadline_after_proof() {
        let dir = tempfile::tempdir().unwrap();
        let (homes, client, gate) = snapshot_fixture(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let deadline = Instant::now() + Duration::from_millis(2400);
        std::thread::scope(|scope| {
            let relay = scope.spawn(|| {
                let mut stream = take(&listener, deadline).unwrap();
                // Spend half the budget before issuing the real challenge.
                std::thread::sleep(Duration::from_millis(1200));
                gate.check(
                    &mut stream,
                    true,
                    &random::<32>(),
                    deadline - Duration::from_millis(300),
                )
                .unwrap();
                // Withhold the pairing marker. No Noise hello may precede it.
                stream
                    .set_read_timeout(Some(TIME + Duration::from_secs(1)))
                    .unwrap();
                assert_eq!(stream.read(&mut [0]).unwrap(), 0, "data before pairing");
            });
            let result = snapshot_client_until(&client, 0, addr, Some(deadline));
            let finished = Instant::now();
            let err = result.err().expect("client paired without a marker");
            relay.join().unwrap();
            assert_timeout(err, finished, deadline, Duration::from_millis(800));
        });

        // Positive control: normal pairing on the same client port with a fresh deadline.
        let left = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(observer_addr) = left.local_addr().unwrap() else {
            unreachable!()
        };
        let end = Instant::now() + TIME;
        std::thread::scope(|scope| {
            let relay = scope.spawn(|| exchange(&left, &listener, end, Some(&gate)));
            let observer = scope.spawn(|| snapshot::join_gated(&homes[0], observer_addr));
            let (stream, session, limit) =
                snapshot_client_until(&client, 0, addr, Some(end)).unwrap();
            assert_eq!(limit, end);
            snapshot::check_queued_snapshot(&client, &homes[0], stream, session, limit).unwrap();
            observer.join().unwrap().unwrap();
            relay.join().unwrap().unwrap();
        });
    }

    #[test]
    fn snapshot_relay_deadline_waiting_for_noise() {
        delayed_observer(Delay::Noise);
    }

    #[test]
    fn snapshot_relay_deadline_waiting_for_signed_reply() {
        delayed_observer(Delay::Reply);
    }

    #[derive(Clone, Copy)]
    enum Delay {
        Noise,
        Reply,
    }

    fn delayed_observer(delay: Delay) {
        let dir = tempfile::tempdir().unwrap();
        let (homes, client, gate) = snapshot_fixture(dir.path());
        let observer = Station::load(&homes[0], None).unwrap();
        let left = TcpListener::bind("127.0.0.1:0").unwrap();
        let right = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(a) = left.local_addr().unwrap() else {
            unreachable!()
        };
        let std::net::SocketAddr::V4(b) = right.local_addr().unwrap() else {
            unreachable!()
        };
        let deadline = Instant::now() + Duration::from_millis(2400);
        std::thread::scope(|scope| {
            let relay = scope.spawn(|| exchange(&left, &right, Instant::now() + TIME, Some(&gate)));
            let peer = scope.spawn(|| {
                // Consume part of the shared budget before pairing.
                std::thread::sleep(Duration::from_millis(1000));
                let stream = match delay {
                    Delay::Noise => {
                        let (mut stream, ctx) =
                            enter(&observer, 0, a, false, Mode::Snapshot, None).unwrap();
                        assert_eq!(
                            receive::<4>(&mut stream, deadline).unwrap(),
                            Mode::Snapshot.paired()
                        );
                        let hello = receive(&mut stream, deadline).unwrap();
                        noise::respond(
                            0,
                            &ctx,
                            &hello,
                            &observer.id.transport,
                            &observer.roster.transport[CLIENT],
                        )
                        .unwrap();
                        stream
                    }
                    Delay::Reply => {
                        let (mut stream, session, _) = snapshot_join_session(&observer, a).unwrap();
                        snapshot::prepare_delayed_reply(
                            &observer,
                            &homes[0],
                            &mut stream,
                            session,
                            deadline,
                        );
                        stream
                    }
                };
                // The join handle owns the open socket until the client returns.
                (stream, Instant::now())
            });
            let session = snapshot_client_until(&client, 0, b, Some(deadline));
            let (err, stage) = match delay {
                Delay::Noise => (
                    session.err().expect("unexpected Noise response"),
                    "observer-hello",
                ),
                Delay::Reply => {
                    let (stream, session, limit) = session.unwrap();
                    assert_eq!(limit, deadline);
                    (
                        snapshot::check_queued_snapshot(&client, &homes[0], stream, session, limit)
                            .unwrap_err(),
                        "response",
                    )
                }
            };
            let finished = Instant::now();
            let (stream, ready) = peer.join().unwrap();
            drop(stream);
            let failure = relay.join().unwrap().unwrap_err().to_string();
            assert!(
                failure.starts_with(&format!("PEER_CLOSED stage={stage} ")),
                "{failure}"
            );
            assert!(
                ready + Duration::from_millis(200) < deadline,
                "observer reached phase too late"
            );
            assert_timeout(err, finished, deadline, Duration::from_millis(800));
        });
    }

    fn queued_client(case: QueueCase) {
        let dir = tempfile::tempdir().unwrap();
        let (homes, client, gate) = snapshot_fixture(dir.path());
        let left = TcpListener::bind("127.0.0.1:0").unwrap();
        let right = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(a) = left.local_addr().unwrap() else {
            unreachable!()
        };
        let std::net::SocketAddr::V4(b) = right.local_addr().unwrap() else {
            unreachable!()
        };
        let round = || exchange(&left, &right, Instant::now() + TIME, Some(&gate));

        let closed_round = || {
            std::thread::scope(|scope| {
                let relay = scope.spawn(round);
                if matches!(case, QueueCase::Deadline) {
                    assert_queued_timeout(&client, b);
                }
                assert!(snapshot::join_gated(&homes[0], a).is_err());
                let err = relay.join().unwrap().unwrap_err();
                assert!(
                    err.to_string()
                        .starts_with("PEER_CLOSED stage=admit-client"),
                    "{err}"
                );
            });
        };

        let survivor = if matches!(case, QueueCase::Deadline) {
            closed_round();
            None
        } else {
            // Complete TCP connect before even starting the first exchange.
            let connect = || TcpStream::connect_timeout(&b.into(), TIME).unwrap();
            let first = connect();
            let second = matches!(case, QueueCase::CloseFirstWithSecondWaiting).then(connect);
            std::thread::scope(|scope| {
                let relay = scope.spawn(round);
                assert!(snapshot::join_gated(&homes[1], a).is_err());
                let err = relay.join().unwrap().unwrap_err();
                assert!(err
                    .to_string()
                    .starts_with("ADMISSION_DENIED stage=admit-observer"));
            });
            assert_pending(&first);
            if let Some(socket) = &second {
                assert_pending(socket);
            }

            if matches!(case, QueueCase::KeepFirst) {
                Some(first)
            } else {
                drop(first);
                closed_round();
                if let Some(socket) = &second {
                    assert_pending(socket);
                }
                second
            }
        };

        std::thread::scope(|scope| {
            let relay = scope.spawn(round);
            let observer = scope.spawn(|| snapshot::join_gated(&homes[0], a));
            if let Some(mut queued) = survivor {
                // No redial: answer the next challenge on the original connection.
                let end = Instant::now() + TIME;
                let mode = Mode::Snapshot;
                let challenge = receive::<36>(&mut queued, end).unwrap();
                assert_eq!(&challenge[..4], mode.magic());
                let nonce: Key = challenge[4..].try_into().unwrap();
                let proof = client.sign(mode.domain(true), 0, &nonce);
                send(&mut queued, &proof[32..], end).unwrap();
                assert_eq!(receive::<4>(&mut queued, end).unwrap(), mode.paired());
                let ctx = context(&client, &nonce, mode);
                let (stream, session) = initiate(&client, 0, queued, &ctx, end).unwrap();
                snapshot::check_queued_snapshot(&client, &homes[0], stream, session, end).unwrap();
            } else {
                assert!(
                    matches!(case, QueueCase::CloseFirst | QueueCase::Deadline),
                    "unexpected redial"
                );
                snapshot::inspect_gated(&homes[CLIENT], 0, b).unwrap();
            }
            observer.join().unwrap().unwrap();
            relay.join().unwrap().unwrap();
        });
    }

    #[test]
    fn proofs_bind_role_slot_round_and_roster() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        for i in 0..=CLIENT {
            let home = data.join(i.to_string());
            init(&home, i).unwrap();
            export(&home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let mut gate = Gate::load(data, &digest, 0).unwrap();
        let client = Station::load(&data.join("5"), Some((data, &digest))).unwrap();
        let nonce = [7; 32];
        let proof = client.sign(PROBER, 0, &nonce);
        let sig = proof[32..].try_into().unwrap();
        gate.verify(true, &nonce, sig).unwrap();
        let snapshot = Gate::load_snapshot(data, &digest, 0).unwrap();
        assert!(snapshot.verify(true, &nonce, sig).is_err());
        let proof = client.sign(Mode::Snapshot.domain(true), 0, &nonce);
        snapshot
            .verify(true, &nonce, proof[32..].try_into().unwrap())
            .unwrap();
        assert!(gate
            .verify(true, &nonce, proof[32..].try_into().unwrap())
            .is_err());
        assert_ne!(
            context(&client, &nonce, Mode::Probe),
            context(&client, &nonce, Mode::Snapshot)
        );
        assert!(gate.verify(false, &nonce, sig).is_err());
        assert!(gate.verify(true, &[8; 32], sig).is_err());
        gate.target = 1;
        assert!(gate.verify(true, &nonce, sig).is_err());
        gate.target = 0;
        gate.roster.digest[0] ^= 1;
        assert!(gate.verify(true, &nonce, sig).is_err());
    }
}
