//! One active pair, two inbound sockets, four opaque fixed-size frames. No dialing by the relay.
use super::*;
#[path = "admission.rs"]
pub(super) mod admission;

const WAIT: Duration = Duration::from_secs(60);
const PAIRED: [u8; 4] = *b"DHR1";

fn take(listener: &TcpListener, end: Instant) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    loop {
        remaining(end)?;
        match listener.accept() {
            Ok((s, peer)) => {
                address(&peer.to_string())?;
                s.set_nonblocking(false)?;
                return Ok(s);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => return Err(e),
        }
    }
}

fn send(stream: &mut TcpStream, data: &[u8], end: Instant) -> io::Result<()> {
    stream.set_write_timeout(Some(remaining(end)?))?;
    stream.write_all(data)
}

fn finish<const N: usize>(
    from: &mut TcpStream,
    to: &mut TcpStream,
    end: Instant,
) -> io::Result<()> {
    let frame = receive::<N>(from, end)?;
    from.set_read_timeout(Some(remaining(end)?))?;
    if from.read(&mut [0])? != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trailing bytes"));
    }
    send(to, &frame, end)?;
    to.shutdown(Shutdown::Write)
}

fn stage<T>(name: &str, result: io::Result<T>) -> io::Result<T> {
    use io::ErrorKind::*;
    result.map_err(|err| {
        let reason = match err.kind() {
            TimedOut | WouldBlock => "TIMEOUT",
            UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => "PEER_CLOSED",
            InvalidData => "INVALID_FRAME",
            PermissionDenied => "ADMISSION_DENIED",
            _ => "IO_ERROR",
        };
        io::Error::new(err.kind(), format!("{reason} stage={name} ({err})"))
    })
}

// Do not infer identity or authentication results from opaque bytes.
fn exchange(
    left: &TcpListener,
    right: &TcpListener,
    until: Instant,
    gate: Option<&admission::Gate>,
) -> io::Result<()> {
    let mut observer = stage("wait-observer", take(left, until))?;
    let admission = gate.map(|g| (g, random::<32>()));
    let paired = gate.map_or(PAIRED, |g| g.paired());
    let snapshot = gate.is_some_and(|g| g.is_snapshot());
    if let Some((g, n)) = &admission {
        stage("admit-observer", g.check(&mut observer, false, n, until))?;
    }
    println!("WAITING CLIENT");
    io::stdout().flush()?;
    let mut client = stage("wait-client", take(right, until))?;
    if let Some((g, n)) = &admission {
        stage("admit-client", g.check(&mut client, true, n, until))?;
        stage("pair-client", send(&mut client, &paired, until))?;
        println!("ADMITTED both roles");
    }
    let end = Instant::now() + TIME;
    stage("pair", send(&mut observer, &paired, end))?;
    let first = stage("client-hello", receive::<48>(&mut client, end))?;
    stage("to-observer", send(&mut observer, &first, end))?;
    let second = stage("observer-hello", receive::<48>(&mut observer, end))?;
    stage("to-client", send(&mut client, &second, end))?;
    stage("request", finish::<112>(&mut client, &mut observer, end))?;
    if snapshot {
        stage("response", finish::<152>(&mut observer, &mut client, end))
    } else {
        stage("response", finish::<112>(&mut observer, &mut client, end))
    }
}

fn bind(observer: SocketAddrV4, client: SocketAddrV4) -> io::Result<(TcpListener, TcpListener)> {
    let left = TcpListener::bind(observer)?;
    let right = TcpListener::bind(client)?;
    println!("READY {} {}", left.local_addr()?, right.local_addr()?);
    io::stdout().flush()?;
    Ok((left, right))
}

pub(super) fn run(observer: SocketAddrV4, client: SocketAddrV4) -> io::Result<()> {
    let (left, right) = bind(observer, client)?;
    exchange(&left, &right, Instant::now() + WAIT, None)?;
    println!("FORWARDED one probe");
    Ok(())
}

pub(super) fn rounds(
    observer: SocketAddrV4,
    client: SocketAddrV4,
    count: &str,
    gate: Option<&admission::Gate>,
) -> io::Result<()> {
    let limit = count
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=32).contains(n))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "COUNT must be 1..32"))?;
    let (left, right) = bind(observer, client)?;
    let mut failed = 0;
    let label = if gate.is_some_and(|g| g.is_snapshot()) {
        "snapshot"
    } else {
        "probe"
    };
    for n in 1..=limit {
        println!("ROUND {n}/{limit} WAITING OBSERVER");
        io::stdout().flush()?;
        match exchange(&left, &right, Instant::now() + WAIT, gate) {
            Ok(()) => println!("ROUND {n}/{limit} FORWARDED one {label}"),
            Err(e) => {
                failed += 1;
                println!("ROUND {n}/{limit} FAILED {e}");
            }
        }
    }
    println!("SUMMARY forwarded={} failed={failed}", limit - failed);
    if failed > 0 {
        return Err(io::Error::other("relay rounds incomplete"));
    }
    Ok(())
}

pub(super) fn join(st: &Station, addr: SocketAddrV4) -> io::Result<()> {
    require(st.index < CLIENT && addr.port() != 0)?;
    let mut stream = TcpStream::connect_timeout(&addr.into(), TIME)?;
    require(receive::<4>(&mut stream, Instant::now() + WAIT)? == PAIRED)?;
    let (stream, session, end) = respond(st, stream, &st.channel_context())?;
    answer_probe(st, stream, session, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }
    #[test]
    fn rejects_truncated_and_extended_records_before_forwarding() {
        for n in [111, 113] {
            let (mut source, mut input) = pair();
            let (mut output, mut sink) = pair();
            source.write_all(&vec![0; n]).unwrap();
            source.shutdown(Shutdown::Write).unwrap();
            assert!(finish::<112>(&mut input, &mut output, Instant::now() + TIME).is_err());
            drop(output);
            assert_eq!(sink.read(&mut [0]).unwrap(), 0);
        }
    }
    #[test]
    fn snapshot_frames_are_exact_and_reject_trailing_bytes() {
        for n in [151, 152, 153] {
            let (mut source, mut input) = pair();
            let (mut output, mut sink) = pair();
            source.write_all(&vec![7; n]).unwrap();
            source.shutdown(Shutdown::Write).unwrap();
            let result = finish::<152>(&mut input, &mut output, Instant::now() + TIME);
            assert_eq!(result.is_ok(), n == 152);
            drop(output);
            sink.set_read_timeout(Some(TIME)).unwrap();
            let mut observed = Vec::new();
            sink.read_to_end(&mut observed).unwrap();
            assert_eq!(observed, if n == 152 { vec![7; 152] } else { vec![] });
        }
    }

    #[test]
    fn gated_snapshot_round_and_probe_mode_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path();
        let homes: Vec<_> = (0..=CLIENT).map(|i| public.join(i.to_string())).collect();
        for (i, home) in homes.iter().enumerate() {
            init(home, i).unwrap();
            export(home, public).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(public).unwrap()).unwrap().digest);
        for home in &homes {
            Station::load(home, Some((public, &digest))).unwrap();
        }
        snapshot::sample(&homes[0]).unwrap();
        let original = fs::read(homes[0].join("replica.lab")).unwrap();
        for case in 0..3 {
            let gate = admission::Gate::load_snapshot(public, &digest, 0).unwrap();
            let left = TcpListener::bind("127.0.0.1:0").unwrap();
            let right = TcpListener::bind("127.0.0.1:0").unwrap();
            let std::net::SocketAddr::V4(a) = left.local_addr().unwrap() else {
                unreachable!()
            };
            let std::net::SocketAddr::V4(b) = right.local_addr().unwrap() else {
                unreachable!()
            };
            std::thread::scope(|scope| {
                let relay =
                    scope.spawn(|| exchange(&left, &right, Instant::now() + TIME, Some(&gate)));
                if case == 1 {
                    let st = Station::load(&homes[0], None).unwrap();
                    assert!(admission::join(&st, a, false).is_err());
                    assert!(relay.join().unwrap().is_err());
                } else {
                    let observer = scope.spawn(|| snapshot::join_gated(&homes[0], a));
                    let client = if case == 2 {
                        // Release an ephemeral local port to exercise real TCP
                        // refusal. The two relay listeners remain bound.
                        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
                        let std::net::SocketAddr::V4(direct) = unused.local_addr().unwrap() else {
                            unreachable!()
                        };
                        drop(unused);
                        snapshot::inspect_auto(&homes[CLIENT], 0, direct, b)
                    } else {
                        snapshot::inspect_gated(&homes[CLIENT], 0, b)
                    };
                    assert!(client.is_ok(), "{client:?}");
                    assert!(observer.join().unwrap().is_ok());
                    assert!(relay.join().unwrap().is_ok());
                }
            });
        }
        assert_eq!(fs::read(homes[0].join("replica.lab")).unwrap(), original);
    }

    #[test]
    fn pairing_has_a_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let right = TcpListener::bind("127.0.0.1:0").unwrap();
        let err = exchange(&l, &right, Instant::now(), None).unwrap_err();
        assert!(err.to_string().starts_with("TIMEOUT stage=wait-observer"));
    }
    #[test]
    fn client_timeout_releases_observer() {
        let left = TcpListener::bind("127.0.0.1:0").unwrap();
        let right = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut observer = TcpStream::connect(left.local_addr().unwrap()).unwrap();
        observer.set_read_timeout(Some(TIME)).unwrap();
        let err = exchange(
            &left,
            &right,
            Instant::now() + Duration::from_millis(100),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().starts_with("TIMEOUT stage=wait-client"));
        assert_eq!(observer.read(&mut [0]).unwrap(), 0);
    }
    #[test]
    fn rejects_invalid_round_limits() {
        let addr = "127.0.0.1:0".parse().unwrap();
        for n in ["0", "33", "-1", "256", "x"] {
            assert_eq!(
                rounds(addr, addr, n, None).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }
}
