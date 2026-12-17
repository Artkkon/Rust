//! Single synthetic snapshot per pinned LAN roster. Confirmation alone never authorizes repair.
use super::*;
#[path = "repair.rs"]
pub(super) mod repair;

const QUERY: &[u8] = b"DecentralHost/ObserverSnapshot/query/v1\0";
const REPLY: &[u8] = b"DecentralHost/ObserverSnapshot/reply/v1\0";
const FILE: &str = "replica.lab";
const MAX: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    version: u64,
    hash: Key,
}

fn context(st: &Station) -> Key {
    Sha256::new()
        .chain_update(b"DecentralHost/ObserverSnapshot/channel/v1\0")
        .chain_update(st.roster.digest)
        .finalize()
        .into()
}

fn sample_bytes(st: &Station) -> Vec<u8> {
    let mut data = b"DHS1".to_vec();
    data.extend(1u64.to_be_bytes());
    data.extend(context(st));
    data
}
pub(super) fn sample(home: &Path) -> io::Result<()> {
    let st = Station::load(home, None)?;
    let data = sample_bytes(&st);
    local::publish(home, FILE, &data)?;
    println!(
        "SAMPLE slot{} SHA256 {}",
        st.index,
        hex(&Sha256::digest(data))
    );
    Ok(())
}

fn read(home: &Path) -> io::Result<Snapshot> {
    let path = home.join(FILE);
    let meta = fs::symlink_metadata(&path)?;
    require(meta.is_file() && (13..=MAX).contains(&meta.len()))?;
    let mut data = Vec::new();
    File::open(path)?.take(MAX + 1).read_to_end(&mut data)?;
    require(data.len() as u64 == meta.len() && data.starts_with(b"DHS1"))?;
    let version = u64::from_be_bytes(data[4..12].try_into().unwrap());
    require(version != 0)?;
    Ok(Snapshot {
        version,
        hash: Sha256::digest(data).into(),
    })
}

// The expected version and hash never travel in the request.
fn reply(st: &Station, nonce: &Key, snap: Snapshot) -> Vec<u8> {
    let mut body = nonce.to_vec();
    body.extend(snap.version.to_be_bytes());
    body.extend(snap.hash);
    let message = [REPLY, &st.roster.digest, &[st.index as u8], &body].concat();
    body.extend(st.id.signing.sign(&message).to_bytes());
    body
}

fn verify(st: &Station, i: usize, nonce: &Key, bytes: &[u8]) -> io::Result<Snapshot> {
    require(bytes.len() == 136 && bytes[..32] == *nonce)?;
    let message = [REPLY, &st.roster.digest, &[i as u8], &bytes[..72]].concat();
    st.roster.signing[i]
        .verify_strict(
            &message,
            &Signature::from_bytes(bytes[72..].try_into().unwrap()),
        )
        .map_err(|_| invalid())?;
    let version = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
    require(version > 0)?;
    Ok(Snapshot {
        version,
        hash: bytes[40..72].try_into().unwrap(),
    })
}

pub(super) fn serve(home: &Path, addr: SocketAddrV4) -> io::Result<()> {
    let st = Station::load(home, None)?;
    let (stream, session, end) = accept(&st, addr, &context(&st))?;
    answer_connected(home, &st, stream, session, end)
}

// Keep signed snapshot messages independent of socket establishment.
// An admitted relay can supply an authenticated snapshot session;
// this handler neither chooses a route nor grants repair authority.
fn answer_connected(
    home: &Path,
    st: &Station,
    mut stream: TcpStream,
    mut session: snow::TransportState,
    end: Instant,
) -> io::Result<()> {
    require(st.index < CLIENT)?;
    let request = record::<112>(&mut stream, &mut session, end)?;
    let nonce = st.verify(QUERY, st.index, CLIENT, &request)?;
    let local = read(home)?;
    let frame = reply(st, &nonce, local);
    stream.set_write_timeout(Some(remaining(end)?))?;
    stream.write_all(&noise::seal(&mut session, &frame))?;
    stream.shutdown(Shutdown::Write)?;
    println!(
        "SIGNED slot{} version={} SHA256 {}",
        st.index,
        local.version,
        hex(&local.hash)
    );
    Ok(())
}

pub(super) fn join_gated(home: &Path, addr: SocketAddrV4) -> io::Result<()> {
    let st = Station::load(home, None)?;
    let (stream, session, end) = relay::admission::snapshot_join_session(&st, addr)?;
    answer_connected(home, &st, stream, session, end)
}

// One signed observation only, not a quorum or permission to repair.
pub(super) fn inspect_gated(home: &Path, i: usize, addr: SocketAddrV4) -> io::Result<()> {
    let st = Station::load(home, None)?;
    let nonce = random::<32>();
    let (stream, session, end) = relay::admission::snapshot_client_session(&st, i, addr)?;
    let (observed, _) = fetch_connected(&st, i, &nonce, stream, session, end)?;
    print_verified(i, observed);
    Ok(())
}

#[cfg(test)]
pub(super) fn check_queued_snapshot(
    st: &Station,
    home: &Path,
    stream: TcpStream,
    session: snow::TransportState,
    end: Instant,
) -> io::Result<()> {
    let (observed, _) = fetch_connected(st, 0, &random::<32>(), stream, session, end)?;
    assert!(observed == read(home).unwrap());
    Ok(())
}

#[cfg(test)]
pub(super) fn prepare_delayed_reply(
    st: &Station,
    home: &Path,
    stream: &mut TcpStream,
    mut session: snow::TransportState,
    end: Instant,
) {
    let query = record::<112>(stream, &mut session, end).unwrap();
    let nonce = st.verify(QUERY, st.index, CLIENT, &query).unwrap();
    let signed = reply(st, &nonce, read(home).unwrap());
    assert_eq!(noise::seal(&mut session, &signed).len(), 152);
}

fn print_verified(i: usize, observed: Snapshot) {
    println!(
        "VERIFIED snapshot slot{i} version={} SHA256 {}",
        observed.version,
        hex(&observed.hash)
    );
}

// Only a failed direct TCP dial can select the snapshot relay. Errors from
// Noise, admission, framing and signed observations are terminal.
pub(super) fn inspect_auto(
    home: &Path,
    i: usize,
    direct: SocketAddrV4,
    via: SocketAddrV4,
) -> io::Result<()> {
    let st = Station::load(home, None)?;
    require(
        st.index == CLIENT
            && i < CLIENT
            && direct.port() != 0
            && via.port() != 0
            && direct != via
            && (direct.ip().is_loopback() || direct.ip().is_private())
            && (via.ip().is_loopback() || via.ip().is_private()),
    )?;
    let (stream, session, end) =
        match TcpStream::connect_timeout(&direct.into(), Duration::from_secs(3)) {
            Ok(stream) => {
                println!("ROUTE DIRECT");
                io::stdout().flush()?;
                let end = Instant::now() + TIME;
                let (stream, session) = initiate(&st, i, stream, &context(&st), end)?;
                (stream, session, end)
            }
            Err(e) if relay::admission::unavailable(e.kind()) => {
                println!("DIRECT UNAVAILABLE {:?}", e.kind());
                println!("ROUTE GATED_RELAY");
                io::stdout().flush()?;
                relay::admission::snapshot_client_session(&st, i, via)?
            }
            Err(e) => return Err(e),
        };
    let nonce = random::<32>();
    let (observed, _) = fetch_connected(&st, i, &nonce, stream, session, end)?;
    print_verified(i, observed);
    Ok(())
}

fn fetch(
    st: &Station,
    i: usize,
    addr: SocketAddrV4,
    nonce: &Key,
    end: Instant,
) -> io::Result<(Snapshot, Vec<u8>)> {
    let (stream, session) = connect(st, i, addr, &context(st), end)?;
    fetch_connected(st, i, nonce, stream, session, end)
}

fn fetch_connected(
    st: &Station,
    i: usize,
    nonce: &Key,
    mut stream: TcpStream,
    mut session: snow::TransportState,
    end: Instant,
) -> io::Result<(Snapshot, Vec<u8>)> {
    require(st.index == CLIENT && i < CLIENT)?;
    let query = st.sign(QUERY, i, nonce);
    stream.set_write_timeout(Some(remaining(end)?))?;
    stream.write_all(&noise::seal(&mut session, &query))?;
    stream.shutdown(Shutdown::Write)?;
    let response = record::<152>(&mut stream, &mut session, end)?;
    let observed = verify(st, i, nonce, &response)?;
    require(Instant::now() < end)?;
    Ok((observed, response))
}

#[derive(Debug, PartialEq, Eq)]
enum Vote {
    Match,
    Older,
    Conflict,
    Unconfirmed,
    Offline,
}
fn classify(local: Snapshot, remote: Snapshot) -> Vote {
    if local == remote {
        Vote::Match
    } else if remote.version < local.version {
        Vote::Older
    } else {
        Vote::Conflict
    }
}
fn verdict(votes: &[Vote; CLIENT]) -> (&'static str, usize) {
    let count = votes.iter().filter(|v| **v == Vote::Match).count();
    let label = if votes.contains(&Vote::Conflict) {
        "CONFLICT"
    } else if count >= 4 {
        "CONFIRMED"
    } else {
        "INSUFFICIENT"
    };
    (label, count)
}

#[derive(Clone, Copy)]
enum Route {
    Direct(SocketAddrV4),
    Gated(SocketAddrV4),
}

fn routes(addrs: &[String], routed: bool) -> io::Result<[Option<Route>; CLIENT]> {
    require(addrs.len() == CLIENT)?;
    let mut endpoints = [None; CLIENT];
    let mut seen = Vec::new();
    for (i, text) in addrs.iter().enumerate() {
        if text == "-" {
            continue;
        }
        let via = text.strip_prefix("gated@");
        require(routed || via.is_none())?;
        let addr = address(via.unwrap_or(text))?;
        require(addr.port() != 0 && !seen.contains(&addr))?;
        seen.push(addr);
        endpoints[i] = Some(if via.is_some() {
            Route::Gated(addr)
        } else {
            Route::Direct(addr)
        });
    }
    Ok(endpoints)
}

pub(super) fn confirm(home: &Path, addrs: &[String], routed: bool) -> io::Result<()> {
    let endpoints = routes(addrs, routed)?;
    let st = Station::load(home, None)?;
    require(st.index == CLIENT)?;
    let expected = read(home)?;
    let nonce = random::<32>();
    let end = Instant::now() + TIME;
    let mut votes = std::array::from_fn(|_| Vote::Offline);
    std::thread::scope(|scope| {
        let mut jobs = Vec::new();
        let station = &st;
        let challenge = &*nonce;
        for (i, endpoint) in endpoints.into_iter().enumerate() {
            if let Some(route) = endpoint {
                let job = scope.spawn(move || match route {
                    Route::Direct(addr) => fetch(station, i, addr, challenge, end),
                    Route::Gated(addr) => {
                        let (stream, session, _) =
                            relay::admission::snapshot_client_until(station, i, addr, Some(end))?;
                        fetch_connected(station, i, challenge, stream, session, end)
                    }
                });
                jobs.push((i, job));
            }
        }
        // Never stop at four matches. A valid final reply can veto them.
        for (i, job) in jobs {
            votes[i] = match job.join().map_err(|_| invalid())? {
                Ok((remote, _)) => classify(expected, remote),
                Err(_) => Vote::Unconfirmed,
            };
        }
        Ok::<(), io::Error>(())
    })?;
    require(read(home)? == expected)?;
    for (i, v) in votes.iter().enumerate() {
        println!("slot{i} {v:?}");
    }
    let (label, count) = verdict(&votes);
    println!(
        "{label} snapshot {count}/5 version={} SHA256 {}",
        expected.version,
        hex(&expected.hash)
    );
    require(label == "CONFIRMED")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routed_inputs_are_explicit_and_unique_before_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut args = [addr.clone(), "-".into(), "-".into(), "-".into(), "-".into()];
        assert!(routes(&args[..4], true).is_err());
        for bad in [
            &addr[..],
            &format!("gated@{addr}"),
            "gated@127.0.0.1:0",
            "gated@192.0.2.1:80",
            "gated@",
            "auto@127.0.0.1:80",
            "gated@[::1]:80",
        ] {
            args[4] = bad.into();
            assert!(routes(&args, true).is_err());
        }
        args[0] = "-".into();
        args[4] = format!("gated@{addr}");
        assert!(routes(&args, false).is_err());
        assert!(matches!(
            routes(&args, true).unwrap()[4],
            Some(Route::Gated(_))
        ));
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn signatures_bind_round_slot_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let homes: Vec<_> = (0..6).map(|i| data.join(i.to_string())).collect();
        for (i, home) in homes.iter().enumerate() {
            init(home, i).unwrap();
            export(home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let load = |index: usize| Station::load(&homes[index], Some((data, &digest))).unwrap();
        let client = load(CLIENT);
        let node = load(1);
        let snap = Snapshot {
            version: 2,
            hash: [7; 32],
        };
        let nonce = [8; 32];
        let mut frame = reply(&node, &nonce, snap);
        assert!(verify(&client, 1, &nonce, &frame).unwrap() == snap);
        assert!(verify(&client, 1, &[9; 32], &frame).is_err());
        assert!(verify(&client, 2, &nonce, &frame).is_err());
        frame[40] ^= 1;
        assert!(verify(&client, 1, &nonce, &frame).is_err());
    }
    #[test]
    fn connected_snapshot_exchange_keeps_signature_and_nonce_checks() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let homes: Vec<_> = (0..=CLIENT).map(|i| data.join(i.to_string())).collect();
        for (i, home) in homes.iter().enumerate() {
            init(home, i).unwrap();
            export(home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let observer = Station::load(&homes[0], Some((data, &digest))).unwrap();
        let client = Station::load(&homes[CLIENT], Some((data, &digest))).unwrap();
        sample(&homes[0]).unwrap();
        let expected = read(&homes[0]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let nonce = [11; 32];
        // Establish the TCP pair before spawning: a failed dial must not
        // leave a scoped thread blocked forever in listener.accept().
        let client_stream = TcpStream::connect_timeout(&addr.into(), TIME).unwrap();
        let (observer_stream, _) = listener.accept().unwrap();
        drop(listener);
        std::thread::scope(|scope| {
            let home = &homes[0];
            let observer = &observer;
            let job = scope.spawn(move || {
                let (stream, session, end) =
                    respond(observer, observer_stream, &context(observer))?;
                answer_connected(home, observer, stream, session, end)
            });
            let end = Instant::now() + TIME;
            let (stream, session) =
                initiate(&client, 0, client_stream, &context(&client), end).unwrap();
            let (observed, frame) =
                fetch_connected(&client, 0, &nonce, stream, session, end).unwrap();
            assert!(observed == expected);
            assert!(verify(&client, 0, &nonce, &frame).unwrap() == expected);
            assert!(verify(&client, 0, &[12; 32], &frame).is_err());
            assert!(verify(&client, 1, &nonce, &frame).is_err());
            job.join().unwrap().unwrap();
        });
        assert!(read(&homes[0]).unwrap() == expected);
    }

    fn pinned_homes(data: &Path) -> Vec<std::path::PathBuf> {
        let homes: Vec<_> = (0..=CLIENT).map(|i| data.join(i.to_string())).collect();
        for (i, home) in homes.iter().enumerate() {
            init(home, i).unwrap();
            export(home, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        for home in &homes {
            Station::load(home, Some((data, &digest))).unwrap();
        }
        homes
    }

    fn accept_direct(listener: &TcpListener) -> io::Result<TcpStream> {
        listener.set_nonblocking(true)?;
        let until = Instant::now() + TIME;
        loop {
            remaining(until)?;
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false)?;
                    return Ok(stream);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DirectReply {
        SilentHandshake,
        SilentReply,
        SlowPrefix,
        SlowComplete,
        FullWithoutEof,
        Truncated,
        TrailingByte,
    }

    fn send_test_frame(
        mode: DirectReply,
        stream: &mut TcpStream,
        mut frame: Vec<u8>,
        end: Instant,
    ) {
        assert_eq!(frame.len(), 152);
        if matches!(mode, DirectReply::Truncated | DirectReply::TrailingByte) {
            // Change the wire length only after signing and sealing.
            if mode == DirectReply::Truncated {
                frame.truncate(151);
            } else {
                frame.push(0);
            }
            stream
                .set_write_timeout(Some(remaining(end).unwrap()))
                .unwrap();
            stream.write_all(&frame).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            return;
        }

        stream.set_nodelay(true).unwrap();
        // Send the first 13 bytes at the same pace in all slow cases.
        let (prefix, tail) = frame.split_at(13);
        for (i, byte) in prefix.iter().enumerate() {
            if i != 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            stream
                .set_write_timeout(Some(remaining(end).unwrap()))
                .unwrap();
            stream.write_all(&[*byte]).unwrap();
        }
        if mode != DirectReply::SlowPrefix {
            stream
                .set_write_timeout(Some(remaining(end).unwrap()))
                .unwrap();
            stream.write_all(tail).unwrap();
            // The complete frame alone must not end the record.
            if mode == DirectReply::SlowComplete {
                stream.shutdown(Shutdown::Write).unwrap();
            }
        }
    }

    fn check_direct_reply(mode: DirectReply) {
        let dir = tempfile::tempdir().unwrap();
        let homes = pinned_homes(dir.path());
        let observer = Station::load(&homes[0], None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sentinel = TcpListener::bind("127.0.0.1:0").unwrap();
        sentinel.set_nonblocking(true).unwrap();
        let std::net::SocketAddr::V4(direct) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let std::net::SocketAddr::V4(via) = sentinel.local_addr().unwrap() else {
            unreachable!()
        };

        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let client = &homes[CLIENT];
            scope.spawn(move || {
                let start = Instant::now();
                let result = inspect_auto(client, 0, direct, via);
                let _ = tx.send((result, start.elapsed()));
            });
            let mut stream = accept_direct(&listener).unwrap();
            let accepted = Instant::now();
            if mode != DirectReply::SilentHandshake {
                let ctx = context(&observer);
                let (s, mut session, end) = respond(&observer, stream, &ctx).unwrap();
                stream = s;
                let query = record::<112>(&mut stream, &mut session, end).unwrap();
                let nonce = observer.verify(QUERY, 0, CLIENT, &query).unwrap();
                if mode != DirectReply::SilentReply {
                    let snap = Snapshot {
                        version: 1,
                        hash: [7; 32],
                    };
                    let frame = noise::seal(&mut session, &reply(&observer, &nonce, snap));
                    send_test_frame(mode, &mut stream, frame, end);
                }
            } else {
                receive::<{ noise::HELLO }>(&mut stream, Instant::now() + TIME).unwrap();
            }
            // Keep incomplete streams open. A fresh eight-second timeout after
            // the last byte would exceed this watchdog measured from accept.
            let limit = accepted + TIME + Duration::from_secs(2);
            let (result, elapsed) = rx
                .recv_timeout(remaining(limit).unwrap())
                .expect("client exceeded the original exchange window plus test tolerance");
            drop(stream);
            match mode {
                DirectReply::SlowComplete => return result.unwrap(),
                DirectReply::Truncated => {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                    return;
                }
                DirectReply::TrailingByte => {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
                    return;
                }
                _ => {}
            }
            let err = result.unwrap_err();
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ),
                "{err:?}"
            );
            // Allow timer rounding, but reject an immediate WouldBlock.
            assert!(elapsed >= TIME - Duration::from_millis(250), "{elapsed:?}");
        });
        for socket in [&listener, &sentinel] {
            assert!(matches!(socket.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        }
    }

    #[test]
    fn auto_direct_rejects_truncated_frame() {
        check_direct_reply(DirectReply::Truncated);
    }

    #[test]
    fn auto_direct_rejects_trailing_byte() {
        check_direct_reply(DirectReply::TrailingByte);
    }

    #[test]
    fn auto_direct_timeout_during_noise_never_dials_relay() {
        check_direct_reply(DirectReply::SilentHandshake);
    }

    #[test]
    fn auto_direct_timeout_after_signed_query_never_dials_relay() {
        check_direct_reply(DirectReply::SilentReply);
    }

    #[test]
    fn auto_direct_timeout_slow_prefix_does_not_extend_deadline() {
        check_direct_reply(DirectReply::SlowPrefix);
    }

    #[test]
    fn auto_direct_timeout_full_frame_without_eof() {
        check_direct_reply(DirectReply::FullWithoutEof);
    }

    #[test]
    fn auto_direct_slow_complete_reply_is_verified() {
        check_direct_reply(DirectReply::SlowComplete);
    }

    #[test]
    fn auto_direct_never_contacts_relay_after_tcp_connection() {
        let dir = tempfile::tempdir().unwrap();
        let homes = pinned_homes(dir.path());
        sample(&homes[0]).unwrap();
        let original = fs::read(homes[0].join(FILE)).unwrap();
        let sentinel = TcpListener::bind("127.0.0.1:0").unwrap();
        sentinel.set_nonblocking(true).unwrap();
        let std::net::SocketAddr::V4(via) = sentinel.local_addr().unwrap() else {
            unreachable!()
        };
        let observer = Station::load(&homes[0], None).unwrap();
        for case in 0..5 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let std::net::SocketAddr::V4(direct) = listener.local_addr().unwrap() else {
                unreachable!()
            };
            std::thread::scope(|scope| {
                let home = &homes[0];
                let observer = &observer;
                let server = scope.spawn(move || -> io::Result<()> {
                    let stream = accept_direct(&listener)?;
                    // EOF, wrong pinned slot, wrong Noise context, and invalid
                    // signed response must never be treated as dial failures.
                    if case == 1 {
                        return Ok(());
                    }
                    let ctx = if case == 2 {
                        observer.channel_context()
                    } else {
                        context(observer)
                    };
                    let (mut stream, mut session, end) = respond(observer, stream, &ctx)?;
                    if case == 3 {
                        let request = record::<112>(&mut stream, &mut session, end)?;
                        let nonce = observer.verify(QUERY, observer.index, CLIENT, &request)?;
                        let mut frame = reply(observer, &nonce, read(home)?);
                        frame[135] ^= 1;
                        stream.set_write_timeout(Some(remaining(end)?))?;
                        stream.write_all(&noise::seal(&mut session, &frame))?;
                        return stream.shutdown(Shutdown::Write);
                    }
                    answer_connected(home, observer, stream, session, end)
                });
                let target = if case == 4 { 1 } else { 0 };
                let result = inspect_auto(&homes[CLIENT], target, direct, via);
                assert_eq!(result.is_ok(), case == 0, "{result:?}");
                let served = server.join().unwrap();
                assert_eq!(served.is_ok(), matches!(case, 0 | 1 | 3), "{served:?}");
                assert!(
                    matches!(sentinel.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
                );
            });
        }
        // Reject invalid role, slot and addresses before either socket is used.
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        other.set_nonblocking(true).unwrap();
        let std::net::SocketAddr::V4(direct) = other.local_addr().unwrap() else {
            unreachable!()
        };
        assert!(inspect_auto(&homes[0], 0, direct, via).is_err());
        assert!(inspect_auto(&homes[CLIENT], CLIENT, direct, via).is_err());
        assert!(inspect_auto(&homes[CLIENT], 0, via, via).is_err());
        assert!(inspect_auto(&homes[CLIENT], 0, direct, "127.0.0.1:0".parse().unwrap()).is_err());
        assert!(matches!(other.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert!(matches!(sentinel.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(fs::read(homes[0].join(FILE)).unwrap(), original);
    }

    #[test]
    fn older_does_not_count_or_veto() {
        let snap = Snapshot {
            version: 2,
            hash: [7; 32],
        };
        let older = Snapshot { version: 1, ..snap };
        assert_eq!(classify(snap, older), Vote::Older);
        use Vote::*;
        assert_eq!(
            verdict(&[Match, Match, Match, Older, Offline]),
            ("INSUFFICIENT", 3)
        );
        assert_eq!(
            verdict(&[Match, Match, Match, Match, Older]),
            ("CONFIRMED", 4)
        );
        assert_eq!(
            verdict(&[Conflict, Match, Match, Match, Match]),
            ("CONFLICT", 4)
        );
    }
    #[test]
    fn rejects_empty_or_unversioned_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        for data in [vec![], vec![0; 13], b"DHS1\0\0\0\0\0\0\0\0x".to_vec()] {
            fs::write(dir.path().join(FILE), data).unwrap();
            assert!(read(dir.path()).is_err());
        }
    }
}
