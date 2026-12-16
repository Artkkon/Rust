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
    println!("VERIFIED snapshot slot{i} version={} SHA256 {}", observed.version, hex(&observed.hash));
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
pub(super) fn confirm(home: &Path, addrs: &[String]) -> io::Result<()> {
    let st = Station::load(home, None)?;
    require(st.index == CLIENT && addrs.len() == CLIENT)?;
    let expected = read(home)?;
    let mut endpoints = [None; CLIENT];
    for (i, text) in addrs.iter().enumerate() {
        if text == "-" {
            continue;
        }
        let addr = address(text)?;
        require(addr.port() != 0 && !endpoints.contains(&Some(addr)))?;
        endpoints[i] = Some(addr);
    }
    let nonce = random::<32>();
    let end = Instant::now() + TIME;
    let mut votes = std::array::from_fn(|_| Vote::Offline);
    std::thread::scope(|scope| {
        let mut jobs = Vec::new();
        let station = &st;
        let challenge = &*nonce;
        for (i, endpoint) in endpoints.into_iter().enumerate() {
            if let Some(addr) = endpoint {
                jobs.push((
                    i,
                    scope.spawn(move || fetch(station, i, addr, challenge, end)),
                ));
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
                let (stream, session, end) = respond(observer, observer_stream, &context(observer))?;
                answer_connected(home, observer, stream, session, end)
            });
            let end = Instant::now() + TIME;
            let (stream, session) =
                initiate(&client, 0, client_stream, &context(&client), end).unwrap();
            let (observed, frame) = fetch_connected(&client, 0, &nonce, stream, session, end).unwrap();
            assert!(observed == expected);
            assert!(verify(&client, 0, &nonce, &frame).unwrap() == expected);
            assert!(verify(&client, 0, &[12; 32], &frame).is_err());
            assert!(verify(&client, 1, &nonce, &frame).is_err());
            job.join().unwrap().unwrap();
        });
        assert!(read(&homes[0]).unwrap() == expected);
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
