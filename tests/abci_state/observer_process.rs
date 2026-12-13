//! Disposable process boundary for the synthetic five-observer lab.
#[path = "observer_noise.rs"]
mod noise;
use super::{
    observer_fixture,
    observer_keys::{self, ClientWrap, Keys},
};
use crate::freshness::{Decision, Observer};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SLOT: &str = "DH_TEST_OBSERVER_SLOT";
const TEST: &str = "observer::validator_lab::network::observer_process::observer_process_quorum";

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Round {
    Bootstrap,
    Read,
    Veto,
    StallOne,
    StallTwo,
    SlowFourth,
    SlowVeto,
    CutQuery,
    CutReply,
    ExtraReply,
    Tampered,
    Split,
}

const MODE: &str = "DH_TEST_OBSERVER_MODE";
pub(super) fn initialize(home: &Path, slot: usize) -> io::Result<()> {
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", TEST])
        .current_dir(home)
        .env(SLOT, slot.to_string())
        .env(MODE, "enroll")
        .env_remove("DH_TEST_HISTORY_EXIT")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("observer enrollment failed"));
    }
    Ok(())
}

fn worker(slot: u8) {
    assert!(slot < 5);
    let command = std::env::var(MODE).unwrap();
    if command == "enroll" {
        return observer_keys::enroll(Path::new("."), slot as usize).unwrap();
    }
    let mode = command.parse::<u8>().unwrap();
    let mut pipe = std::io::stdin().lock();
    let initial = if mode == 0 {
        Some(&mut pipe as &mut dyn Read)
    } else {
        None
    };
    let local = observer_keys::restart(Path::new("."), slot as usize, initial).unwrap();
    let (trust, head) = observer_fixture(&local.head, &local.signing);
    let identity = local.identity;
    let key = identity.signing;
    if mode == 0 && slot == 4 {
        let later = crate::freshness::Observation {
            height: 3,
            block: head.successor,
            app: [9; 32],
            successor: [10; 32],
        };
        Observer::create(Path::new("later"), &trust, &key, later).unwrap();
    }
    let observer = match mode {
        0 => Observer::create(Path::new("state"), &trust, &key, head),
        1 | 3 | 4 | 6 | 7 | 8 | 9 | 10 => Observer::reopen(Path::new("state"), &trust, &key),
        2 | 5 if slot == 4 => Observer::reopen(Path::new("later"), &trust, &key),
        _ => panic!("unknown observer fixture"),
    }
    .unwrap();
    if mode == 10 {
        // Cold-start probe: the authenticated local observation reopened
        // without any controller files, bootstrap input or network access.
        return;
    }
    // Announce readiness only after acquiring the exclusive state lock.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    fs::write(
        "exchange/port",
        listener.local_addr().unwrap().port().to_be_bytes(),
    )
    .unwrap();
    fs::create_dir("exchange/ready").unwrap();
    let (mut stream, peer) = listener.accept().unwrap();
    drop(listener);
    assert!(peer.ip().is_loopback());
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut first = [0; noise::HELLO];
    stream.read_exact(&mut first).unwrap();
    let Some((mut session, second)) = noise::respond(
        slot,
        &local.head[36..68],
        &first,
        &identity.transport,
        &local.client_pin,
    ) else {
        return;
    };
    stream.write_all(&second).unwrap();
    // Require one authenticated record and EOF before signing.
    let mut encrypted = Vec::new();
    (&mut stream)
        .take((noise::QUERY + 1) as u64)
        .read_to_end(&mut encrypted)
        .unwrap();
    let Some(query) = noise::open(&mut session, &encrypted, noise::QUERY) else {
        stream.shutdown(Shutdown::Write).unwrap();
        return;
    };
    match mode {
        3 => {
            // Hold the state lock without replying, even after the parent closes stdin.
            fs::create_dir("exchange/stalled").unwrap();
            thread::sleep(Duration::from_secs(60));
            panic!("stalled observer was not reaped");
        }
        4 | 5 => {
            // Make the ordering deterministic even on a busy runner.
            while !Path::new("exchange/release").is_dir() {
                thread::sleep(Duration::from_millis(5));
            }
            thread::sleep(Duration::from_millis(100));
        }
        _ => {}
    }
    let frame = if mode == 0 {
        observer.receipt(&query)
    } else {
        observer.answer(&query)
    }
    .unwrap();
    let frame = noise::seal(&mut session, &frame);
    match mode {
        9 => {
            let mut corrupted = frame;
            corrupted[40] ^= 1;
            stream.write_all(&corrupted).unwrap();
        }
        6 => stream.write_all(&frame[..100]).unwrap(),
        7 => stream.write_all(&[&frame[..], &[0]].concat()).unwrap(),
        8 => {
            stream.write_all(&frame[..40]).unwrap();
            thread::sleep(Duration::from_millis(25));
            stream.write_all(&frame[40..]).unwrap();
        }
        _ => stream.write_all(&frame).unwrap(),
    }
    stream.shutdown(Shutdown::Write).unwrap();
}

struct Workers(Vec<Child>);
impl Drop for Workers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn collect(
    identities: &Keys,
    root: &Path,
    original: &[u8],
    round: Round,
    offline: &[u8],
    query: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(query.len(), 232);
    let mut workers = Workers(Vec::new());
    let deadline = Instant::now() + Duration::from_secs(15);
    let dir = |slot| root.join(format!("observer{slot}"));
    for slot in 0..5 {
        let home = dir(slot);
        let mode = match round {
            Round::Bootstrap => 0,
            Round::Veto if slot == 4 => 2,
            Round::StallOne | Round::StallTwo if slot == 0 => 3,
            Round::StallTwo if slot == 3 => 3,
            Round::SlowFourth if slot == 4 => 4,
            Round::SlowVeto if slot == 4 => 5,
            Round::CutReply if slot == 0 => 6,
            Round::ExtraReply if slot == 0 => 7,
            Round::Split if slot == 0 => 8,
            Round::Tampered if slot == 0 => 9,
            _ => 1,
        };
        let exchange = home.join("exchange");
        fs::create_dir(&exchange).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .current_dir(home)
            .env(SLOT, slot.to_string())
            .env_remove("DH_TEST_HISTORY_EXIT")
            .env(MODE, mode.to_string())
            .stdin(if mode == 0 {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        workers.0.push(child);
        if mode == 0 {
            identities.provision(
                slot,
                original,
                workers.0.last_mut().unwrap().stdin.take().unwrap(),
            );
        }
    }
    for (slot, child) in workers.0.iter_mut().enumerate() {
        while !dir(slot).join("exchange/ready").is_dir() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "observer {slot} exited during startup"
            );
            assert!(Instant::now() < deadline, "observer startup timeout");
            thread::sleep(Duration::from_millis(5));
        }
    }
    for &slot in offline {
        let child = &mut workers.0[slot as usize];
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }
    // Parent controls only the local test setup. All signed traffic uses TCP.
    let cutoff = Instant::now() + Duration::from_secs(2);
    let mut streams = Vec::new();
    for slot in 0..5usize {
        if offline.contains(&(slot as u8)) {
            streams.push(None);
            continue;
        }
        let bytes = fs::read(dir(slot).join("exchange/port")).unwrap();
        let port = u16::from_be_bytes(bytes.try_into().unwrap());
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let remaining = cutoff.checked_duration_since(Instant::now()).unwrap();
        let mut stream = TcpStream::connect_timeout(&addr, remaining).unwrap();
        stream
            .set_write_timeout(Some(cutoff.checked_duration_since(Instant::now()).unwrap()))
            .unwrap();
        let (handshake, first) = noise::start(
            slot as u8,
            &original[36..68],
            &identities.client.transport,
            &identities.transport[slot],
        );
        stream.write_all(&first).unwrap();
        stream.set_nonblocking(true).unwrap();
        streams.push(Some((stream, Vec::new(), Some(handshake), None)));
    }
    // One window for the whole batch. Never wait on a single slot or
    // return early at four matches: a final signed reply can veto them.
    let mut rejected = Vec::new();
    let mut pending = [true; 5];
    for &slot in offline {
        pending[slot as usize] = false;
    }
    let mut replies = Vec::new();
    let release_after = match round {
        Round::SlowFourth => Some(3),
        Round::SlowVeto => Some(4),
        _ => None,
    };
    while pending.contains(&true) && Instant::now() < cutoff {
        for (slot, child) in workers.0.iter_mut().enumerate() {
            if !pending[slot] {
                continue;
            }
            let (stream, frame, handshake, session) = streams[slot].as_mut().unwrap();
            // Poll all handshakes within the same deadline. No application
            // data leaves the client until the responder authenticates.
            if let Some(state) = handshake.take() {
                let mut buf = [0; noise::HELLO];
                match stream.read(&mut buf[..noise::HELLO - frame.len()]) {
                    Ok(0) => panic!("observer closed during handshake"),
                    Ok(n) => frame.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("observer handshake: {e}"),
                }
                if frame.len() != noise::HELLO {
                    *handshake = Some(state);
                    continue;
                }
                let mut channel = noise::finish(state, frame).expect("observer authentication");
                frame.clear();
                let encrypted = noise::seal(&mut channel, query);
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_write_timeout(Some(cutoff.checked_duration_since(Instant::now()).unwrap()))
                    .unwrap();
                if round == Round::CutQuery && slot == 0 {
                    stream.write_all(&encrypted[..120]).unwrap();
                } else {
                    stream.write_all(&encrypted).unwrap();
                }
                stream.shutdown(Shutdown::Write).unwrap();
                stream.set_nonblocking(true).unwrap();
                *session = Some(channel);
                continue;
            }
            // Read at most one byte past the frame boundary. A prefix of
            // an overlong response is never forwarded as a valid signature.
            let mut chunk = [0; noise::REPLY + 1];
            if frame.len() < chunk.len() {
                let left = chunk.len() - frame.len();
                match stream.read(&mut chunk[..left]) {
                    Ok(0) => {}
                    Ok(n) => {
                        frame.extend_from_slice(&chunk[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("observer {slot} read: {e}"),
                }
            }
            let Some(status) = child.try_wait().unwrap() else {
                continue;
            };
            assert!(status.success(), "observer {slot}: {status}");
            if Instant::now() >= cutoff {
                break;
            }
            pending[slot] = false;
            let Some(plain) = noise::open(session.as_mut().unwrap(), frame, noise::REPLY) else {
                rejected.push((slot, frame.len()));
                continue;
            };
            assert_eq!(plain[32] as usize, slot);
            replies.push(plain);
            if Some(replies.len()) == release_after {
                fs::create_dir(dir(4).join("exchange/release")).unwrap();
            }
        }
        if pending.contains(&true) {
            thread::sleep(Duration::from_millis(5));
        }
    }
    // Reap every child before removing its private exchange directory.
    drop(workers);
    let mut timed_out = Vec::new();
    for (slot, missing) in pending.into_iter().enumerate() {
        let exchange = dir(slot).join("exchange");
        if missing {
            timed_out.push(slot);
            assert!(
                exchange.join("stalled").is_dir(),
                "unexpected timeout at slot {slot}"
            );
        }
        fs::remove_file(exchange.join("port")).unwrap();
        for marker in ["ready", "stalled", "release"] {
            let path = exchange.join(marker);
            if path.is_dir() {
                fs::remove_dir(path).unwrap();
            }
        }
        fs::remove_dir(exchange).unwrap();
    }
    let expected: &[usize] = match round {
        Round::StallOne => &[0],
        Round::StallTwo => &[0, 3],
        _ => &[],
    };
    assert_eq!(timed_out, expected);
    let malformed: &[(usize, usize)] = match round {
        Round::Tampered => &[(0, noise::REPLY)],
        Round::CutQuery => &[(0, 0)],
        Round::CutReply => &[(0, 100)],
        Round::ExtraReply => &[(0, noise::REPLY + 1)],
        _ => &[],
    };
    assert_eq!(rejected, malformed);
    replies
}

#[test]
fn observer_process_quorum() {
    if let Ok(slot) = std::env::var(SLOT) {
        return worker(slot.parse().unwrap());
    }
    let workspace = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir_in(workspace.path()).unwrap();
    let mut fixture = [1; 172];
    fixture[140..].fill(2);
    let identities = Keys::create(root.path(), ClientWrap::fresh()).unwrap();
    let (trust, head) = observer_fixture(&fixture, &identities.signing);
    let client = &identities.client.signing;
    let storage = trust
        .begin_storage(client, head, Duration::from_secs(30))
        .unwrap();
    let receipts = collect(
        &identities,
        root.path(),
        &fixture,
        Round::Bootstrap,
        &[4],
        storage.query(),
    );
    storage.finish(&receipts).unwrap();
    for missing in [&[0u8][..], &[1], &[2], &[3], &[4], &[0, 4], &[]] {
        let read = trust.begin(client, head, Duration::from_secs(30)).unwrap();
        let frames = collect(
            &identities,
            root.path(),
            &fixture,
            Round::Read,
            missing,
            read.query(),
        );
        assert_eq!(frames.len(), 5 - missing.len());
        assert_eq!(
            read.finish(&frames),
            if missing.len() > 1 {
                Decision::Insufficient
            } else {
                Decision::Confirmed
            }
        );
    }
    for (round, missing, expected) in [
        (Round::Tampered, &[1][..], Decision::Insufficient),
        (Round::CutQuery, &[][..], Decision::Confirmed),
        (Round::CutReply, &[][..], Decision::Confirmed),
        (Round::CutReply, &[1][..], Decision::Insufficient),
        (Round::ExtraReply, &[1][..], Decision::Insufficient),
        (Round::Split, &[1][..], Decision::Confirmed),
        (Round::StallOne, &[][..], Decision::Confirmed),
        (Round::StallTwo, &[][..], Decision::Insufficient),
        (Round::SlowFourth, &[1][..], Decision::Confirmed),
        (Round::Read, &[][..], Decision::Confirmed),
    ] {
        let read = trust.begin(client, head, Duration::from_secs(30)).unwrap();
        let frames = collect(
            &identities,
            root.path(),
            &fixture,
            round,
            missing,
            read.query(),
        );
        assert_eq!(read.finish(&frames), expected);
    }

    drop(identities);
    fs::remove_dir_all(root.path().join("client")).unwrap();
    for slot in 0..5 {
        let home = root.path().join(format!("observer{slot}"));
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .current_dir(&home)
            .env(SLOT, slot.to_string())
            .env(MODE, "10")
            .env_remove("DH_TEST_HISTORY_EXIT")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "observer {slot} failed independent restart"
        );
        assert!(!home.join("exchange").exists());
    }
}
