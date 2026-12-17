//! Standalone LAN preflight. No production recovery, production identities or state updates.
#![forbid(unsafe_code)]
#[path = "../tests/abci_state/observer_local.rs"]
mod local;
#[allow(dead_code)]
#[path = "../tests/abci_state/observer_noise.rs"]
mod noise;
include!("observer_lab/identity.rs");
#[path = "observer_lab/relay.rs"]
mod relay;
#[path = "observer_lab/snapshot.rs"]
mod snapshot;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    net::{Shutdown, SocketAddrV4, TcpListener, TcpStream},
    time::{Duration, Instant},
};

const CARD: usize = 4 + 1 + 64 + 64;
const ROSTER: usize = 6 * CARD;
const USAGE:&str="dh_observer_lab init HOME SLOT | export HOME PUBLIC_DIR | inspect PUBLIC_DIR | pin HOME PUBLIC_DIR SHA256 | pinned-roster HOME | serve-once HOME PRIVATE_IPV4:PORT | probe HOME OBSERVER_SLOT PRIVATE_IPV4:PORT | sample HOME | observe-once HOME PRIVATE_IPV4:PORT | confirm HOME ADDR0 ADDR1 ADDR2 ADDR3 ADDR4 | confirm-routed HOME R0 R1 R2 R3 R4 | repair-once HOME PRIVATE_IPV4:PORT | repair HOME SLOT ADDR0 ADDR1 ADDR2 ADDR3 ADDR4 | relay-once OBSERVER_BIND CLIENT_BIND | relay-rounds OBSERVER_BIND CLIENT_BIND COUNT | join-once HOME RELAY_ADDR | relay-gated OBSERVER_BIND CLIENT_BIND COUNT PUBLIC_DIR ROSTER_SHA256 SLOT | join-gated HOME RELAY_ADDR | probe-gated HOME SLOT RELAY_ADDR | join-wait HOME RELAY_ADDR | probe-wait HOME SLOT RELAY_ADDR | probe-auto HOME SLOT DIRECT_ADDR RELAY_ADDR | relay-snapshot-gated OBSERVER_BIND CLIENT_BIND COUNT PUBLIC_DIR ROSTER_SHA256 SLOT | snapshot-join-gated HOME RELAY_ADDR | snapshot-inspect-gated HOME SLOT RELAY_ADDR | snapshot-inspect-auto HOME SLOT DIRECT_ADDR RELAY_ADDR";
const CARD_DOMAIN: &[u8] = b"DecentralHost/ObserverPreflight/card/v1\0";
const REQUEST: &[u8] = b"DecentralHost/ObserverPreflight/request/v1\0";
const RESPONSE: &[u8] = b"DecentralHost/ObserverPreflight/response/v1\0";

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(
            "observer preflight rejected input or peer",
        ))
    }
}
fn slot(raw: &str) -> io::Result<usize> {
    match raw.as_bytes() {
        [b'0'..=b'5'] => Ok((raw.as_bytes()[0] - b'0') as usize),
        _ => Err(invalid()),
    }
}
fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
fn card(id: &Identity, index: usize) -> Vec<u8> {
    let mut result = b"DHP1".to_vec();
    result.push(index as u8);
    result.extend(id.public().concat());
    result.extend(id.signing.sign(&[CARD_DOMAIN, &result].concat()).to_bytes());
    result
}
fn init(home: &Path, index: usize) -> io::Result<()> {
    local::directory(home)?;
    let wrap = local::initialize(&home.join("private"))?;
    create(home, index, &wrap)?;
    let id = open(home, index, &wrap)?;
    let public = card(&id, index);
    local::publish(home, "slot", &[index as u8])?;
    println!("slot{index}.pub SHA256 {}", hex(&Sha256::digest(public)));
    Ok(())
}

fn credentials(home: &Path) -> io::Result<(usize, Zeroizing<Key>, Identity)> {
    require(fs::symlink_metadata(home)?.is_dir())?;
    let index = exact::<1>(&home.join("slot"))?[0] as usize;
    require(index <= CLIENT)?;
    let wrap = local::unlock(&home.join("private"))?;
    let id = open(home, index, &wrap)?;
    Ok((index, wrap, id))
}

fn export(home: &Path, dir: &Path) -> io::Result<()> {
    require(
        fs::symlink_metadata(dir)?.is_dir()
            && !fs::canonicalize(dir)?.starts_with(fs::canonicalize(home)?),
    )?;
    let (index, _, id) = credentials(home)?;
    let public = card(&id, index);
    local::publish(dir, &format!("slot{index}.pub"), &public)?;
    println!("slot{index}.pub SHA256 {}", hex(&Sha256::digest(public)));
    Ok(())
}

struct Roster {
    digest: Key,
    signing: Vec<VerifyingKey>,
    transport: Vec<Key>,
}
impl Roster {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        require(bytes.len() == ROSTER)?;
        let mut signing = Vec::new();
        let mut transport = Vec::new();
        for (i, c) in bytes.chunks_exact(CARD).enumerate() {
            require(&c[..4] == b"DHP1" && c[4] as usize == i)?;
            let vk =
                VerifyingKey::from_bytes(c[5..37].try_into().unwrap()).map_err(|_| invalid())?;
            let point = vk.to_edwards();
            require(
                !vk.is_weak()
                    && point.is_torsion_free()
                    && point.compress().as_bytes() == vk.as_bytes()
                    && !signing.contains(&vk),
            )?;
            vk.verify_strict(
                &[CARD_DOMAIN, &c[..69]].concat(),
                &Signature::from_bytes(c[69..].try_into().unwrap()),
            )
            .map_err(|_| invalid())?;
            let dh: Key = c[37..69].try_into().unwrap();
            let public = PublicKey::from(dh);
            // Reject noncanonical u coordinates and low-order inputs before Noise.
            let mut prime = [255; 32];
            prime[0] = 237;
            prime[31] = 127;
            require(
                dh.iter().rev().lt(prime.iter().rev())
                    && !transport.contains(&dh)
                    && StaticSecret::from(*random::<32>())
                        .diffie_hellman(&public)
                        .was_contributory(),
            )?;
            signing.push(vk);
            transport.push(dh);
        }
        Ok(Self {
            digest: Sha256::digest(bytes).into(),
            signing,
            transport,
        })
    }
}
fn read_cards(dir: &Path) -> io::Result<Vec<u8>> {
    let mut all = Vec::with_capacity(ROSTER);
    for i in 0..6 {
        all.extend(exact::<CARD>(&dir.join(format!("slot{i}.pub")))?);
    }
    Ok(all)
}
struct Station {
    id: Identity,
    index: usize,
    roster: Roster,
}
impl Station {
    fn load(home: &Path, initial: Option<(&Path, &str)>) -> io::Result<Self> {
        let (index, wrap, id) = credentials(home)?;
        let initial = if let Some((dir, pin)) = initial {
            let cards = read_cards(dir)?;
            let roster = Roster::parse(&cards)?;
            require(
                pin == hex(&roster.digest)
                    && cards[index * CARD..(index + 1) * CARD] == card(&id, index),
            )?;
            Some(cards)
        } else {
            None
        };
        let saved = checked::<{ ROSTER + 28 }>(home, "lan-roster", &wrap, initial.as_deref())?;
        let roster = Roster::parse(&saved)?;
        require(saved[index * CARD..(index + 1) * CARD] == card(&id, index))?;
        Ok(Self { id, index, roster })
    }

    fn channel_context(&self) -> Key {
        Sha256::new()
            .chain_update(b"DecentralHost/ObserverPreflight/context/v1\0")
            .chain_update(self.roster.digest)
            .finalize()
            .into()
    }
    fn sign(&self, domain: &[u8], peer: usize, nonce: &Key) -> Vec<u8> {
        let msg = [domain, &self.roster.digest, &[peer as u8], nonce].concat();
        [nonce.as_slice(), &self.id.signing.sign(&msg).to_bytes()].concat()
    }
    fn verify(&self, domain: &[u8], peer: usize, signer: usize, data: &[u8]) -> io::Result<Key> {
        require(data.len() == 96)?;
        let nonce: Key = data[..32].try_into().unwrap();
        let msg = [domain, &self.roster.digest, &[peer as u8], &nonce].concat();
        self.roster.signing[signer]
            .verify_strict(&msg, &Signature::from_bytes(data[32..].try_into().unwrap()))
            .map_err(|_| invalid())?;
        Ok(nonce)
    }
}
fn address(raw: &str) -> io::Result<SocketAddrV4> {
    let addr: SocketAddrV4 = raw.parse().map_err(|_| invalid())?;
    require(addr.ip().is_loopback() || addr.ip().is_private())?;
    Ok(addr)
}
const TIME: Duration = Duration::from_secs(8);
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        Err(io::Error::new(io::ErrorKind::TimedOut, "deadline expired"))
    } else {
        Ok(time)
    }
}
fn authentication_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "AUTH_FAILED cryptographic verification",
    )
}
fn receive<const N: usize>(stream: &mut TcpStream, deadline: Instant) -> io::Result<[u8; N]> {
    let mut data = [0; N];
    let mut n = 0;
    while n < N {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let count = stream.read(&mut data[n..])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed before complete frame",
            ));
        }
        n += count;
    }
    Ok(data)
}
fn record<const N: usize>(
    stream: &mut TcpStream,
    session: &mut snow::TransportState,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let encrypted = receive::<N>(stream, deadline)?;
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    require(stream.read(&mut [0])? == 0 && Instant::now() < deadline)?;
    noise::open(session, &encrypted, N).ok_or_else(authentication_error)
}
fn accept(
    st: &Station,
    addr: SocketAddrV4,
    context: &Key,
) -> io::Result<(TcpStream, snow::TransportState, Instant)> {
    let i = st.index;
    require(i < CLIENT)?;
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    println!("READY {}", listener.local_addr()?);
    io::stdout().flush()?;
    let until = Instant::now() + Duration::from_secs(60);
    let stream = loop {
        require(Instant::now() < until)?;
        match listener.accept() {
            Ok((s, peer)) => {
                address(&peer.to_string())?;
                break s;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    respond(st, stream, context)
}
fn respond(
    st: &Station,
    mut stream: TcpStream,
    context: &Key,
) -> io::Result<(TcpStream, snow::TransportState, Instant)> {
    let i = st.index;
    require(i < CLIENT)?;
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(TIME))?;
    let end = Instant::now() + TIME;
    let first = receive(&mut stream, end)?;
    let (session, second) = noise::respond(
        i as u8,
        context,
        &first,
        &st.id.transport,
        &st.roster.transport[CLIENT],
    )
    .ok_or_else(authentication_error)?;
    stream.write_all(&second)?;
    Ok((stream, session, end))
}
fn serve(st: &Station, addr: SocketAddrV4) -> io::Result<()> {
    let (stream, session, end) = accept(st, addr, &st.channel_context())?;
    answer_probe(st, stream, session, end)
}
fn answer_probe(
    st: &Station,
    mut stream: TcpStream,
    mut session: snow::TransportState,
    end: Instant,
) -> io::Result<()> {
    let i = st.index;
    let request = record::<112>(&mut stream, &mut session, end)?;
    let nonce = st
        .verify(REQUEST, i, CLIENT, &request)
        .map_err(|_| authentication_error())?;
    let response = st.sign(RESPONSE, i, &nonce);
    stream.write_all(&noise::seal(&mut session, &response))?;
    stream.shutdown(Shutdown::Write)?;
    println!("PASS observer {i} authenticated client");
    Ok(())
}
fn connect(
    st: &Station,
    i: usize,
    addr: SocketAddrV4,
    context: &Key,
    end: Instant,
) -> io::Result<(TcpStream, snow::TransportState)> {
    require(st.index == CLIENT && i < CLIENT && addr.port() != 0)?;
    let left = end
        .checked_duration_since(Instant::now())
        .ok_or_else(invalid)?;
    let stream = TcpStream::connect_timeout(&addr.into(), left)?;
    initiate(st, i, stream, context, end)
}
fn initiate(
    st: &Station,
    i: usize,
    mut stream: TcpStream,
    context: &Key,
    end: Instant,
) -> io::Result<(TcpStream, snow::TransportState)> {
    require(st.index == CLIENT && i < CLIENT)?;
    stream.set_write_timeout(Some(
        end.checked_duration_since(Instant::now())
            .ok_or_else(invalid)?,
    ))?;
    let (state, first) = noise::start(i as u8, context, &st.id.transport, &st.roster.transport[i]);
    stream.write_all(&first)?;
    let session =
        noise::finish(state, &receive::<48>(&mut stream, end)?).ok_or_else(authentication_error)?;
    Ok((stream, session))
}
fn probe(st: &Station, i: usize, addr: SocketAddrV4) -> io::Result<()> {
    let end = Instant::now() + TIME;
    let (stream, session) = connect(st, i, addr, &st.channel_context(), end)?;
    send_probe(st, i, stream, session, end)
}
fn send_probe(
    st: &Station,
    i: usize,
    mut stream: TcpStream,
    mut session: snow::TransportState,
    end: Instant,
) -> io::Result<()> {
    let nonce = random::<32>();
    let request = st.sign(REQUEST, i, &nonce);
    stream.write_all(&noise::seal(&mut session, &request))?;
    stream.shutdown(Shutdown::Write)?;
    let reply = record::<112>(&mut stream, &mut session, end)?;
    if st
        .verify(RESPONSE, i, i, &reply)
        .map_err(|_| authentication_error())?
        != *nonce
    {
        return Err(authentication_error());
    }
    println!("PASS client authenticated observer {i}");
    Ok(())
}
fn run(args: &[String]) -> io::Result<()> {
    match args {
        [op, home, i] if op == "init" => init(Path::new(home), slot(i)?),
        [op, home, dir] if op == "export" => export(Path::new(home), Path::new(dir)),
        [op, dir] if op == "inspect" => {
            let data = read_cards(Path::new(dir))?;
            let roster = Roster::parse(&data)?;
            for (i, c) in data.chunks_exact(CARD).enumerate() {
                println!("slot{i}.pub SHA256 {}", hex(&Sha256::digest(c)));
            }
            println!("ROSTER {}", hex(&roster.digest));
            Ok(())
        }
        [op, home] if op == "pinned-roster" => {
            let st = Station::load(Path::new(home), None)?;
            println!("PINNED slot{} ROSTER {}", st.index, hex(&st.roster.digest));
            Ok(())
        }
        [op, home, dir, pin] if op == "pin" => {
            let st = Station::load(Path::new(home), Some((Path::new(dir), pin)))?;
            println!("PINNED {} {}", st.index, hex(&st.roster.digest));
            Ok(())
        }
        [op, observer, client, count, public, digest, i] if op == "relay-snapshot-gated" => {
            let gate = relay::admission::Gate::load_snapshot(Path::new(public), digest, slot(i)?)?;
            relay::rounds(address(observer)?, address(client)?, count, Some(&gate))
        }
        [op, home, addr] if op == "snapshot-join-gated" => {
            snapshot::join_gated(Path::new(home), address(addr)?)
        }
        [op, home, i, direct, via] if op == "snapshot-inspect-auto" => {
            snapshot::inspect_auto(Path::new(home), slot(i)?, address(direct)?, address(via)?)
        }
        [op, home, i, addr] if op == "snapshot-inspect-gated" => {
            snapshot::inspect_gated(Path::new(home), slot(i)?, address(addr)?)
        }
        [op, observer, client, count, public, digest, i] if op == "relay-gated" => {
            let gate = relay::admission::Gate::load(Path::new(public), digest, slot(i)?)?;
            relay::rounds(address(observer)?, address(client)?, count, Some(&gate))
        }
        [op, home, addr] if op == "join-gated" || op == "join-wait" => relay::admission::join(
            &Station::load(Path::new(home), None)?,
            address(addr)?,
            op == "join-wait",
        ),
        [op, home, i, direct, via] if op == "probe-auto" => relay::admission::probe_auto(
            &Station::load(Path::new(home), None)?,
            slot(i)?,
            address(direct)?,
            address(via)?,
        ),
        [op, home, i, addr] if op == "probe-gated" || op == "probe-wait" => {
            relay::admission::probe(
                &Station::load(Path::new(home), None)?,
                slot(i)?,
                address(addr)?,
                op == "probe-wait",
            )
        }
        [op, observer, client, count] if op == "relay-rounds" => {
            relay::rounds(address(observer)?, address(client)?, count, None)
        }
        [op, observer, client] if op == "relay-once" => {
            relay::run(address(observer)?, address(client)?)
        }
        [op, home, addr] if op == "join-once" => {
            relay::join(&Station::load(Path::new(home), None)?, address(addr)?)
        }
        [op, home, addr] if op == "serve-once" => {
            serve(&Station::load(Path::new(home), None)?, address(addr)?)
        }
        [op, home, i, addr] if op == "probe" => probe(
            &Station::load(Path::new(home), None)?,
            slot(i)?,
            address(addr)?,
        ),
        [op, home] if op == "sample" => snapshot::sample(Path::new(home)),
        [op, home, addr] if op == "observe-once" => {
            snapshot::serve(Path::new(home), address(addr)?)
        }
        [op, home, addr] if op == "repair-once" => {
            snapshot::repair::serve(Path::new(home), address(addr)?)
        }
        [op, home, target, addrs @ ..] if op == "repair" && addrs.len() == CLIENT => {
            snapshot::repair::request(Path::new(home), slot(target)?, addrs)
        }
        [op, home, addrs @ ..] if matches!(op.as_str(), "confirm" | "confirm-routed") => {
            snapshot::confirm(Path::new(home), addrs, op == "confirm-routed")
        }
        _ => Err(io::Error::other(USAGE)),
    }
}
fn main() -> std::process::ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_exchange_rejects_rebinding_and_malformed_cards() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("public");
        fs::create_dir(&dir).unwrap();
        let home = |i: usize| temp.path().join(i.to_string());
        for i in 0..6 {
            init(&home(i), i).unwrap();
            export(&home(i), &dir).unwrap();
        }
        assert!(export(&home(0), &dir).is_err());
        assert!(export(&home(0), &home(0)).is_err());
        let data = read_cards(&dir).unwrap();
        let pin = hex(&Roster::parse(&data).unwrap().digest);
        for offset in [0, 4, 5, 37, 69, ROSTER - 1] {
            let mut bad = data.clone();
            bad[offset] ^= 1;
            assert!(Roster::parse(&bad).is_err());
        }
        let (_, _, id) = credentials(&home(0)).unwrap();
        let mut dup = data.clone();
        dup[CARD..2 * CARD].copy_from_slice(&card(&id, 1));
        assert!(Roster::parse(&dup).is_err());
        let other = home(6);
        init(&other, 0).unwrap();
        assert!(Station::load(&other, Some((&dir, &pin))).is_err());
        assert!(Station::load(&home(0), Some((&dir, "incorrect"))).is_err());
        Station::load(&home(0), Some((&dir, &pin))).unwrap();
        assert!(Station::load(&home(0), Some((&dir, &pin))).is_err());
        fs::remove_dir_all(&dir).unwrap();
        Station::load(&home(0), None).unwrap();
        let path = home(0).join("lan-roster");
        let mut bytes = fs::read(&path).unwrap();
        bytes[30] ^= 1;
        fs::write(path, bytes).unwrap();
        assert!(Station::load(&home(0), None).is_err());
    }
    #[test]
    fn only_explicit_local_or_private_ipv4() {
        for addr in ["0.0.0.0:1234", "[::]:1234", "192.0.2.1:1234", "host:1234"] {
            assert!(address(addr).is_err());
        }
        for addr in [
            "127.0.0.1:0",
            "192.168.1.5:1234",
            "10.0.0.1:1234",
            "172.16.0.1:1234",
        ] {
            address(addr).unwrap();
        }
    }
}
