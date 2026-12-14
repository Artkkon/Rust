//! Private lab only. Prove a pinned role to the relay, then authenticate end-to-end.
use super::*;

const MAGIC: &[u8; 4] = b"DHA1";
const OBSERVER: &[u8] = b"DecentralHost/RelayAdmission/observer/v1\0";
const PROBER: &[u8] = b"DecentralHost/RelayAdmission/client/v1\0";

pub(crate) struct Gate {
    roster: Roster,
    target: usize,
}

impl Gate {
    pub(crate) fn load(dir: &Path, digest: &str, target: usize) -> io::Result<Self> {
        let roster = Roster::parse(&read_cards(dir)?)?;
        if target >= CLIENT || hex(&roster.digest) != digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relay roster pin or observer slot",
            ));
        }
        Ok(Self { roster, target })
    }

    fn verify(&self, client: bool, nonce: &Key, sig: &[u8; 64]) -> io::Result<()> {
        let (domain, index) = if client {
            (PROBER, CLIENT)
        } else {
            (OBSERVER, self.target)
        };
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
        send(s, &[MAGIC.as_slice(), nonce].concat(), end)?;
        self.verify(client, nonce, &receive::<64>(s, end)?)?;
        remaining(end)?;
        Ok(())
    }
}

fn context(st: &Station, nonce: &Key) -> Key {
    Sha256::new()
        .chain_update(b"DecentralHost/RelayAdmission/channel/v1\0")
        .chain_update(st.roster.digest)
        .chain_update(nonce)
        .finalize()
        .into()
}

// Sign only the locally selected target and role. Never accept role selection on the wire.
fn enter(st: &Station, target: usize, addr: SocketAddrV4) -> io::Result<(TcpStream, Key)> {
    require(target < CLIENT && addr.port() != 0 && (st.index == target || st.index == CLIENT))?;
    let domain = if st.index == CLIENT { PROBER } else { OBSERVER };
    let end = Instant::now() + TIME;
    let mut s = TcpStream::connect_timeout(&addr.into(), TIME)?;
    let challenge = receive::<36>(&mut s, end)?;
    require(&challenge[..4] == MAGIC)?;
    let nonce: Key = challenge[4..].try_into().unwrap();
    let proof = st.sign(domain, target, &nonce);
    send(&mut s, &proof[32..], end)?;
    Ok((s, context(st, &nonce)))
}

pub(crate) fn join(st: &Station, addr: SocketAddrV4) -> io::Result<()> {
    let (mut s, ctx) = enter(st, st.index, addr)?;
    require(receive::<4>(&mut s, Instant::now() + WAIT)? == PAIRED)?;
    let (stream, session, end) = respond(st, s, &ctx)?;
    answer_probe(st, stream, session, end)
}

pub(crate) fn probe(st: &Station, target: usize, addr: SocketAddrV4) -> io::Result<()> {
    require(st.index == CLIENT)?;
    let (mut s, ctx) = enter(st, target, addr)?;
    require(receive::<4>(&mut s, Instant::now() + TIME)? == PAIRED)?;
    let end = Instant::now() + TIME;
    let (stream, session) = initiate(st, target, s, &ctx, end)?;
    send_probe(st, target, stream, session, end)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(gate.verify(false, &nonce, sig).is_err());
        assert!(gate.verify(true, &[8; 32], sig).is_err());
        gate.target = 1;
        assert!(gate.verify(true, &nonce, sig).is_err());
        gate.target = 0;
        gate.roster.digest[0] ^= 1;
        assert!(gate.verify(true, &nonce, sig).is_err());
    }
}
