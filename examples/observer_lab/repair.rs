//! Explicit repair of the roster-derived DHS1 fixture only.
use super::*;

const GRANT: &[u8] = b"DecentralHost/ObserverRepair/grant/v1\0";
const ACK: &[u8] = b"DecentralHost/ObserverRepair/readback/v1\0";
const PROOF: usize = 96 + (CLIENT - 1) * 136;

fn channel(st: &Station) -> Key {
    Sha256::new()
        .chain_update(b"DecentralHost/ObserverRepair/channel/v1\0")
        .chain_update(st.roster.digest)
        .finalize()
        .into()
}

fn expected(st: &Station) -> Snapshot {
    Snapshot {
        version: 1,
        hash: Sha256::digest(sample_bytes(st)).into(),
    }
}

// The target chooses fresh randomness and commits to its pre-image.
fn challenge(st: &Station, target: usize, hello: &[u8]) -> Key {
    Sha256::new()
        .chain_update(b"DecentralHost/ObserverRepair/evidence/v1\0")
        .chain_update(st.roster.digest)
        .chain_update([target as u8])
        .chain_update(hello)
        .chain_update(expected(st).hash)
        .finalize()
        .into()
}

fn witnesses(target: usize) -> impl Iterator<Item = usize> {
    (0..CLIENT).filter(move |&i| i != target)
}

fn authorize(st: &Station, nonce: &Key, proof: &[u8]) -> io::Result<()> {
    require(st.index < CLIENT && proof.len() == PROOF)?;
    require(st.verify(GRANT, st.index, CLIENT, &proof[..96])? == *nonce)?;
    let want = expected(st);
    for (i, frame) in witnesses(st.index).zip(proof[96..].chunks_exact(136)) {
        require(verify(st, i, nonce, frame)? == want)?;
    }
    Ok(())
}

fn current(home: &Path) -> io::Result<[u8; 44]> {
    let path = home.join(FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        require(fs::symlink_metadata(&path)?.nlink() == 1)?;
    }
    let bytes = exact::<44>(&path)?;
    require(&bytes[..4] == b"DHS1" && bytes[4..12] == 1u64.to_be_bytes())?;
    Ok(bytes)
}

fn replace(home: &Path, old: &[u8; 44], data: &[u8], end: Instant) -> io::Result<()> {
    // Serialize cooperating repair processes across the destination rename.
    let lock = "replica.lab.lock";
    match local::publish(home, lock, b"") {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => (),
    }
    exact::<0>(&home.join(lock))?;
    let guard = File::options()
        .read(true)
        .write(true)
        .open(home.join(lock))?;
    guard.try_lock().map_err(|_| invalid())?;
    require(current(home)? == *old && Instant::now() < end)?;
    let backup = format!("replica.lab.before-{}", hex(&Sha256::digest(old)));
    match local::publish(home, &backup, old) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => (),
    }
    require(exact::<44>(&home.join(backup))? == *old)?;
    let mut tmp = tempfile::NamedTempFile::new_in(home)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    require(current(home)? == *old && Instant::now() < end)?;
    tmp.persist(home.join(FILE)).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(home)?.sync_all()?;
    Ok(())
}

pub(crate) fn serve(home: &Path, addr: SocketAddrV4) -> io::Result<()> {
    let st = Station::load(home, None)?;
    let (mut stream, mut session, end) = accept(&st, addr, &channel(&st))?;
    let old = current(home)?;
    let mut hello = random::<32>().to_vec();
    hello.extend(Sha256::digest(old));
    let nonce = challenge(&st, st.index, &hello);
    stream.write_all(&noise::seal(&mut session, &hello))?;
    let proof = record::<{ PROOF + 16 }>(&mut stream, &mut session, end)?;
    authorize(&st, &nonce, &proof)?;
    require(Instant::now() < end)?;
    let data = sample_bytes(&st);
    let status = if old.as_slice() == data {
        "UNCHANGED"
    } else {
        replace(home, &old, &data, end)?;
        "REPAIRED"
    };
    require(current(home)?.as_slice() == data && Instant::now() < end)?;
    stream.write_all(&noise::seal(&mut session, &st.sign(ACK, st.index, &nonce)))?;
    stream.shutdown(Shutdown::Write)?;
    println!(
        "{status} slot{} SHA256 {}",
        st.index,
        hex(&expected(&st).hash)
    );
    Ok(())
}

pub(crate) fn request(home: &Path, target: usize, addrs: &[String]) -> io::Result<()> {
    let st = Station::load(home, None)?;
    require(st.index == CLIENT && target < CLIENT && addrs.len() == CLIENT)?;
    let want = expected(&st);
    require(read(home)? == want)?;
    let mut addresses = Vec::new();
    for raw in addrs {
        let addr = address(raw)?;
        require(addr.port() != 0 && !addresses.contains(&addr))?;
        addresses.push(addr);
    }
    let end = Instant::now() + TIME;
    let (mut stream, mut session) = connect(&st, target, addresses[target], &channel(&st), end)?;
    let frame = receive::<80>(&mut stream, end)?;
    let hello = noise::open(&mut session, &frame, 80).ok_or_else(invalid)?;
    let nonce = challenge(&st, target, &hello);
    let mut receipts = Vec::new();
    std::thread::scope(|scope| {
        let station = &st;
        let jobs: Vec<_> = witnesses(target)
            .map(|i| {
                let addr = addresses[i];
                scope.spawn(move || fetch(station, i, addr, &nonce, end))
            })
            .collect();
        for job in jobs {
            let (snap, frame) = job.join().map_err(|_| invalid())??;
            require(snap == want)?;
            receipts.extend(frame);
        }
        Ok::<(), io::Error>(())
    })?;
    require(read(home)? == want && Instant::now() < end)?;
    let mut proof = st.sign(GRANT, target, &nonce);
    proof.extend(receipts);
    stream.write_all(&noise::seal(&mut session, &proof))?;
    stream.shutdown(Shutdown::Write)?;
    let ack = record::<112>(&mut stream, &mut session, end)?;
    require(st.verify(ACK, target, target, &ack)? == nonce && Instant::now() < end)?;
    println!(
        "VERIFIED slot{target} witnesses=4/4 SHA256 {}",
        hex(&want.hash)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_client_and_four_distinct_fresh_witnesses() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let homes: Vec<_> = (0..=CLIENT).map(|i| data.join(i.to_string())).collect();
        for (i, h) in homes.iter().enumerate() {
            init(h, i).unwrap();
            export(h, data).unwrap();
        }
        let digest = hex(&Roster::parse(&read_cards(data).unwrap()).unwrap().digest);
        let stations: Vec<_> = homes
            .iter()
            .map(|h| Station::load(h, Some((data, &digest))).unwrap())
            .collect();
        let st = &stations[2];
        let nonce = challenge(st, 2, &[1; 64]);
        let mut proof = stations[CLIENT].sign(GRANT, 2, &nonce);
        for i in witnesses(2) {
            proof.extend(reply(&stations[i], &nonce, expected(st)));
        }
        authorize(st, &nonce, &proof).unwrap();
        assert!(authorize(st, &challenge(st, 2, &[2; 64]), &proof).is_err());
        assert!(authorize(st, &nonce, &proof[..PROOF - 136]).is_err());
        let mut forged = proof.clone();
        forged[..96].copy_from_slice(&stations[1].sign(GRANT, 2, &nonce));
        assert!(authorize(st, &nonce, &forged).is_err());
        proof.copy_within(96..232, 232);
        assert!(authorize(st, &nonce, &proof).is_err());
    }
    #[test]
    fn refuses_changed_target_expired_round_and_bad_backup() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut old = [0; 44];
        old[..4].copy_from_slice(b"DHS1");
        old[11] = 1;
        let mut changed = old;
        changed[43] = 1;
        fs::write(home.join(FILE), changed).unwrap();
        assert!(replace(home, &old, &old, Instant::now() + TIME).is_err());
        assert_eq!(current(home).unwrap(), changed);
        assert!(replace(home, &changed, &old, Instant::now()).is_err());
        let name = format!("replica.lab.before-{}", hex(&Sha256::digest(changed)));
        fs::write(home.join(&name), old).unwrap();
        assert!(replace(home, &changed, &old, Instant::now() + TIME).is_err());
        assert_eq!(current(home).unwrap(), changed);
        assert_eq!(exact::<44>(&home.join(name)).unwrap(), old);
    }
}
