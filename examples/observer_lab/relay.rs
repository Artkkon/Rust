//! One pair, two inbound sockets, four opaque fixed-size frames. No dialing by the relay.
use super::*;

const WAIT: Duration = Duration::from_secs(60);
const PAIRED: [u8; 4] = *b"DHR1";

fn take(listener: TcpListener, end: Instant) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    loop {
        require(Instant::now() < end)?;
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
    stream.set_write_timeout(Some(
        end.checked_duration_since(Instant::now())
            .ok_or_else(invalid)?,
    ))?;
    stream.write_all(data)
}

fn finish(from: &mut TcpStream, to: &mut TcpStream, end: Instant) -> io::Result<()> {
    let frame = receive::<112>(from, end)?;
    from.set_read_timeout(Some(
        end.checked_duration_since(Instant::now())
            .ok_or_else(invalid)?,
    ))?;
    require(from.read(&mut [0])? == 0)?;
    send(to, &frame, end)?;
    to.shutdown(Shutdown::Write)
}

pub(super) fn run(observer: SocketAddrV4, client: SocketAddrV4) -> io::Result<()> {
    let left = TcpListener::bind(observer)?;
    let right = TcpListener::bind(client)?;
    println!("READY {} {}", left.local_addr()?, right.local_addr()?);
    io::stdout().flush()?;
    let until = Instant::now() + WAIT;
    let mut observer = take(left, until)?;
    println!("WAITING CLIENT");
    io::stdout().flush()?;
    let mut client = take(right, until)?;
    let end = Instant::now() + TIME;
    send(&mut observer, &PAIRED, end)?;
    send(&mut observer, &receive::<48>(&mut client, end)?, end)?;
    send(&mut client, &receive::<48>(&mut observer, end)?, end)?;
    finish(&mut client, &mut observer, end)?;
    finish(&mut observer, &mut client, end)?;
    println!("FORWARDED one probe");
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
            assert!(finish(&mut input, &mut output, Instant::now() + TIME).is_err());
            drop(output);
            assert_eq!(sink.read(&mut [0]).unwrap(), 0);
        }
    }
    #[test]
    fn pairing_has_a_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(take(l, Instant::now()).is_err());
    }
}
