include!("../../src/consensus/transport.rs");

use std::{
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn respond(
    input: &mut impl Read,
    output: &mut impl Write,
    info: impl FnOnce() -> io::Result<(u64, [u8; 32])>,
) -> io::Result<()> {
    respond_frame(input, output, info).map(drop)
}

pub(crate) fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect_timeout(&listener.local_addr()?, TIMEOUT)?;
    let (peer, addr) = listener.accept()?;
    drop(listener);
    if addr != client.local_addr()? {
        return Err(invalid());
    }
    for socket in [&client, &peer] {
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
    }
    Ok((client, peer))
}
