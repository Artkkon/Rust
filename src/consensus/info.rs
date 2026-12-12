//! One pinned Info or InitChain batch from a trusted local CometBFT client.
use super::{
    machine::checkpoint::Store,
    transport::{invalid, read_frame, respond_frame, respond_raw, Kind},
};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

struct RequestStream {
    socket: TcpStream,
    deadline: Instant,
}

impl RequestStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for RequestStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(buf)
    }
}

pub(super) enum Endpoint<'a> {
    Info,
    InitChain {
        chain: &'a [u8],
        keys: [[u8; 32]; 5],
    },
}

pub(super) fn serve(store: &Store<'_>, endpoint: Endpoint<'_>) -> io::Result<()> {
    let head = store.verified_head()?;
    let name = match &endpoint {
        Endpoint::Info => "ABCI_INFO",
        Endpoint::InitChain { .. } if head.height == 0 => "ABCI_INIT",
        _ => return Err(invalid()),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    {
        let mut out = io::stdout().lock();
        writeln!(out, "{name} {}", listener.local_addr()?)?;
        out.flush()?;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let (socket, peer) = loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    if !peer.ip().is_loopback() {
        return Err(invalid());
    }
    socket.set_nonblocking(false)?;
    let mut input = RequestStream { socket, deadline };
    // Parse the entire batch before replying. No prefix escapes on failure.
    let raw = read_frame(&mut input)?;
    let mut reply = Vec::new();
    let mut flush = Vec::new();
    if respond_frame(&mut input, &mut flush, || Err(invalid()))? != Kind::Flush {
        return Err(invalid());
    }
    match endpoint {
        Endpoint::Info => {
            if respond_raw(&raw, &mut reply, || Ok((head.height, head.app_hash)))? != Kind::Info {
                return Err(invalid());
            }
        }
        Endpoint::InitChain { chain, mut keys } => {
            reply = super::init_chain::answer(&raw, head.app_hash, |received, members| {
                let mut actual = members.map(|(key, _)| key);
                actual.sort_unstable();
                keys.sort_unstable();
                if received != chain || actual != keys {
                    return Err(invalid());
                }
                Ok(())
            })?;
        }
    }
    if store.verified_head()? != head {
        return Err(invalid());
    }
    reply.extend(flush);
    input.socket.set_write_timeout(Some(input.remaining()?))?;
    input.socket.write_all(&reply)?;
    // Give the Go socket client time to consume Flush before the server closes.
    input
        .socket
        .set_read_timeout(Some(input.remaining()?.min(Duration::from_secs(1))))?;
    match input.socket.read(&mut [0u8; 1]) {
        Ok(0) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
        _ => Err(invalid()),
    }
}
