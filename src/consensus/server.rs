// Finite loopback-only ABCI harness. No authentication or live tenant data.
use super::transport::{invalid, read_bounded, LIMIT};
use super::{Labels, Phase, Pins, Session};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FRAMES: usize = 256;

#[derive(Copy, Clone, PartialEq, Eq)]
enum Role {
    Query,
    Mempool,
    Consensus,
}

struct Shared<'a> {
    app: Session<'a>,
    consensus: Option<usize>,
    observer: bool,
    catchup: bool,
    saw_info: bool,
}

pub struct Server<'a> {
    listener: TcpListener,
    shared: Mutex<Shared<'a>>,
    entries: Vec<(Pins<'a>, Labels)>,
}

impl<'a> Server<'a> {
    /// Resume only a committed, independently pinned checkpoint. Never
    /// derive the expected head from the file or fall back to creation.
    #[cfg(test)]
    pub fn resume(
        root: &std::path::Path,
        validators: &[[u8; 32]; 5],
        entries: Vec<(Pins<'a>, Labels)>,
        expected: super::Head,
    ) -> io::Result<Self> {
        if expected.height == 0 {
            return Err(invalid());
        }
        let store = super::Store::reopen(root, validators, &entries, expected)?;
        Self::bind(Session::new(store), entries)
    }

    pub fn bind(app: Session<'a>, entries: Vec<(Pins<'a>, Labels)>) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            shared: Mutex::new(Shared {
                app,
                consensus: None,
                observer: false,
                catchup: false,
                saw_info: false,
            }),
            entries,
        })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept a fixed number of connections, then close the listener.
    /// Each worker reads its entire bounded frame before locking the session.
    #[cfg(test)]
    pub fn serve(self, count: usize) -> io::Result<()> {
        self.serve_with_timeout(count, TIMEOUT, None).map(drop)
    }

    /// A supervised genesis handshake has no path to block execution.
    pub fn serve_observer(mut self, stop: &AtomicBool) -> io::Result<()> {
        let state = self.shared.get_mut().map_err(|_| invalid())?;
        if state.app.durable.height != 0 || !matches!(state.app.phase, Phase::NeedInit) {
            return Err(invalid());
        }
        state.observer = true;
        self.serve_with_timeout(4, TIMEOUT, Some(stop)).map(drop)
    }

    /// The five-engine lab has idle channels during initial block sync.
    pub fn serve_network(self) -> io::Result<()> {
        self.serve_with_timeout(4, Duration::from_secs(35), None)
            .map(drop)
    }

    pub fn serve_validator_lab(self, stop: &AtomicBool) -> io::Result<super::Head> {
        if self.shared.lock().map_err(|_| invalid())?.app.lab.is_none() {
            return Err(invalid());
        }
        self.serve_with_timeout(4, Duration::from_secs(35), Some(stop))
    }

    /// A returning validator gets no proposal plan. Only the exact pinned
    /// successor can be committed from the engine's received block.
    pub fn serve_catchup(mut self, stop: &AtomicBool) -> io::Result<super::Head> {
        let state = self.shared.get_mut().map_err(|_| invalid())?;
        if state.app.durable.height != 1 || state.app.expected.is_none() || state.app.lab.is_some()
        {
            return Err(invalid());
        }
        state.catchup = true;
        self.serve_with_timeout(4, Duration::from_secs(35), Some(stop))
    }

    fn serve_with_timeout(
        self,
        count: usize,
        io_timeout: Duration,
        stop: Option<&AtomicBool>,
    ) -> io::Result<super::Head> {
        if !(1..=4).contains(&count) {
            return Err(invalid());
        }
        let Self {
            listener,
            shared,
            entries,
        } = self;
        thread::scope(|scope| {
            let mut workers = Vec::new();
            let deadline = Instant::now() + TIMEOUT;
            for id in 0..count {
                let (stream, peer) = loop {
                    if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    match listener.accept() {
                        Ok(pair) => break pair,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return Err(io::ErrorKind::TimedOut.into());
                            }
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) => return Err(e),
                    }
                };
                if !peer.ip().is_loopback() {
                    return Err(invalid());
                }
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(io_timeout))?;
                stream.set_write_timeout(Some(io_timeout))?;
                let state = &shared;
                let pins = &entries;
                workers.push(scope.spawn(move || connection(stream, id, state, pins)));
            }
            drop(listener);
            for worker in workers {
                worker
                    .join()
                    .map_err(|_| io::Error::other("ABCI worker failed"))??;
            }
            let state = shared.lock().map_err(|_| invalid())?;
            if (state.observer || state.catchup)
                && (!state.saw_info
                    || !matches!(state.app.phase, Phase::Ready)
                    || state.app.store.verified_head()? != state.app.durable)
            {
                return Err(invalid());
            }
            if let Some(expected) = state.app.expected {
                if !matches!(state.app.phase, Phase::Ready)
                    || state.app.store.verified_head()? != expected
                {
                    return Err(invalid());
                }
            }
            if let Some(lab) = &state.app.lab {
                if !state.saw_info
                    || state.app.durable.height != lab.target()
                    || !matches!(state.app.phase, Phase::Ready)
                    || state.app.store.verified_head()? != state.app.durable
                {
                    return Err(invalid());
                }
            }
            Ok(state.app.durable)
        })
    }
}

fn connection(
    mut stream: TcpStream,
    id: usize,
    shared: &Mutex<Shared<'_>>,
    entries: &[(Pins<'_>, Labels)],
) -> io::Result<()> {
    let mut role = None;
    let result = (|| {
        for _ in 0..MAX_FRAMES {
            if stream.peek(&mut [0u8; 1])? == 0 {
                return Ok(());
            }
            let raw = read_bounded(&mut stream, 65536)?;
            let response = dispatch(&raw, &mut role, id, shared, entries)?;
            stream.write_all(&response)?;
        }
        Err(invalid())
    })();
    // Never hand a pending block to a different connection. A failed
    // consensus write may already have published a checkpoint.
    let mut state = shared.lock().map_err(|_| invalid())?;
    if (state.observer || state.catchup || state.app.lab.is_some())
        && result.as_ref().is_err_and(|e: &io::Error| {
            matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            )
        })
    {
        // Stopping the observer can reset its sockets on Windows. The
        // final state and the engine handshake are checked separately.
        return Ok(());
    }
    if state.consensus == Some(id)
        && (result.is_err() || matches!(state.app.phase, Phase::Pending { .. }))
    {
        state.app.phase = Phase::Halted;
        return Err(invalid());
    }
    result
}

fn dispatch(
    raw: &[u8],
    role: &mut Option<Role>,
    id: usize,
    shared: &Mutex<Shared<'_>>,
    entries: &[(Pins<'_>, Labels)],
) -> io::Result<Vec<u8>> {
    // Only canonical length-delimited oneof tags. The selected handler
    // still checks the entire envelope and rejects mixed or duplicate calls.
    let (tag, required) = match raw {
        [10, ..] => (1, None),
        [18, ..] => (2, None),
        [26, ..] => (3, Some(Role::Query)),
        [42, ..] => (5, Some(Role::Consensus)),
        [66, ..] => (8, Some(Role::Mempool)),
        [90, ..] => (11, Some(Role::Consensus)),
        [130, 1, ..] => (16, Some(Role::Consensus)),
        [138, 1, ..] => (17, Some(Role::Consensus)),
        [162, 1, ..] => (20, Some(Role::Consensus)),
        _ => return Err(invalid()),
    };
    if raw.len() > LIMIT && !matches!(tag, 16 | 17 | 20) {
        return Err(invalid());
    }
    if let Some(expected) = required {
        if role.is_some_and(|r| r != expected) {
            return Err(invalid());
        }
        *role = Some(expected);
    }
    let mut frame = Vec::with_capacity(raw.len() + 3);
    prost::encode_length_delimiter(raw.len(), &mut frame).map_err(|_| invalid())?;
    frame.extend_from_slice(raw);
    let mut input = frame.as_slice();
    let mut out = Vec::new();
    let mut state = shared.lock().map_err(|_| invalid())?;
    if state.observer && (!matches!(tag, 1..=3 | 5) || (tag == 5 && !state.saw_info)) {
        return Err(invalid());
    }
    if matches!(state.app.phase, Phase::Halted) {
        return Err(invalid());
    }
    if required == Some(Role::Consensus) && *state.consensus.get_or_insert(id) != id {
        return Err(invalid());
    }
    let verify_disk = state.observer || state.app.lab.is_some() || state.app.expected.is_some();
    let app = &mut state.app;
    // A prepared block is private. Until Commit the prior image must remain on disk.
    if verify_disk {
        let intact = match &app.phase {
            Phase::Pending { prior, .. } => {
                super::read(&app.store.root, prior.len()).is_ok_and(|data| data == *prior)
            }
            _ => app
                .store
                .verified_head()
                .is_ok_and(|head| head == app.durable),
        };
        if !intact {
            app.phase = Phase::Halted;
            return Err(invalid());
        }
    }
    match tag {
        1..=3 => app.respond_read_only(&mut input, &mut out)?,
        5 => app.respond_init_chain(&mut input, &mut out, entries)?,
        8 => app.respond_mempool(&mut input, &mut out)?,
        16 | 17 => app.respond_proposal(&mut input, &mut out)?,
        11 | 20 => app.respond_execution(&mut input, &mut out)?,
        _ => return Err(invalid()),
    }
    if tag == 3 {
        state.saw_info = true;
    }
    Ok(out)
}
