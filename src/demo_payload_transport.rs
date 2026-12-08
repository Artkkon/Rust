//! One explicitly approved DHPF operation per loopback TCP connection.
//! The caller gets the PeerIds established by Noise before any DHPF I/O.
use futures::{future::poll_fn, Future};
use libp2p::{
    core::{
        muxing::{StreamMuxer, StreamMuxerBox, SubstreamBox},
        transport::{Boxed, DialOpts, ListenerId, PortUse, TransportEvent},
        upgrade, Endpoint, Transport,
    },
    identity::Keypair,
    multiaddr::Protocol,
    noise, tcp, yamux, Multiaddr, PeerId,
};
use multistream_select::{dialer_select_proto, listener_select_proto, Negotiated};
use std::{io, net::Ipv4Addr, pin::Pin, time::Duration};

pub(super) const PROTOCOL: &str = "/decentralhost/demo/dhpf/1.0.0";
const HANDSHAKE: Duration = Duration::from_secs(8);
pub(super) const EXCHANGE: Duration = Duration::from_secs(40);
type TcpNoiseYamux = Boxed<(PeerId, StreamMuxerBox)>;
type Stream = Negotiated<SubstreamBox>;

fn loopback(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(port))
}

fn transport(key: &Keypair) -> io::Result<TcpNoiseYamux> {
    let mut mux = yamux::Config::default();
    mux.set_max_num_streams(1);
    let noise = noise::Config::new(key).map_err(io::Error::other)?;
    Ok(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true).listen_backlog(1))
            .upgrade(upgrade::Version::V1)
            .authenticate(noise)
            .multiplex(mux)
            .timeout(HANDSHAKE)
            .boxed(),
    )
}

pub(super) async fn bounded<T>(
    limit: Duration,
    f: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(limit, f)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DHPF loopback exchange timed out"))?
}

pub(super) struct Listener {
    tcp: TcpNoiseYamux,
    local: PeerId,
    pub(super) port: u16,
}

impl Listener {
    pub(super) async fn bind(key: &Keypair, port: u16) -> io::Result<Self> {
        let mut tcp = transport(key)?;
        tcp.listen_on(ListenerId::next(), loopback(port))
            .map_err(io::Error::other)?;
        let addr = match poll_fn(|cx| Transport::poll(Pin::new(&mut tcp), cx)).await {
            TransportEvent::NewAddress { listen_addr, .. } => listen_addr,
            TransportEvent::ListenerError { error, .. } => return Err(error),
            _ => return Err(io::Error::other("DHPF listener did not bind")),
        };
        let Some(Protocol::Tcp(port)) = addr.iter().last() else {
            return Err(io::Error::other("DHPF listener has no TCP port"));
        };
        if addr != loopback(port) {
            return Err(io::Error::other("DHPF listener is not loopback"));
        }
        Ok(Self {
            tcp,
            local: key.public().to_peer_id(),
            port,
        })
    }

    // Consuming self and closing the listener BEFORE Noise bounds both pending
    // handshakes and established connections. A retry needs fresh local approval.
    pub(super) async fn accept(mut self, expected: PeerId) -> io::Result<Connection> {
        let incoming = match poll_fn(|cx| Transport::poll(Pin::new(&mut self.tcp), cx)).await {
            TransportEvent::Incoming { upgrade, .. } => upgrade,
            TransportEvent::ListenerError { error, .. } => return Err(error),
            _ => return Err(io::Error::other("DHPF listener closed")),
        };
        drop(self.tcp);
        Connection::pinned(self.local, incoming.await?, expected, Endpoint::Listener)
    }
}

pub(super) async fn dial(key: &Keypair, port: u16, expected: PeerId) -> io::Result<Connection> {
    let mut tcp = transport(key)?;
    let opts = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let connection = tcp
        .dial(loopback(port), opts)
        .map_err(io::Error::other)?
        .await?;
    Connection::pinned(
        key.public().to_peer_id(),
        connection,
        expected,
        Endpoint::Dialer,
    )
}

pub(super) struct Connection {
    local: PeerId,
    remote: PeerId,
    mux: StreamMuxerBox,
    role: Endpoint,
}

impl Connection {
    fn pinned(
        local: PeerId,
        (remote, mux): (PeerId, StreamMuxerBox),
        expected: PeerId,
        role: Endpoint,
    ) -> io::Result<Self> {
        if remote != expected || remote == local {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DHPF Noise peer differs from local pin",
            ));
        }
        Ok(Self {
            local,
            remote,
            mux,
            role,
        })
    }

    // The session owns the negotiated stream. Keep polling Yamux underneath
    // protocol negotiation, both half-closes and the session's asynchronous I/O.
    pub(super) async fn exchange<T, F>(
        mut self,
        session: impl FnOnce(Stream, PeerId, PeerId) -> F,
    ) -> io::Result<T>
    where
        F: Future<Output = io::Result<T>>,
    {
        let raw = poll_fn(|cx| match self.role {
            Endpoint::Listener => Pin::new(&mut self.mux).poll_inbound(cx),
            Endpoint::Dialer => Pin::new(&mut self.mux).poll_outbound(cx),
        })
        .await?;
        let operation = async {
            let (_, stream) = match self.role {
                Endpoint::Dialer => {
                    dialer_select_proto(raw, [PROTOCOL], multistream_select::Version::V1).await
                }
                Endpoint::Listener => listener_select_proto(raw, [PROTOCOL]).await,
            }
            .map_err(io::Error::other)?;
            session(stream, self.remote, self.local).await
        };
        let result = tokio::select! {
            biased;
            result = operation => result?,
            extra = poll_fn(|cx| Pin::new(&mut self.mux).poll_inbound(cx)) => {
                extra?;
                return Err(io::Error::other("DHPF allows one stream per connection"));
            }
        };
        if self.role == Endpoint::Listener {
            // A Yamux stream close queues FIN. Closing the entire connection
            // here can discard the response at the dialer. Drive the mux until
            // the dialer, which requires the full response AND EOF, disconnects.
            // After publication the listener cannot attest to receipt.
            if poll_fn(|cx| Pin::new(&mut self.mux).poll_inbound(cx))
                .await
                .is_ok()
            {
                return Err(io::Error::other("unexpected second DHPF stream"));
            }
        } else {
            poll_fn(|cx| Pin::new(&mut self.mux).poll_close(cx)).await?;
        }
        Ok(result)
    }
}

pub(super) async fn transfer<F>(
    key: &Keypair,
    port: u16,
    scope: crate::demo_payload_auth::Scope,
    input: Option<&[u8]>,
    sign: F,
) -> io::Result<Option<Vec<u8>>>
where
    F: FnOnce(&crate::demo_payload_auth::Scope) -> Result<[u8; 64], &'static str>,
{
    bounded(EXCHANGE, async {
        dial(key, port, scope.host)
            .await?
            .exchange(|mut stream, remote, local| async move {
                crate::demo_payload_session::client(
                    &mut stream,
                    scope,
                    &remote,
                    &local,
                    input,
                    sign,
                )
                .await
            })
            .await
    })
    .await
}

/// Both operators supply these public fields locally, before connecting.
pub(super) struct Approval {
    pub(super) operation: crate::demo_payload_auth::Operation,
    pub(super) workload: [u8; 32],
    pub(super) epoch: u32,
    pub(super) hash: [u8; 32],
    pub(super) len: u32,
}

impl Approval {
    pub(super) fn parse(
        args: &mut impl Iterator<Item = std::ffi::OsString>,
    ) -> Result<Self, &'static str> {
        use crate::demo_payload_auth::Operation;
        let mut next = || {
            args.next()
                .and_then(|v| v.into_string().ok())
                .ok_or("missing DHPF approval argument")
        };
        let operation = match next()?.as_str() {
            "store" => Operation::Store,
            "fetch" => Operation::Fetch,
            _ => return Err("DHPF operation must be store or fetch"),
        };
        let approval = Self {
            operation,
            workload: hex_field(&next()?)?,
            epoch: next()?.parse().map_err(|_| "invalid DHPF epoch")?,
            hash: hex_field(&next()?)?,
            len: next()?.parse().map_err(|_| "invalid DHPF record length")?,
        };
        crate::demo_payload_auth::validate_record_scope(
            &approval.workload,
            approval.epoch,
            &approval.hash,
            approval.len,
        )?;
        Ok(approval)
    }

    pub(super) fn scope(self, client: PeerId, host: PeerId) -> crate::demo_payload_auth::Scope {
        crate::demo_payload_auth::Scope {
            operation: self.operation,
            workload_id: self.workload,
            key_epoch: self.epoch,
            record_hash: self.hash,
            record_len: self.len,
            client,
            host,
            challenge: [0; 32],
        }
    }
}

pub(super) fn hex_field<const N: usize>(value: &str) -> Result<[u8; N], &'static str> {
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| "invalid DHPF hexadecimal field")?;
    Ok(bytes)
}
