//! Opt-in WAN candidate reservation. STUN never authorizes a peer.
use super::Error;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

#[cfg(feature = "demo-quic-fixture")]
pub(crate) mod rebind;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

// RFC 6598 may be assigned to the local interface by a carrier or VPN.
// It is neither a private LAN grant nor a reachable WAN endpoint.
fn shared(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
}

pub(super) fn wan_bind(ip: Ipv4Addr) -> bool {
    ip.is_private() || shared(ip)
}

pub(super) fn wan_target(ip: Ipv4Addr) -> bool {
    (1..224).contains(&ip.octets()[0]) && !ip.is_loopback() && !ip.is_link_local() && !wan_bind(ip)
}

fn mapped(packet: &[u8], id: &[u8; 12]) -> Option<SocketAddrV4> {
    let n = packet.len();
    if !(20..=1500).contains(&n)
        || packet[..2] != [1, 1]
        || packet[2..4] != ((n - 20) as u16).to_be_bytes()
        || packet[4..8] != COOKIE
        || packet[8..20] != *id
    {
        return None;
    }
    let mut attrs = &packet[20..];
    let mut result = None;
    while !attrs.is_empty() {
        let header = attrs.get(..4)?;
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let value = attrs.get(4..4 + len)?;
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
        if header[..2] != [0, 32] {
            continue;
        }
        if result.is_some() || len != 8 || value[1] != 1 {
            return None;
        }
        let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
        let ip = Ipv4Addr::from(
            u32::from_be_bytes(value[4..].try_into().ok()?) ^ u32::from_be_bytes(COOKIE),
        );
        if port < 1024 || !wan_target(ip) {
            return None;
        }
        result = Some(SocketAddrV4::new(ip, port));
    }
    result
}

enum Service {
    Connected,
    // Only the standalone fixture reopens a port without UDP connect().
    #[cfg(feature = "demo-quic-fixture")]
    Rebound(std::net::SocketAddr),
}

// Retransmissions share a transaction ID. Only a complete timeout (no
// usable response) can trigger a new transaction on the connected socket.
async fn transaction(socket: &UdpSocket, service: Service) -> Result<Option<SocketAddrV4>, Error> {
    let id: [u8; 12] = rand::random();
    let mut req = [0u8; 20];
    req[1] = 1;
    req[4..8].copy_from_slice(&COOKIE);
    req[8..].copy_from_slice(&id);
    let mut buf = [0; 2048];
    for ms in [500, 1000, 2000] {
        match service {
            Service::Connected => socket.send(&req).await?,
            #[cfg(feature = "demo-quic-fixture")]
            Service::Rebound(peer) => socket.send_to(&req, peer).await?,
        };
        let read = async {
            loop {
                let n = match service {
                    Service::Connected => socket.recv(&mut buf).await?,
                    #[cfg(feature = "demo-quic-fixture")]
                    Service::Rebound(peer) => {
                        let (n, from) = socket.recv_from(&mut buf).await?;
                        if from != peer {
                            continue;
                        }
                        n
                    }
                };
                if let Some(addr) = mapped(&buf[..n], &id) {
                    return Ok(Some(addr));
                }
            }
        };
        if let Ok(result) = timeout(Duration::from_millis(ms), read).await {
            return result;
        }
    }
    Ok(None)
}

async fn probe(socket: &UdpSocket) -> Result<SocketAddrV4, Error> {
    transaction(socket, Service::Connected)
        .await?
        .ok_or_else(|| "STUN response timeout".into())
}

// Before publication, allow one more 3.5 s window for transient loss.
// Keep the original route, service and local port. An old response cannot
// establish the new mapping. Refresh and handoff still get one window.
async fn initial_mapping(socket: &UdpSocket) -> Result<SocketAddrV4, Error> {
    match transaction(socket, Service::Connected).await? {
        Some(addr) => Ok(addr),
        None => probe(socket).await,
    }
}

pub(super) async fn candidate(
    bind: Ipv4Addr,
) -> Result<(UdpSocket, SocketAddrV4, SocketAddrV4), Error> {
    candidate_from_socket(UdpSocket::bind((bind, 0)).await?).await
}

pub(super) async fn candidate_from_socket(
    socket: UdpSocket,
) -> Result<(UdpSocket, SocketAddrV4, SocketAddrV4), Error> {
    let service = timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host(("stun.cloudflare.com", 3478)),
    )
    .await??
    .find(|a| a.is_ipv4())
    .ok_or("no STUN IPv4")?;
    // Connected UDP filters replies from other sources and selects the OS route.
    socket.connect(service).await?;
    let std::net::SocketAddr::V4(local) = socket.local_addr()? else {
        return Err("IPv4 required".into());
    };
    if !wan_bind(*local.ip()) || local.port() < 1024 {
        return Err("private or shared local IPv4 required".into());
    }
    let first = initial_mapping(&socket).await?;
    Ok((socket, local, first))
}

async fn reserve(bind: Ipv4Addr) -> Result<(), Error> {
    let (socket, local, first) = candidate(bind).await?;
    println!(
        "CANDIDATE {} {} {} {}",
        local.ip(),
        local.port(),
        first.ip(),
        first.port()
    );
    std::io::stdout().flush()?;
    // A detached reader cannot keep the CLI alive past the reservation limit.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut b = [0];
        let _ = tx.send(std::io::stdin().read_exact(&mut b).is_ok() && b == [b'R']);
    });
    hold(&socket, first, async {
        if !rx.await? {
            return Err("candidate cancelled".into());
        }
        Ok(())
    })
    .await
}

// Refresh the mapping until the trusted coordinator releases it. Always
// verify again at handoff, even if the approval arrived immediately.
pub(super) async fn hold<T>(
    socket: &UdpSocket,
    first: SocketAddrV4,
    until: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::pin!(until);
    loop {
        let ready = tokio::select! {
            result = &mut until => Some(result?),
            _ = tokio::time::sleep(Duration::from_secs(10)) => None,
        };
        if probe(socket).await? != first {
            return Err("STUN mapping changed".into());
        }
        if let Some(value) = ready {
            return Ok(value);
        }
    }
}

pub(crate) fn run(args: Vec<std::ffi::OsString>) -> Result<(), Error> {
    let usage = "demo-quic-candidate auto|<private-or-shared-IPv4>";
    let [arg] = args.as_slice() else {
        return Err(usage.into());
    };
    let bind = match arg.to_str().ok_or(usage)? {
        "auto" => Ipv4Addr::UNSPECIFIED,
        ip => ip
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| wan_bind(*ip))
            .ok_or(usage)?,
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(95), reserve(bind))
                .await
                .map_err(|_| "candidate expired")?
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn response(id: &[u8]) -> Vec<u8> {
        let mut msg = vec![1, 1, 0, 20];
        msg.extend(COOKIE);
        msg.extend(id);
        msg.extend([
            128,
            34,
            0,
            1,
            65,
            0,
            0,
            0,
            0,
            32,
            0,
            8,
            0,
            1,
            0x31,
            0x12,
            192 ^ 33,
            0 ^ 18,
            2 ^ 164,
            1 ^ 66,
        ]);
        msg
    }
    #[test]
    fn padded_attributes_and_strict_framing() {
        let id = [7; 12];
        let mut p = response(&id);
        assert_eq!(mapped(&p, &id), Some("192.0.2.1:4096".parse().unwrap()));
        assert!(mapped(&p, &[6; 12]).is_none());
        for len in 0..p.len() {
            assert!(mapped(&p[..len], &id).is_none());
        }
        for i in [0, 2, 4, 22, 30, 33] {
            p[i] ^= 1;
            assert!(mapped(&p, &id).is_none());
            p[i] ^= 1;
        }
        p.extend_from_within(28..);
        p[3] = 32;
        assert!(mapped(&p, &id).is_none());
        p.truncate(44);
        p[3] = 24;
        assert!(mapped(&p, &id).is_none());
    }
    #[test]
    fn shared_range_is_local_only_including_both_boundaries() {
        let id = [1; 12];
        for (addr, local) in [
            ("100.63.255.255", false),
            ("100.64.0.0", true),
            ("100.100.10.2", true),
            ("100.127.255.255", true),
            ("100.128.0.0", false),
            ("192.168.10.1", true),
        ] {
            let ip = addr.parse::<Ipv4Addr>().unwrap();
            assert_eq!(wan_bind(ip), local);
            let mut packet = response(&id);
            packet[36..]
                .copy_from_slice(&(u32::from(ip) ^ u32::from_be_bytes(COOKIE)).to_be_bytes());
            assert_eq!(mapped(&packet, &id).is_some(), !local);
        }
        for addr in ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.1.2.3"] {
            let ip = addr.parse().unwrap();
            assert!(!wan_bind(ip) && !wan_target(ip));
        }
    }

    async fn local_pair() -> (UdpSocket, UdpSocket) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn initial_loss_retries_in_place_but_handoff_rejects_changed_mapping() {
        let (client, server) = local_pair().await;
        let expected = client.local_addr().unwrap();
        let fake = async {
            let mut first = [0; 20];
            for i in 0..3 {
                let mut req = [0; 20];
                assert_eq!(server.recv_from(&mut req).await.unwrap(), (20, expected));
                if i == 0 {
                    first = req;
                }
                assert_eq!(req, first);
            }
            let mut retry = [0; 20];
            assert_eq!(server.recv_from(&mut retry).await.unwrap(), (20, expected));
            assert_ne!(retry[8..], first[8..]);
            server
                .send_to(&response(&first[8..]), expected)
                .await
                .unwrap();
            let mut fresh = response(&retry[8..]);
            fresh[35] ^= 1;
            server.send_to(&fresh, expected).await.unwrap();

            let mut check = [0; 20];
            assert_eq!(server.recv_from(&mut check).await.unwrap(), (20, expected));
            assert_ne!(check[8..], retry[8..]);
            server
                .send_to(&response(&check[8..]), expected)
                .await
                .unwrap();
        };
        let request = async {
            let addr = initial_mapping(&client).await.unwrap();
            assert_eq!(addr.port(), 4097);
            let err = hold(&client, addr, async { Ok(()) }).await.unwrap_err();
            assert_eq!(err.to_string(), "STUN mapping changed");
        };
        timeout(Duration::from_secs(12), async {
            tokio::join!(fake, request)
        })
        .await
        .expect("bounded initial mapping");
    }

    #[tokio::test]
    async fn silent_service_gets_two_transactions_only_before_publication() {
        let (client, server) = local_pair().await;
        let err = timeout(Duration::from_secs(12), initial_mapping(&client))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.to_string(), "STUN response timeout");
        let mut ids = Vec::new();
        let mut req = [0; 20];
        for _ in 0..6 {
            let (n, _) = timeout(Duration::from_secs(1), server.recv_from(&mut req))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 20);
            ids.push(req[8..].to_vec());
        }
        assert!(server.try_recv_from(&mut req).is_err());
        assert_ne!(ids[0], ids[3]);
        assert!(ids
            .chunks(3)
            .all(|group| group.iter().all(|id| id == &group[0])));
    }

    #[tokio::test]
    async fn ignores_stale_transaction_and_keeps_source_port() {
        let (client, server) = local_pair().await;
        let expected = client.local_addr().unwrap();
        let fake = tokio::spawn(async move {
            let mut last = [0; 12];
            for _ in 0..2 {
                let mut req = [0; 20];
                let (n, peer) = server.recv_from(&mut req).await.unwrap();
                assert_eq!((n, peer), (20, expected));
                assert_eq!(req[..8], [0, 1, 0, 0, 33, 18, 164, 66]);
                assert_ne!(last, req[8..]);
                server.send_to(&response(&last), peer).await.unwrap();
                last.copy_from_slice(&req[8..]);
                server.send_to(&response(&last), peer).await.unwrap();
            }
        });
        for _ in 0..2 {
            assert_eq!(probe(&client).await.unwrap().port(), 4096);
        }
        fake.await.unwrap();
    }
}
