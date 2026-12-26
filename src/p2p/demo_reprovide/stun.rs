//! Opt-in WAN candidate reservation. STUN never authorizes a peer.
use super::Error;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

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
        if port < 1024
            || ip.octets()[0] == 0
            || ip.octets()[0] >= 224
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_private()
        {
            return None;
        }
        result = Some(SocketAddrV4::new(ip, port));
    }
    result
}

async fn probe(socket: &UdpSocket) -> Result<SocketAddrV4, Error> {
    let id: [u8; 12] = rand::random();
    let mut req = [0u8; 20];
    req[1] = 1;
    req[4..8].copy_from_slice(&COOKIE);
    req[8..].copy_from_slice(&id);
    let mut buf = [0; 2048];
    for ms in [500, 1000, 2000] {
        socket.send(&req).await?;
        let read = async {
            loop {
                let n = socket.recv(&mut buf).await?;
                if let Some(addr) = mapped(&buf[..n], &id) {
                    return Ok(addr);
                }
            }
        };
        if let Ok(result) = timeout(Duration::from_millis(ms), read).await {
            return result;
        }
    }
    Err("STUN response timeout".into())
}

pub(super) async fn candidate(
    bind: Ipv4Addr,
) -> Result<(UdpSocket, SocketAddrV4, SocketAddrV4), Error> {
    candidate_on_port(bind, 0).await
}

pub(super) async fn candidate_on_port(
    bind: Ipv4Addr,
    port: u16,
) -> Result<(UdpSocket, SocketAddrV4, SocketAddrV4), Error> {
    let service = timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host(("stun.cloudflare.com", 3478)),
    )
    .await??
    .find(|a| a.is_ipv4())
    .ok_or("no STUN IPv4")?;
    let socket = UdpSocket::bind((bind, port)).await?;
    // Connected UDP filters replies from other sources and selects the OS route.
    socket.connect(service).await?;
    let std::net::SocketAddr::V4(local) = socket.local_addr()? else {
        return Err("IPv4 required".into());
    };
    if !local.ip().is_private() || local.port() < 1024 {
        return Err("private local IPv4 required".into());
    }
    let first = probe(&socket).await?;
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
    let usage = "demo-quic-candidate auto|<private-IPv4>";
    let [arg] = args.as_slice() else {
        return Err(usage.into());
    };
    let bind = match arg.to_str().ok_or(usage)? {
        "auto" => Ipv4Addr::UNSPECIFIED,
        ip => ip
            .parse::<Ipv4Addr>()
            .ok()
            .filter(Ipv4Addr::is_private)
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
    fn response(id: &[u8]) -> Vec<u8> {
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
    #[tokio::test]
    async fn ignores_stale_transaction_and_keeps_source_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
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
