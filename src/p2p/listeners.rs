//! Check the two IPv4 bindings before choosing or creating a node identity.
//! These sockets never listen. The later libp2p binds remain authoritative.
use super::StartupError;
use crate::node_startup::{TCP_UNAVAILABLE, WS_UNAVAILABLE};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddrV4};

fn bind(port: u16) -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    // A normal Windows wildcard bind can succeed even if a different
    // service already listens on this port at a specific local address.
    #[cfg(windows)]
    socket.set_exclusive_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(socket)
}

pub(crate) fn check_ports(tcp: u16, ws: u16) -> Result<(), StartupError> {
    let _tcp = bind(tcp).map_err(|error| StartupError {
        code: TCP_UNAVAILABLE,
        detail: format!("P2P TCP port {tcp} unavailable: {error}"),
    })?;
    let _ws = bind(ws).map_err(|error| StartupError {
        code: WS_UNAVAILABLE,
        detail: format!("WebSocket TCP port {ws} unavailable: {error}"),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn address_specific_conflicts_are_detected_and_probe_sockets_released() {
        for _ in 0..64 {
            let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let n = busy.local_addr().unwrap().port();
            if !(2000..=64535).contains(&n) || bind(n - 1000).is_err() {
                continue;
            }
            assert_eq!(check_ports(n, n + 1000).unwrap_err().code, TCP_UNAVAILABLE);
            assert_eq!(check_ports(n - 1000, n).unwrap_err().code, WS_UNAVAILABLE);
            drop(busy);
            check_ports(n - 1000, n).unwrap();
            return;
        }
        panic!("no available local port pair");
    }
}
