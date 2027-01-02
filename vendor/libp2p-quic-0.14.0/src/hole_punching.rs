use std::{convert::Infallible, net::SocketAddr, time::Duration};

use futures::future::Either;
use rand::{RngExt, distr};

use crate::{Error, provider::Provider};

#[cfg(windows)]
pub(crate) type PunchSocket = std::sync::Arc<dyn quinn::AsyncUdpSocket>;
#[cfg(not(windows))]
pub(crate) type PunchSocket = std::net::UdpSocket;

pub(crate) async fn hole_puncher<P: Provider>(
    socket: PunchSocket,
    remote_addr: SocketAddr,
    timeout_duration: Duration,
) -> Error {
    let punch_holes_future = punch_holes::<P>(socket, remote_addr);
    futures::pin_mut!(punch_holes_future);
    match futures::future::select(P::sleep(timeout_duration), punch_holes_future).await {
        Either::Left(_) => Error::HandshakeTimedOut,
        Either::Right((Err(hole_punch_err), _)) => hole_punch_err,
        Either::Right((Ok(never), _)) => match never {},
    }
}

async fn punch_holes<P: Provider>(
    socket: PunchSocket,
    remote_addr: SocketAddr,
) -> Result<Infallible, Error> {
    #[cfg(windows)]
    let mut writable = socket.clone().create_io_poller();
    loop {
        let contents: Vec<u8> = rand::rng()
            .sample_iter(distr::StandardUniform)
            .take(64)
            .collect();

        tracing::trace!("Sending random UDP packet to {remote_addr}");

        #[cfg(not(windows))]
        P::send_to(&socket, &contents, remote_addr).await?;
        #[cfg(windows)]
        {
            let packet = quinn::udp::Transmit {
                destination: remote_addr,
                ecn: None,
                contents: &contents,
                segment_size: None,
                src_ip: None,
            };
            loop {
                match socket.try_send(&packet) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::future::poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }

        let sleep_duration = Duration::from_millis(rand::random_range(10..=200));
        P::sleep(sleep_duration).await;
    }
}
