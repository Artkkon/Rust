//! Count successful TCP reads/writes below Noise, across both relay sockets.
//! No payload retention, IP headers, retransmissions, or VPN overhead.
use futures::{
    io::{AsyncRead, AsyncWrite},
    ready,
};
use libp2p::tcp::tokio::TcpStream;
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
};

#[derive(Default)]
pub(super) struct Traffic {
    rx: AtomicU64,
    tx: AtomicU64,
}

impl Traffic {
    pub fn totals(&self) -> (u64, u64) {
        (self.rx.load(Relaxed), self.tx.load(Relaxed))
    }

    pub fn track(self: &Arc<Self>, stream: TcpStream) -> Counted {
        Counted {
            inner: stream,
            totals: Arc::clone(self),
        }
    }
}

pub(super) struct Counted {
    inner: TcpStream,
    totals: Arc<Traffic>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.totals.rx.fetch_add(n as u64, Relaxed);
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.totals.tx.fetch_add(n as u64, Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}
