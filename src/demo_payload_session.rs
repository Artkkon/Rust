//! Experimental one-operation duplex session, not a network listener.
//! The caller supplies independent local approval and actual transport
//! identities. Never reuse a stream after any error, and retain an external
//! concurrency permit until the session (including filesystem I/O) ends.
use crate::demo_payload_auth::{Operation, Scope};
use crate::demo_payload_wire::{read_frame, write_frame, Expected, Kind};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use std::io;
use std::time::Duration;

pub(super) const SESSION_LIMIT: Duration = Duration::from_secs(30);

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn begin(operation: Operation) -> Kind {
    match operation {
        Operation::Store => Kind::BeginStore,
        Operation::Fetch => Kind::BeginFetch,
    }
}

pub(super) async fn expect_eof<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<()> {
    let mut extra = [0; 1];
    if stream.read(&mut extra).await? != 0 {
        return Err(invalid("unexpected trailing demo session data"));
    }
    Ok(())
}

/// Probe the return path after reading the exact request and EOF. The pinned
/// Yamux can report a reset as EOF, then fail poll_write. An empty write
/// checks that state without adding application bytes. write_all(&[]) skips
/// poll_write entirely. This probe cannot guarantee delivery of a later reply.
pub(super) async fn check_write_half<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    match stream.write(&[]).await? {
        0 => Ok(()),
        _ => Err(invalid("unexpected byte count for empty write")),
    }
}

/// One client operation. The local scope must be independently approved
/// before connecting. The signing callback belongs to the owner boundary,
/// not the node daemon. It must not block on user input in the session.
/// Returns fetched ciphertext, or None after an exact store acknowledgement.
/// A store acknowledgement is not proof of durable retention by a malicious host.
pub(super) async fn client<S, F>(
    stream: &mut S,
    approved: Scope,
    actual_host: &PeerId,
    local_client: &PeerId,
    store_bytes: Option<&[u8]>,
    sign: F,
) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&Scope) -> Result<[u8; 64], &'static str>,
{
    tokio::time::timeout(SESSION_LIMIT, async {
        if actual_host != &approved.host
            || local_client != &approved.client
            || approved.challenge != [0; 32]
        {
            return Err(invalid("demo client peer or local approval mismatch"));
        }
        // Validate the locally approved context before any I/O. Use a
        // nonzero placeholder only for local structural validation.
        let mut valid = approved.clone();
        valid.challenge = [1; 32];
        valid.transcript().map_err(invalid)?;
        match (approved.operation, store_bytes) {
            (Operation::Store, Some(bytes)) => approved.check_payload(bytes).map_err(invalid)?,
            (Operation::Fetch, None) => (),
            _ => return Err(invalid("demo client operation and input mismatch")),
        }
        write_frame(stream, begin(approved.operation), &[]).await?;
        let (_, encoded) = read_frame(stream, Expected::Control(&[Kind::Challenge])).await?;
        let challenge = Scope::parse_transcript(&encoded).map_err(invalid)?;
        let mut expected = approved.clone();
        expected.challenge = challenge.challenge;
        if challenge != expected {
            return Err(invalid("demo challenge differs from local approval"));
        }
        let signature = sign(&challenge).map_err(invalid)?;
        write_frame(stream, Kind::Proof, &signature).await?;
        match store_bytes {
            Some(bytes) => {
                read_frame(stream, Expected::Control(&[Kind::Ready])).await?;
                write_frame(stream, Kind::Payload, bytes).await?;
                // This protocol requires transport write-half-close, not
                // destruction of the entire bidirectional stream.
                stream.close().await?;
                read_frame(stream, Expected::Control(&[Kind::Stored])).await?;
                expect_eof(stream).await?;
                Ok(None)
            }
            None => {
                stream.close().await?;
                let (_, bytes) = read_frame(stream, Expected::Payload(approved.record_len)).await?;
                expect_eof(stream).await?;
                approved.check_payload(&bytes).map_err(invalid)?;
                Ok(Some(bytes))
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "demo client session timed out"))?
}

#[cfg(test)]
pub(super) mod test_io {
    use futures::io::{AsyncRead, AsyncWrite};
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, DuplexStream, ReadBuf};

    #[tokio::test]
    async fn write_half_probe_polls_and_checks_the_result_without_payload() {
        struct Probe {
            polls: usize,
            result: Option<io::Result<usize>>,
        }

        impl AsyncWrite for Probe {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                assert!(buf.is_empty());
                self.polls += 1;
                if self.polls == 1 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(self.result.take().expect("repeated write"))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                panic!("unexpected flush")
            }

            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                panic!("unexpected close")
            }
        }

        use io::ErrorKind::{ConnectionReset, InvalidData};
        for (result, expected) in [
            (Ok(0), None),
            (Err(io::Error::from(ConnectionReset)), Some(ConnectionReset)),
            (Ok(1), Some(InvalidData)),
        ] {
            let mut probe = Probe {
                polls: 0,
                result: Some(result),
            };
            let actual = super::check_write_half(&mut probe).await;
            assert_eq!(actual.err().map(|e| e.kind()), expected);
            assert_eq!(probe.polls, 2);
        }
    }

    pub(crate) struct Duplex(pub DuplexStream);

    impl AsyncRead for Duplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut read = ReadBuf::new(buf);
            match TokioRead::poll_read(Pin::new(&mut self.0), cx, &mut read) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
    impl AsyncWrite for Duplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            TokioWrite::poll_write(Pin::new(&mut self.0), cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            TokioWrite::poll_flush(Pin::new(&mut self.0), cx)
        }
        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            TokioWrite::poll_shutdown(Pin::new(&mut self.0), cx)
        }
    }
}
