//! Experimental demo-only frame codec. No listener or RPC registration.
//! Callers must enforce authenticated peer identity, deadlines, connection
//! limits, protocol state and authorization before allowing a payload frame.
use crate::demo_payload_auth::{Scope, MAX_TRANSCRIPT};
use crate::dhdr_format::{HEADER_LEN, MAX_RECORD};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io;

const MAGIC: &[u8; 6] = b"DHPF\x00\x01";
const HEADER: usize = 11;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Kind {
    BeginStore = 1,
    BeginFetch = 2,
    Challenge = 3,
    Proof = 4,
    Ready = 5,
    Payload = 6,
    Stored = 7,
    Rejected = 8,
}

impl Kind {
    fn parse(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::BeginStore),
            2 => Ok(Self::BeginFetch),
            3 => Ok(Self::Challenge),
            4 => Ok(Self::Proof),
            5 => Ok(Self::Ready),
            6 => Ok(Self::Payload),
            7 => Ok(Self::Stored),
            8 => Ok(Self::Rejected),
            _ => Err(invalid("unknown demo frame type")),
        }
    }

    fn check_length(self, len: usize) -> io::Result<()> {
        let valid = match self {
            Self::Challenge => (1..=MAX_TRANSCRIPT).contains(&len),
            Self::Proof => len == 64,
            Self::Payload => (HEADER_LEN + 16..=MAX_RECORD).contains(&len),
            _ => len == 0,
        };
        if !valid {
            return Err(invalid("invalid demo frame length"));
        }
        Ok(())
    }

    fn check_body(self, body: &[u8]) -> io::Result<()> {
        self.check_length(body.len())?;
        if self == Self::Challenge {
            Scope::parse_transcript(body).map_err(invalid)?;
        }
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn header(kind: Kind, len: usize) -> io::Result<[u8; HEADER]> {
    kind.check_length(len)?;
    let len = u32::try_from(len).map_err(|_| invalid("demo frame length overflow"))?;
    let mut bytes = [0; HEADER];
    bytes[..6].copy_from_slice(MAGIC);
    bytes[6] = kind as u8;
    bytes[7..].copy_from_slice(&len.to_be_bytes());
    Ok(bytes)
}

fn parse_header(bytes: &[u8; HEADER]) -> io::Result<(Kind, usize)> {
    if &bytes[..6] != MAGIC {
        return Err(invalid("invalid demo frame magic or version"));
    }
    let kind = Kind::parse(bytes[6])?;
    let len = u32::from_be_bytes(
        bytes[7..]
            .try_into()
            .map_err(|_| invalid("invalid length"))?,
    ) as usize;
    kind.check_length(len)?;
    Ok((kind, len))
}

/// A protocol state must select either an explicit set of control messages
/// or one exact authorized payload length. A payload cannot be admitted by
/// the control-message path, even if Payload appears in the allowed list.
pub(super) enum Expected<'a> {
    Control(&'a [Kind]),
    Payload(u32),
}

impl Expected<'_> {
    fn check(&self, kind: Kind, len: usize) -> io::Result<()> {
        match self {
            Self::Control(allowed) if kind != Kind::Payload && allowed.contains(&kind) => Ok(()),
            Self::Payload(exact) if kind == Kind::Payload && len == *exact as usize => Ok(()),
            _ => Err(invalid("unexpected demo frame for current protocol state")),
        }
    }
}

/// Read exactly one bounded frame. This function does not consume EOF;
/// the stream adapter must enforce message boundaries and timeouts.
/// In particular, Expected::Payload is NOT an authorization check.
pub(super) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected: Expected<'_>,
) -> io::Result<(Kind, Vec<u8>)> {
    let mut prefix = [0; HEADER];
    reader.read_exact(&mut prefix).await?;
    let (kind, len) = parse_header(&prefix)?;
    expected.check(kind, len)?;
    // No body allocation or read until both global and state bounds pass.
    let mut body = Vec::new();
    body.try_reserve_exact(len)
        .map_err(|_| io::Error::other("cannot allocate demo frame"))?;
    body.resize(len, 0);
    reader.read_exact(&mut body).await?;
    kind.check_body(&body)?;
    Ok((kind, body))
}

pub(super) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: Kind,
    body: &[u8],
) -> io::Result<()> {
    kind.check_body(body)?;
    writer.write_all(&header(kind, body.len())?).await?;
    writer.write_all(body).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_payload_auth::Operation;
    use futures::{executor::block_on, io::Cursor};
    use libp2p::{identity::Keypair, PeerId};

    fn scope() -> Scope {
        Scope {
            operation: Operation::Store,
            workload_id: [1; 32],
            key_epoch: 1,
            record_hash: [2; 32],
            record_len: 216,
            client: PeerId::from(Keypair::generate_ed25519().public()),
            host: PeerId::from(Keypair::generate_ed25519().public()),
            challenge: [3; 32],
        }
    }

    #[test]
    fn canonical_scope_round_trip_and_reject_noncanonical_inputs() {
        let value = scope();
        let bytes = value.transcript().unwrap();
        assert!(Scope::parse_transcript(&bytes).unwrap() == value);
        for n in 0..bytes.len() {
            assert!(Scope::parse_transcript(&bytes[..n]).is_err());
        }
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(Scope::parse_transcript(&bad).is_err());
        let mut bad = bytes;
        bad[0] ^= 1;
        assert!(Scope::parse_transcript(&bad).is_err());
    }

    #[test]
    fn control_and_payload_frames_round_trip() {
        block_on(async {
            let challenge = scope().transcript().unwrap();
            let proof = [4; 64];
            let payload = vec![5; 216];
            let mut writer = Cursor::new(Vec::new());
            for (kind, body) in [
                (Kind::BeginStore, &[][..]),
                (Kind::Challenge, challenge.as_slice()),
                (Kind::Proof, proof.as_slice()),
                (Kind::Ready, &[][..]),
                (Kind::Payload, payload.as_slice()),
                (Kind::Stored, &[][..]),
            ] {
                write_frame(&mut writer, kind, body).await.unwrap();
            }
            let mut reader = Cursor::new(writer.into_inner());
            for (kind, body) in [
                (Kind::BeginStore, &[][..]),
                (Kind::Challenge, challenge.as_slice()),
                (Kind::Proof, proof.as_slice()),
                (Kind::Ready, &[][..]),
                (Kind::Payload, payload.as_slice()),
                (Kind::Stored, &[][..]),
            ] {
                let allowed = [kind];
                let expected = if kind == Kind::Payload {
                    Expected::Payload(body.len() as u32)
                } else {
                    Expected::Control(&allowed)
                };
                let (actual, decoded) = read_frame(&mut reader, expected).await.unwrap();
                assert_eq!(actual, kind);
                assert_eq!(decoded.as_slice(), body);
            }
            assert_eq!(reader.position() as usize, reader.get_ref().len());
        });
    }

    #[test]
    fn invalid_headers_and_wrong_state_fail_before_reading_body() {
        block_on(async {
            let mut oversized = header(Kind::Payload, 216).unwrap();
            oversized[7..].copy_from_slice(&u32::MAX.to_be_bytes());
            let mut version = header(Kind::Ready, 0).unwrap();
            version[5] = 2;
            let mut unknown = header(Kind::Ready, 0).unwrap();
            unknown[6] = 255;
            for bytes in [
                oversized,
                version,
                unknown,
                header(Kind::Payload, 216).unwrap(),
            ] {
                let mut reader = Cursor::new(bytes.to_vec());
                let error = read_frame(
                    &mut reader,
                    Expected::Control(&[Kind::Payload, Kind::Ready]),
                )
                .await
                .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert_eq!(reader.position(), HEADER as u64);
            }
            let mut reader = Cursor::new(header(Kind::Payload, 216).unwrap().to_vec());
            assert_eq!(
                read_frame(&mut reader, Expected::Payload(217))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(reader.position(), HEADER as u64);
        });
    }

    #[test]
    fn truncated_and_malformed_control_frames_fail() {
        block_on(async {
            let mut reader = Cursor::new(header(Kind::Proof, 64).unwrap().to_vec());
            assert_eq!(
                read_frame(&mut reader, Expected::Control(&[Kind::Proof]))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
            let mut bytes = header(Kind::Challenge, 1).unwrap().to_vec();
            bytes.push(0);
            let mut reader = Cursor::new(bytes);
            assert_eq!(
                read_frame(&mut reader, Expected::Control(&[Kind::Challenge]))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            let mut writer = Cursor::new(Vec::new());
            assert!(write_frame(&mut writer, Kind::Ready, &[0]).await.is_err());
            assert!(write_frame(&mut writer, Kind::Proof, &[0; 63])
                .await
                .is_err());
            assert!(write_frame(&mut writer, Kind::Challenge, &[0])
                .await
                .is_err());
            assert!(writer.into_inner().is_empty());
        });
    }
}
