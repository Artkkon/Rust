//! Experimental one-shot read-only DHRF session. Local approval, not wire
//! fields, establishes all authority, peers, record length and record hash.
use crate::demo_payload_session::{expect_eof, invalid, SESSION_LIMIT};
use crate::replica_fetch_auth::Scope;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use std::{io, time::Instant};

pub(super) const PROTOCOL: &str = "/decentralhost/demo/dhrf/1.0.0";
pub(super) const BEGIN: &[u8; 6] = b"DHRF\x00\x01";
pub(super) const CHALLENGE: &[u8; 6] = b"DHFC\x00\x01";
pub(super) const PROOF: &[u8; 6] = b"DHFP\x00\x01";
pub(super) const RESPONSE: &[u8; 6] = b"DHFR\x00\x01";

pub(super) fn deadline() -> io::Result<Instant> {
    Instant::now()
        .checked_add(SESSION_LIMIT)
        .ok_or_else(|| invalid("fetch session clock overflow"))
}

pub(super) fn live(end: Instant) -> io::Result<()> {
    if Instant::now() >= end {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DHRF session expired",
        ));
    }
    Ok(())
}

pub(super) async fn read_magic<S: AsyncRead + Unpin>(
    s: &mut S,
    expected: &[u8; 6],
) -> io::Result<()> {
    let mut magic = [0; 6];
    s.read_exact(&mut magic).await?;
    if &magic != expected {
        return Err(invalid("unexpected DHRF frame or version"));
    }
    Ok(())
}

/// Check before each bounded write, not just before the entire response.
/// Bytes already queued in the transport cannot be recalled after expiry.
pub(super) async fn write_bounded<S: AsyncWrite + Unpin>(
    s: &mut S,
    mut bytes: &[u8],
    end: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        live(end)?;
        let n = s.write(&bytes[..bytes.len().min(32 * 1024)]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "DHRF write stopped",
            ));
        }
        bytes = &bytes[n..];
    }
    live(end)
}

pub(super) async fn read_response<S: AsyncRead + Unpin>(
    s: &mut S,
    scope: &Scope,
) -> io::Result<Vec<u8>> {
    read_magic(s, RESPONSE).await?;
    let mut length = [0; 4];
    s.read_exact(&mut length).await?;
    let n = u32::from_be_bytes(length);
    if n != scope.record_len()
        || !(crate::dhdr_format::HEADER_LEN + 16..=crate::dhdr_format::MAX_RECORD)
            .contains(&(n as usize))
    {
        return Err(invalid("DHRF response length differs from local approval"));
    }
    let mut bytes = vec![0; n as usize];
    s.read_exact(&mut bytes).await?;
    expect_eof(s).await?;
    scope.check_record(&bytes).map_err(invalid)?;
    Ok(bytes)
}

/// The callback is a local non-interactive owner signing boundary. It
/// signs only the locally approved scope and this connection's challenge.
pub(super) async fn client<S, F>(
    s: &mut S,
    scope: Scope,
    remote: PeerId,
    local: PeerId,
    sign: F,
) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&Scope, &[u8; 32]) -> Result<[u8; 64], &'static str>,
{
    let end = deadline()?;
    tokio::time::timeout_at(tokio::time::Instant::from_std(end), async {
        scope.check_peers(&local, &remote).map_err(invalid)?;
        write_bounded(s, BEGIN, end).await?;
        s.flush().await?;
        read_magic(s, CHALLENGE).await?;
        let mut challenge = [0; 32];
        s.read_exact(&mut challenge).await?;
        if challenge == [0; 32] {
            return Err(invalid("invalid DHRF challenge"));
        }
        live(end)?;
        let proof = sign(&scope, &challenge).map_err(invalid)?;
        write_bounded(s, PROOF, end).await?;
        write_bounded(s, &proof, end).await?;
        s.close().await?;
        let bytes = read_response(s, &scope).await?;
        live(end)?;
        Ok(bytes)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DHRF client timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_payload_session::test_io::Duplex;
    use crate::{
        replica_grant::Permission,
        replica_lab::Ticket,
        replica_membership::{self, Context, Member},
        replica_operation::Policy,
        replica_session::Approval,
    };
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;

    fn fixture() -> (Scope, Vec<u8>, PeerId, PeerId) {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let host = Keypair::generate_ed25519().public().to_peer_id();
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let context = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = replica_membership::issue(
            &context,
            &[Member {
                peer: host,
                store: true,
                catch_up: false,
            }],
            &key,
        )
        .unwrap();
        let mut bytes = vec![0; crate::dhdr_format::HEADER_LEN + 16];
        bytes[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        bytes[6..38].fill(7);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[47..79].fill(2);
        bytes[79] = 1;
        bytes[88..120].fill(4);
        bytes[120..152].fill(3);
        let ticket = Ticket {
            context,
            policy: Policy {
                profile: 0,
                manifest: [2; 32],
                envelope: [3; 32],
            },
            authority: key.verifying_key().to_bytes(),
            membership_hash: *blake3::hash(&roster).as_bytes(),
            roster,
            approval: Approval {
                sender: Keypair::generate_ed25519().public().to_peer_id(),
                receiver: host,
                permission: Permission::Store,
                operation_hash: [8; 32],
                grant_hash: [9; 32],
                record_hash: *blake3::hash(&bytes).as_bytes(),
                record_len: bytes.len() as u32,
                sequence: 1,
            },
        };
        let scope = Scope::from_ticket(
            &ticket,
            blake3::hash(ticket.text().as_bytes()).as_bytes(),
            client,
        )
        .unwrap();
        (scope, bytes, client, host)
    }

    #[tokio::test]
    async fn response_requires_exact_version_length_hash_and_eof() {
        let (scope, bytes, _, _) = fixture();
        for mode in 0..7 {
            let mut frame = RESPONSE.to_vec();
            let len = match mode {
                1 => u32::MAX,
                2 => bytes.len() as u32 + 1,
                _ => bytes.len() as u32,
            };
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(&bytes);
            match mode {
                3 => {
                    frame[5] = 2;
                }
                4 => {
                    *frame.last_mut().unwrap() ^= 1;
                }
                5 => {
                    frame.pop();
                }
                6 => {
                    frame.push(1);
                }
                _ => (),
            }
            let mut reader = futures::io::Cursor::new(frame);
            let result = read_response(&mut reader, &scope).await;
            if mode == 0 {
                assert_eq!(result.unwrap(), bytes);
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn client_refuses_wrong_peers_before_io_or_signing() {
        let (scope, _, local, host) = fixture();
        let (stream, _other) = tokio::io::duplex(128);
        let mut stream = Duplex(stream);
        let wrong = Keypair::generate_ed25519().public().to_peer_id();
        assert!(
            client(&mut stream, scope.clone(), wrong, local, |_, _| panic!(
                "wrong host reached signer"
            ))
            .await
            .is_err()
        );
        assert!(client(&mut stream, scope, host, wrong, |_, _| panic!(
            "wrong client reached signer"
        ))
        .await
        .is_err());
    }

    #[tokio::test]
    async fn client_rejects_bad_challenge_before_signing() {
        let (scope, _, local, host) = fixture();
        for mode in 0..3 {
            let (a, b) = tokio::io::duplex(128);
            let mut a = Duplex(a);
            let mut b = Duplex(b);
            let server = async {
                read_magic(&mut b, BEGIN).await.unwrap();
                let mut header = *CHALLENGE;
                if mode == 1 {
                    header[5] = 2;
                }
                b.write_all(&header).await.unwrap();
                if mode != 2 {
                    b.write_all(&[0; 32]).await.unwrap();
                }
                b.close().await.unwrap();
            };
            let (result, ()) = tokio::join!(
                client(&mut a, scope.clone(), host, local, |_, _| panic!(
                    "invalid challenge reached signer"
                )),
                server
            );
            assert!(result.is_err());
        }
    }
}
