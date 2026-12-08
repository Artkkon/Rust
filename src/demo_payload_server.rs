//! Node-only demo session adapter; no registration with libp2p yet.
use crate::demo_payload_auth::{Operation, PendingRequest, Scope};
use crate::demo_payload_session::{begin, expect_eof, invalid, SESSION_LIMIT};
use crate::demo_payload_store::{authorized_fetch, authorized_store};
use crate::demo_payload_wire::{read_frame, write_frame, Expected, Kind};
use futures::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use std::{io, path::Path};

/// The root, approved scope and public key come exclusively from trusted
/// local policy. Peer arguments must come from actual authenticated
/// transport and local identity. One call accepts at most one operation.
/// The caller must drop the stream on error and bound concurrent sessions.
/// This prototype performs bounded synchronous filesystem I/O: a timeout
/// cannot interrupt publication. A missing acknowledgement may mean that
/// storage completed. Future live integration must isolate blocking I/O.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    root: &Path,
    approved: Scope,
    authority: &[u8; 32],
    actual_client: &PeerId,
    local_host: &PeerId,
) -> io::Result<()> {
    tokio::time::timeout(SESSION_LIMIT, async {
        if actual_client != &approved.client || local_host != &approved.host
            || approved.challenge != [0; 32]
        {
            return Err(invalid("demo server peer or local approval mismatch"));
        }
        let operation = approved.operation;
        let mut pending = PendingRequest::issue(approved, authority).map_err(invalid)?;
        let scope = pending.scope().clone();
        read_frame(stream, Expected::Control(&[begin(operation)])).await?;
        write_frame(stream, Kind::Challenge, &scope.transcript().map_err(invalid)?).await?;
        let (_, proof) = read_frame(stream, Expected::Control(&[Kind::Proof])).await?;
        let signature: [u8; 64] = proof.try_into().map_err(|_| invalid("invalid demo signature size"))?;
        let token = pending.authorize(actual_client, local_host, &scope, &signature).map_err(invalid)?;
        match operation {
            Operation::Store => {
                write_frame(stream, Kind::Ready, &[]).await?;
                let (_, bytes) = read_frame(stream, Expected::Payload(scope.record_len)).await?;
                expect_eof(stream).await?;
                authorized_store(root, token, &bytes).map_err(invalid)?;
                write_frame(stream, Kind::Stored, &[]).await?;
            }
            Operation::Fetch => {
                expect_eof(stream).await?;
                let bytes = authorized_fetch(root, token).map_err(invalid)?;
                write_frame(stream, Kind::Payload, &bytes).await?;
            }
        }
        stream.close().await
    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "demo server session timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_payload_session::{client, test_io::Duplex};
    use crate::dhdr_format::{HEADER_LEN, MAGIC};
    use ed25519_dalek::{Signer, SigningKey};
    use libp2p::identity::Keypair;
    use rand::rngs::OsRng;
    use std::path::PathBuf;

    fn fixture() -> (crate::owner_file_access::PrivateTestDir, PathBuf, Vec<u8>, Scope, SigningKey) {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("demo");
        crate::demo_payload_store::init(&root).unwrap();
        let mut bytes = vec![0; HEADER_LEN + 16 + 3];
        bytes[..6].copy_from_slice(MAGIC);
        bytes[6..38].fill(1);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[79] = 1;
        bytes[88..120].fill(2);
        bytes[120..152].fill(3);
        bytes[HEADER_LEN - 4..HEADER_LEN].copy_from_slice(&3u32.to_be_bytes());
        let scope = Scope {
            operation: Operation::Store,
            workload_id: [1; 32],
            key_epoch: 1,
            record_hash: *blake3::hash(&bytes).as_bytes(),
            record_len: bytes.len() as u32,
            client: PeerId::from(Keypair::generate_ed25519().public()),
            host: PeerId::from(Keypair::generate_ed25519().public()),
            challenge: [0; 32],
        };
        (dir, root, bytes, scope, SigningKey::generate(&mut OsRng))
    }

    fn pair() -> (Duplex, Duplex) {
        // Small buffers exercise partial reads/writes rather than one
        // giant buffered frame. Closing one writer leaves its reader open.
        let (a, b) = tokio::io::duplex(64);
        (Duplex(a), Duplex(b))
    }

    fn slot(root: &Path, scope: &Scope) -> PathBuf {
        root.join(format!("{}.dhdr", hex::encode(scope.record_hash)))
    }

    #[tokio::test]
    async fn duplex_store_then_fetch_preserves_record() {
        let (_dir, root, bytes, scope, key) = fixture();
        let authority = key.verifying_key().to_bytes();
        for operation in [Operation::Store, Operation::Fetch] {
            let scope = Scope { operation, ..scope.clone() };
            let (mut c, mut s) = pair();
            let input = if operation == Operation::Store { Some(bytes.as_slice()) } else { None };
            let (client_result, server_result) = tokio::join!(
                client(&mut c, scope.clone(), &scope.host, &scope.client, input,
                    |challenge| Ok(key.sign(&challenge.transcript()?).to_bytes())),
                serve(&mut s, &root, scope.clone(), &authority, &scope.client, &scope.host),
            );
            server_result.unwrap();
            if operation == Operation::Store {
                assert!(client_result.unwrap().is_none());
                assert_eq!(std::fs::read(slot(&root, &scope)).unwrap(), bytes);
            } else {
                assert_eq!(client_result.unwrap().unwrap(), bytes);
            }
        }
    }

    #[tokio::test]
    async fn wrong_signature_cannot_reach_ready_or_storage() {
        let (_dir, root, bytes, scope, key) = fixture();
        let authority = key.verifying_key().to_bytes();
        let (mut c, mut s) = pair();
        let server = async {
            let result = serve(&mut s, &root, scope.clone(), &authority, &scope.client, &scope.host).await;
            drop(s);
            result
        };
        let (a, b) = tokio::join!(
            client(&mut c, scope.clone(), &scope.host, &scope.client, Some(&bytes), |_| Ok([0; 64])),
            server,
        );
        assert!(a.is_err());
        assert!(b.is_err());
        assert!(!slot(&root, &scope).exists());
    }

    #[tokio::test]
    async fn valid_proof_with_extra_data_cannot_publish() {
        let (_dir, root, bytes, scope, key) = fixture();
        let authority = key.verifying_key().to_bytes();
        let (mut c, mut s) = pair();
        let malicious = async {
            write_frame(&mut c, Kind::BeginStore, &[]).await.unwrap();
            let (_, challenge) = read_frame(&mut c, Expected::Control(&[Kind::Challenge])).await.unwrap();
            let signature = key.sign(&challenge).to_bytes();
            write_frame(&mut c, Kind::Proof, &signature).await.unwrap();
            read_frame(&mut c, Expected::Control(&[Kind::Ready])).await.unwrap();
            write_frame(&mut c, Kind::Payload, &bytes).await.unwrap();
            write_frame(&mut c, Kind::Ready, &[]).await.unwrap();
            c.close().await.unwrap();
        };
        let (_, result) = tokio::join!(malicious,
            serve(&mut s, &root, scope.clone(), &authority, &scope.client, &scope.host));
        assert!(result.is_err());
        assert!(!slot(&root, &scope).exists());
    }

    #[tokio::test]
    async fn mismatched_challenge_is_not_signed() {
        let (_dir, root, bytes, scope, key) = fixture();
        let authority = key.verifying_key().to_bytes();
        let (mut c, mut s) = pair();
        let wrong = Scope { workload_id: [9; 32], ..scope.clone() };
        let caller = async {
            let result = client(&mut c, scope.clone(), &scope.host, &scope.client, Some(&bytes),
                |_| panic!("unapproved challenge reached signer")).await;
            drop(c);
            result
        };
        let (a, b) = tokio::join!(caller,
            serve(&mut s, &root, wrong, &authority, &scope.client, &scope.host));
        assert!(a.is_err());
        assert!(b.is_err());
        assert!(!slot(&root, &scope).exists());
    }
}
