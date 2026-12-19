//! One-shot loopback or explicit private IPv4 recovery of the public fixed demo. Both sides supply
//! independently retained scope and pins. No ticket, path or execution request
//! is accepted from the network.
use super::super::worker_lab::RESPONSE;
use super::{Scope, VerifyingKey, outcome};
use crate::{
    demo_payload_session::{expect_eof, invalid},
    demo_payload_transport::{EXCHANGE, Listener, bounded, dial},
};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{PeerId, identity::Keypair};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{io, path::Path};

pub(super) mod lan;

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/1.0.0";
const QUERY_SIZE: usize = 64;

fn context(scope: &Scope, authority: &VerifyingKey, client: PeerId) -> io::Result<[u8; 32]> {
    let demo: [u8; 32] = Sha256::digest(super::super::build_demo_wasm_app()).into();
    if scope.peer == client
        || scope.profile != 1
        || scope.resources != [1000, 512, 0, 0]
        || scope.wasm != demo
        || authority.is_weak()
    {
        return Err(invalid("unsupported result context"));
    }
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeQuery/v1\0");
    hash.update(outcome::binding(scope, authority).map_err(invalid)?);
    hash.update(client.to_bytes());
    Ok(hash.finalize().into())
}

struct Saved {
    client: PeerId,
    context: [u8; 32],
    bytes: Vec<u8>,
}

impl Saved {
    fn snapshot(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        if host.public().to_peer_id() != expected.peer {
            return Err(invalid("result host differs from scope"));
        }
        let context = context(expected, authority, client)?;
        let bytes = outcome::lookup_reply(root, expected, authority)
            .ok_or_else(|| invalid("no verified local response"))?;
        Ok(Self {
            client,
            context,
            bytes,
        })
    }

    async fn reply(
        self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        remote: PeerId,
    ) -> io::Result<()> {
        if remote != self.client {
            return Err(invalid("unexpected result client"));
        }
        let mut request = [0; QUERY_SIZE];
        stream.read_exact(&mut request).await?;
        expect_eof(stream).await?;
        if request[..32] != self.context || request[32..] == [0; 32] {
            return Err(invalid("unexpected result query"));
        }
        stream.write_all(&request).await?;
        stream.write_all(&self.bytes).await?;
        stream.close().await
    }
}

pub(super) struct Pending(Listener, Saved, &'static str);

impl Pending {
    // Read once before binding. The stream handler has no access to the store.
    pub(super) async fn bind(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        let saved = Saved::snapshot(root, host, client, expected, authority)?;
        let listener = bounded(EXCHANGE, Listener::bind(host, 0)).await?;
        Ok(Self(listener, saved, PROTOCOL))
    }

    pub(super) fn port(&self) -> u16 {
        self.0.port
    }

    pub(super) async fn serve(self) -> io::Result<()> {
        let Self(listener, saved, protocol) = self;
        bounded(EXCHANGE, async {
            listener
                .accept(saved.client)
                .await?
                .exchange_protocol(protocol, |mut stream, remote, _| async move {
                    saved.reply(&mut stream, remote).await
                })
                .await
        })
        .await
    }
}

async fn receive(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: [u8; QUERY_SIZE],
) -> io::Result<Vec<u8>> {
    stream.write_all(&request).await?;
    stream.close().await?;
    let mut echo = [0; QUERY_SIZE];
    stream.read_exact(&mut echo).await?;
    if echo != request {
        return Err(invalid("result query mismatch"));
    }
    let mut bytes = vec![0; RESPONSE.len()];
    stream.read_exact(&mut bytes).await?;
    expect_eof(stream).await?;
    if bytes != RESPONSE {
        return Err(invalid("unexpected fixed response"));
    }
    Ok(bytes)
}

// A fresh challenge correlates this exchange only. It cannot establish when
// the original demo ran, or whether the client received a previous delivery.
fn query(context: [u8; 32]) -> io::Result<[u8; QUERY_SIZE]> {
    let mut request = [0; QUERY_SIZE];
    request[..32].copy_from_slice(&context);
    rand::rngs::OsRng
        .try_fill_bytes(&mut request[32..])
        .map_err(|_| invalid("cannot generate result challenge"))?;
    if request[32..] == [0; 32] {
        return Err(invalid("invalid result request"));
    }
    Ok(request)
}

pub(super) async fn fetch(
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    if port == 0 {
        return Err(invalid("invalid result port"));
    }
    let request = query(context(expected, authority, client.public().to_peer_id())?)?;
    bounded(EXCHANGE, async {
        dial(client, port, expected.peer)
            .await?
            .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                receive(&mut stream, request).await
            })
            .await
    })
    .await
}
