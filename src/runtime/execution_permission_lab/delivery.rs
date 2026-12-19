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

mod history;
mod inbox;
pub(super) use history::History;
use inbox::Inbox;
pub(super) use inbox::Recovery;
pub(super) mod lan;

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/2.0.0";
const QUERY_SIZE: usize = 64;

// The pinned peer acknowledged this frame in the current Noise session.
// The return value itself is neither a signed proof nor a delivery log.
#[derive(Debug)]
pub(super) struct Acknowledged(());

fn challenge() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| invalid("cannot generate result challenge"))?;
    if bytes == [0; 32] {
        return Err(invalid("empty result challenge"));
    }
    Ok(bytes)
}

// The query covers both peer pins, the scope and (for LAN) the route.
// The fresh host challenge follows the public bytes so an old receipt or a
// client that only knows the fixed fixture cannot pre-send the acknowledgement.
fn receipt(request: &[u8; QUERY_SIZE], bytes: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeAck/v2\0");
    hash.update(request);
    hash.update(bytes);
    hash.update(nonce);
    hash.finalize().into()
}

fn confirmation(ack: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"DecentralHost/FixedOutcomeConfirmed/v2\0");
    hash.update(ack);
    hash.finalize().into()
}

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
        slot: history::Slot,
    ) -> io::Result<Acknowledged> {
        if remote != self.client {
            return Err(invalid("unexpected result client"));
        }
        let mut request = [0; QUERY_SIZE];
        stream.read_exact(&mut request).await?;
        if request[..32] != self.context || request[32..] == [0; 32] {
            return Err(invalid("unexpected result query"));
        }
        let nonce = challenge()?;
        stream.write_all(&request).await?;
        stream.write_all(&self.bytes).await?;
        stream.write_all(&nonce).await?;
        stream.flush().await?;

        let mut ack = [0; 32];
        stream.read_exact(&mut ack).await?;
        if ack != receipt(&request, &self.bytes, &nonce) {
            return Err(invalid("result acknowledgement mismatch"));
        }
        expect_eof(stream).await?;
        // A disconnect here may leave evidence on the host even if the
        // client never sees the final confirmation.
        slot.record(request, nonce, ack).await?;
        stream.write_all(&confirmation(&ack)).await?;
        stream.close().await?;
        Ok(Acknowledged(()))
    }
}

// Read only the historical record for this retained context. The original
// worker and payload need not still be available.
pub(super) fn history(
    root: &Path,
    client: PeerId,
    expected: &Scope,
    authority: &VerifyingKey,
) -> History {
    let Ok(key) = context(expected, authority, client) else {
        return History::Unknown;
    };
    history::Slot::new(root, key).inspect()
}

pub(super) struct Pending(Listener, Saved, &'static str, history::Slot);

impl Pending {
    fn prepared(root: &Path, listener: Listener, saved: Saved, protocol: &'static str) -> Self {
        let slot = history::Slot::new(root, saved.context);
        Self(listener, saved, protocol, slot)
    }

    // Snapshot the payload once. Only a pre-bound receipt slot is writable.
    pub(super) async fn bind(
        root: &Path,
        host: &Keypair,
        client: PeerId,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Self> {
        let saved = Saved::snapshot(root, host, client, expected, authority)?;
        let listener = bounded(EXCHANGE, Listener::bind(host, 0)).await?;
        Ok(Self::prepared(root, listener, saved, PROTOCOL))
    }

    pub(super) fn port(&self) -> u16 {
        self.0.port
    }

    pub(super) async fn serve(self) -> io::Result<Acknowledged> {
        let Self(listener, saved, protocol, slot) = self;
        bounded(EXCHANGE, async {
            listener
                .accept(saved.client)
                .await?
                .exchange_protocol(protocol, |mut stream, remote, _| async move {
                    saved.reply(&mut stream, remote, slot).await
                })
                .await
        })
        .await
    }
}

async fn receive(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: [u8; QUERY_SIZE],
    inbox: Option<Inbox>,
) -> io::Result<Vec<u8>> {
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut echo = [0; QUERY_SIZE];
    stream.read_exact(&mut echo).await?;
    if echo != request {
        return Err(invalid("result query mismatch"));
    }
    let mut bytes = vec![0; RESPONSE.len()];
    stream.read_exact(&mut bytes).await?;
    if bytes != RESPONSE {
        return Err(invalid("unexpected fixed response"));
    }
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce).await?;
    if nonce == [0; 32] {
        return Err(invalid("missing host challenge"));
    }
    let inbox = match inbox {
        Some(slot) => Some(slot.save(&bytes).await?),
        None => None,
    };
    let ack = receipt(&request, &bytes, &nonce);
    stream.write_all(&ack).await?;
    stream.close().await?;

    // Keep driving the mux until the host has consumed the acknowledgement.
    let mut confirmed = [0; 32];
    stream.read_exact(&mut confirmed).await?;
    if confirmed != confirmation(&ack) {
        return Err(invalid("result confirmation mismatch"));
    }
    expect_eof(stream).await?;
    if let Some(slot) = inbox {
        slot.confirm(request, nonce, confirmed).await?;
    }
    Ok(bytes)
}

// A fresh challenge correlates this exchange only. It cannot establish when
// the original demo ran, or whether the client received a previous delivery.
fn query(context: [u8; 32]) -> io::Result<[u8; QUERY_SIZE]> {
    let mut request = [0; QUERY_SIZE];
    request[..32].copy_from_slice(&context);
    request[32..].copy_from_slice(&challenge()?);
    Ok(request)
}

pub(super) async fn fetch(
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    fetch_into(None, client, port, expected, authority).await
}

pub(super) async fn fetch_saved(
    root: &Path,
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    fetch_into(Some(root), client, port, expected, authority).await
}

pub(super) fn recover(
    root: &Path,
    client: PeerId,
    expected: &Scope,
    authority: &VerifyingKey,
) -> Recovery {
    let Ok(key) = context(expected, authority, client) else {
        return Recovery::Unknown;
    };
    Inbox::new(root, key).recover()
}

async fn fetch_into(
    root: Option<&Path>,
    client: &Keypair,
    port: u16,
    expected: &Scope,
    authority: &VerifyingKey,
) -> io::Result<Vec<u8>> {
    if port == 0 {
        return Err(invalid("invalid result port"));
    }
    let key = context(expected, authority, client.public().to_peer_id())?;
    let inbox = root.map(|dir| Inbox::new(dir, key));
    let request = query(key)?;
    bounded(EXCHANGE, async {
        dial(client, port, expected.peer)
            .await?
            .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                receive(&mut stream, request, inbox).await
            })
            .await
    })
    .await
}
