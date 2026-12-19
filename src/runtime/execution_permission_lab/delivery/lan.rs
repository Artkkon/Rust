//! Explicit private IPv4 only. Neither endpoint is taken from a received frame.
use super::{Pending, Saved, Scope, VerifyingKey, context, query, receive};
use crate::{
    demo_payload_session::invalid,
    demo_payload_transport::{EXCHANGE, Listener, bounded, dial_at, parse_lan_ip},
};
use libp2p::{PeerId, identity::Keypair};
use sha2::{Digest, Sha256};
use std::{io, net::Ipv4Addr, path::Path};

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/lan/2.0.0";

// Both operators provision the same ordered tuple locally. Constructing it
// never binds, dials, resolves names or changes the loopback defaults.
pub struct Route {
    host_ip: Ipv4Addr,
    client_ip: Ipv4Addr,
    port: u16,
    host: PeerId,
    client: PeerId,
}

impl Route {
    pub fn new(
        host_ip: &str,
        client_ip: &str,
        port: u16,
        host: PeerId,
        client: PeerId,
    ) -> io::Result<Self> {
        let host_ip = parse_lan_ip(host_ip).map_err(invalid)?;
        let client_ip = parse_lan_ip(client_ip).map_err(invalid)?;
        if host_ip == client_ip || port == 0 || host == client {
            return Err(invalid("invalid private result route"));
        }
        Ok(Self {
            host_ip,
            client_ip,
            port,
            host,
            client,
        })
    }

    fn check_host(&self, expected: &Scope) -> io::Result<()> {
        if expected.peer != self.host {
            return Err(invalid("private result host differs from scope"));
        }
        Ok(())
    }

    // The base context already binds the target PeerId, client PeerId,
    // pinned authority and full canonical scope. Bind the network tuple too.
    fn routed(&self, base: [u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"DecentralHost/FixedOutcomeLan/v1\0");
        hash.update(base);
        hash.update(self.host_ip.octets());
        hash.update(self.client_ip.octets());
        hash.update(self.port.to_be_bytes());
        hash.finalize().into()
    }

    pub async fn bind(
        &self,
        root: &Path,
        host: &Keypair,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Pending> {
        self.check_host(expected)?;
        let mut saved = Saved::snapshot(root, host, self.client, expected, authority)?;
        saved.context = self.routed(saved.context);
        let listener = bounded(
            EXCHANGE,
            Listener::bind_at(host, self.port, self.host_ip, self.client_ip),
        )
        .await?;
        Ok(Pending::prepared(root, listener, saved, PROTOCOL))
    }

    pub fn history(
        &self,
        root: &Path,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> super::History {
        let Ok(base) = self
            .check_host(expected)
            .and_then(|_| context(expected, authority, self.client))
        else {
            return super::History::Unknown;
        };
        super::history::Slot::new(root, self.routed(base)).inspect()
    }

    pub async fn fetch(
        &self,
        client: &Keypair,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Vec<u8>> {
        self.fetch_into(None, client, expected, authority).await
    }

    pub async fn fetch_saved(
        &self,
        root: &Path,
        client: &Keypair,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Vec<u8>> {
        self.fetch_into(Some(root), client, expected, authority)
            .await
    }

    pub fn recover(
        &self,
        root: &Path,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> super::Recovery {
        let Ok(base) = self
            .check_host(expected)
            .and_then(|_| context(expected, authority, self.client))
        else {
            return super::Recovery::Unknown;
        };
        super::Inbox::new(root, self.routed(base)).recover()
    }

    async fn fetch_into(
        &self,
        root: Option<&Path>,
        client: &Keypair,
        expected: &Scope,
        authority: &VerifyingKey,
    ) -> io::Result<Vec<u8>> {
        self.check_host(expected)?;
        if client.public().to_peer_id() != self.client {
            return Err(invalid("private result client differs from pin"));
        }
        let key = self.routed(context(expected, authority, self.client)?);
        let inbox = root.map(|dir| super::Inbox::new(dir, key));
        let request = query(key)?;
        // The OS selects the outgoing interface. The listener checks the
        // observed source address before accepting the pinned Noise peer.
        bounded(EXCHANGE, async {
            dial_at(client, self.host_ip, self.port, self.host)
                .await?
                .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                    receive(&mut stream, request, inbox).await
                })
                .await
        })
        .await
    }
}
