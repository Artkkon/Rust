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
        self.check_host(expected)?;
        if client.public().to_peer_id() != self.client {
            return Err(invalid("private result client differs from pin"));
        }
        let request = query(self.routed(context(expected, authority, self.client)?))?;
        // The OS selects the outgoing interface. The listener checks the
        // observed source address before accepting the pinned Noise peer.
        bounded(EXCHANGE, async {
            dial_at(client, self.host_ip, self.port, self.host)
                .await?
                .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                    receive(&mut stream, request).await
                })
                .await
        })
        .await
    }
}

#[cfg(test)]
mod independent_route_history {
    use super::super::super::restart_fixture;
    use super::super::{History, RESPONSE, history::Slot, receipt};
    use super::*;

    #[tokio::test]
    async fn history_is_bound_to_ordered_route() {
        let root = crate::owner_file_access::private_test_dir();
        let (mut scope, authority, _) = restart_fixture();
        scope.wasm = Sha256::digest(crate::runtime::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let host = scope.peer;
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let route = Route::new("10.20.30.1", "10.20.30.2", 47190, host, client).unwrap();
        let base = context(&scope, &authority, client).unwrap();
        let key = route.routed(base);
        assert_eq!(
            route.history(root.path(), &scope, &authority),
            History::Unknown
        );
        let q = query(key).unwrap();
        let nonce = [9; 32];
        Slot::new(root.path(), key)
            .record(q, nonce, receipt(&q, RESPONSE, &nonce))
            .await
            .unwrap();
        assert_eq!(
            route.history(root.path(), &scope, &authority),
            History::AcknowledgedAtLeastOnce
        );
        for (h, c, p) in [
            ("10.20.30.3", "10.20.30.2", 47190),
            ("10.20.30.1", "10.20.30.3", 47190),
            ("10.20.30.2", "10.20.30.1", 47190),
            ("10.20.30.1", "10.20.30.2", 47191),
        ] {
            let other = Route::new(h, c, p, host, client).unwrap();
            assert_eq!(
                other.history(root.path(), &scope, &authority),
                History::Unknown
            );
        }
        assert_eq!(
            super::super::history(root.path(), client, &scope, &authority),
            History::Unknown
        );
        let path = root.path().join(format!("{}.dhack", hex::encode(key)));
        let bytes = std::fs::read(&path).unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            route.history(root.path(), &scope, &authority),
            History::AcknowledgedAtLeastOnce
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
    }
}
