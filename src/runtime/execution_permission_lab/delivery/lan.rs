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

#[cfg(test)]
mod independent_route_recovery {
    use super::super::super::restart_fixture;
    use super::super::{Inbox, RESPONSE, Recovery, confirmation, receipt};
    use super::*;

    #[tokio::test]
    async fn recovery_is_bound_to_ordered_route() {
        let root = crate::owner_file_access::private_test_dir();
        let (mut scope, authority, _) = restart_fixture();
        scope.wasm = Sha256::digest(crate::runtime::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let host = scope.peer;
        let client = Keypair::generate_ed25519().public().to_peer_id();
        let route = Route::new("10.20.30.1", "10.20.30.2", 47190, host, client).unwrap();
        let key = route.routed(context(&scope, &authority, client).unwrap());
        assert_eq!(
            route.recover(root.path(), &scope, &authority),
            Recovery::Unknown
        );
        let q = query(key).unwrap();
        let nonce = [9; 32];
        Inbox::new(root.path(), key)
            .save(RESPONSE)
            .await
            .unwrap()
            .confirm(q, nonce, confirmation(&receipt(&q, RESPONSE, &nonce)))
            .await
            .unwrap();
        let snapshot = || {
            let mut entries: Vec<_> = std::fs::read_dir(root.path())
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    (
                        p.clone(),
                        std::fs::read(&p).unwrap(),
                        std::fs::metadata(&p).unwrap().modified().unwrap(),
                    )
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        };
        let before = snapshot();
        assert_eq!(before.len(), 2);
        for (h, c, p) in [
            ("10.20.30.3", "10.20.30.2", 47190),
            ("10.20.30.1", "10.20.30.3", 47190),
            ("10.20.30.2", "10.20.30.1", 47190),
            ("10.20.30.1", "10.20.30.2", 47191),
        ] {
            let other = Route::new(h, c, p, host, client).unwrap();
            assert_eq!(
                other.recover(root.path(), &scope, &authority),
                Recovery::Unknown
            );
        }
        let foreign = Keypair::generate_ed25519().public().to_peer_id();
        let other = Route::new("10.20.30.1", "10.20.30.2", 47190, host, foreign).unwrap();
        assert_eq!(
            other.recover(root.path(), &scope, &authority),
            Recovery::Unknown
        );
        assert_eq!(
            super::super::recover(root.path(), client, &scope, &authority),
            Recovery::Unknown
        );
        assert_eq!(
            route.recover(root.path(), &scope, &authority),
            Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec())
        );
        assert_eq!(snapshot(), before);
    }
}

#[cfg(test)]
mod physical_lan {
    use super::super::super::*;
    use super::super::RESPONSE;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[tokio::test]
    #[ignore = "explicit operator-approved two-machine experiment"]
    async fn physical_delivery() {
        let role = std::env::var("DH_LAN_ROLE").unwrap();
        let key = Keypair::generate_ed25519();
        let local = key.public().to_peer_id();
        println!("LOCAL_PUBLIC_PEER={local}");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let remote: PeerId = line.trim().parse().unwrap();
        let (h, c) = if role == "host" {
            (local, remote)
        } else {
            (remote, local)
        };
        let host_ip = std::env::var("DH_LAN_HOST_IP").unwrap();
        let client_ip = std::env::var("DH_LAN_CLIENT_IP").unwrap();
        let port = std::env::var("DH_LAN_PORT").unwrap().parse().unwrap();
        let route = Route::new(&host_ip, &client_ip, port, h, c).unwrap();
        let (mut scope, authority, _) = restart_fixture();
        scope.peer = h;
        scope.wasm = Sha256::digest(super::super::super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        if role == "host" {
            let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
            let policy = LabHostPolicy {
                approved: true,
                backend_supported: true,
                privacy_satisfied: true,
                maximum_resources: scope.resources,
            };
            let root = replay_fixture();
            let worker = crate::owner_file_access::private_test_dir();
            let registry = LabRegistry::default();
            assert_eq!(
                run_fixed_demo(
                    root.path(),
                    worker.path(),
                    &scope,
                    &scope,
                    &authority,
                    &sig,
                    || Ok(100),
                    &policy,
                    |id| registry.claim(id)
                ),
                Ok(super::super::super::super::worker_lab::Outcome::Completed)
            );
            fn snapshot(p: &Path) -> Vec<(std::path::PathBuf, Vec<u8>, std::time::SystemTime)> {
                let mut out = Vec::new();
                for e in std::fs::read_dir(p).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        out.extend(snapshot(&p));
                    } else {
                        out.push((
                            p.clone(),
                            std::fs::read(&p).unwrap(),
                            std::fs::metadata(&p).unwrap().modified().unwrap(),
                        ));
                    }
                }
                out.sort_by(|a, b| a.0.cmp(&b.0));
                out
            }
            let before = snapshot(root.path());
            assert_eq!(
                route.history(root.path(), &scope, &authority),
                super::super::History::Unknown
            );
            let pending = route
                .bind(root.path(), &key, &scope, &authority)
                .await
                .unwrap();
            println!("READY");
            let result = pending.serve().await;

            result.unwrap();
            let after = snapshot(root.path());
            assert_eq!(after.len(), before.len() + 1);
            assert!(before.iter().all(|e| after.contains(e)));
            assert_records(root.path(), 1);
            drop(worker);
            drop(root);
            println!("HOST_PASS original records unchanged; temporary host data removed");
        } else {
            assert_eq!(role, "client");
            let inbox = crate::owner_file_access::private_test_dir();
            assert_eq!(
                route.recover(inbox.path(), &scope, &authority),
                super::super::Recovery::Unknown
            );
            println!("CLIENT_WAIT");
            let mut go = String::new();
            std::io::stdin().read_line(&mut go).unwrap();
            assert_eq!(
                route
                    .fetch_saved(inbox.path(), &key, &scope, &authority)
                    .await
                    .unwrap(),
                RESPONSE
            );
            let snapshot = || {
                let mut entries: Vec<_> = std::fs::read_dir(inbox.path())
                    .unwrap()
                    .map(|e| {
                        let p = e.unwrap().path();
                        (
                            p.clone(),
                            std::fs::read(&p).unwrap(),
                            std::fs::metadata(&p).unwrap().modified().unwrap(),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                entries
            };
            let before = snapshot();
            assert_eq!(before.len(), 2);
            println!("CLIENT_SAVED_WAIT_HOST_EXIT");
            go.clear();
            std::io::stdin().read_line(&mut go).unwrap();
            assert_eq!(go.trim(), "HOST_EXITED");
            for _ in 0..2 {
                assert_eq!(
                    route.recover(inbox.path(), &scope, &authority),
                    super::super::Recovery::ConfirmedAtLeastOnce(RESPONSE.to_vec())
                );
                assert_eq!(snapshot(), before);
            }
            println!("CLIENT_PASS offline recovery exact bytes unchanged files");
        }
    }
}
