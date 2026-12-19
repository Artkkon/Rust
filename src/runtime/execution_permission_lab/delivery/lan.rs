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
        let mode = std::env::var("DH_LAN_MODE").unwrap_or_else(|_| "positive".into());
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
            if mode == "after-ack" {
                match result {
                    Ok(_) => println!("HOST_ACKNOWLEDGED"),
                    Err(err) => println!("HOST_NOT_ACKNOWLEDGED {:?}", err.kind()),
                }
            } else if mode == "disconnect" {
                let err = result.unwrap_err();
                println!("HOST_NOT_ACKNOWLEDGED {:?}", err.kind());
            } else if mode == "wrong-noise" {
                let err = result.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(err.to_string(), "DHPF Noise peer differs from local pin");
                println!("HOST_REJECTED wrong Noise peer");
            } else if mode == "wrong-source" {
                let err = result.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert_eq!(
                    err.to_string(),
                    "DHPF TCP source differs from local address pin"
                );
                println!("HOST_REJECTED wrong TCP source");
            } else {
                result.unwrap();
                println!("HOST_ACKNOWLEDGED");
            }
            let after = snapshot(root.path());
            if mode == "positive" {
                assert_eq!(
                    route.history(root.path(), &scope, &authority),
                    super::super::History::AcknowledgedAtLeastOnce
                );
                assert_eq!(after.len(), before.len() + 1);
                assert!(before.iter().all(|entry| after.contains(entry)));
                assert_eq!(snapshot(root.path()), after);
                println!("HOST_HISTORY_PERSISTED");
            } else if mode == "disconnect" {
                assert_eq!(
                    route.history(root.path(), &scope, &authority),
                    super::super::History::Unknown
                );
                assert_eq!(after, before);
                println!("HOST_HISTORY_UNKNOWN");
            } else {
                panic!("unsupported history experiment mode");
            }
            assert_records(root.path(), 1);
            println!("HOST_PASS original records unchanged");
        } else {
            assert_eq!(role, "client");
            let mut go = String::new();
            println!("CLIENT_WAIT");
            std::io::stdin().read_line(&mut go).unwrap();
            if mode == "disconnect" || mode == "after-ack" {
                let after_ack = mode == "after-ack";
                use futures::{AsyncReadExt, AsyncWriteExt};
                let request = query(route.routed(context(&scope, &authority, c).unwrap())).unwrap();
                let result = bounded(EXCHANGE, async {
                    dial_at(&key, route.host_ip, route.port, h)
                        .await?
                        .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                            stream.write_all(&request).await?;
                            stream.flush().await?;
                            let mut echo = [0; 64];
                            stream.read_exact(&mut echo).await?;
                            assert_eq!(echo, request);
                            let mut bytes = vec![0; RESPONSE.len()];
                            stream.read_exact(&mut bytes).await?;
                            assert_eq!(bytes, RESPONSE);
                            let mut nonce = [0; 32];
                            stream.read_exact(&mut nonce).await?;
                            assert_ne!(nonce, [0; 32]);
                            if after_ack {
                                let ack = super::super::receipt(&request, &bytes, &nonce);
                                stream.write_all(&ack).await?;
                                stream.close().await?;
                                println!("CLIENT_ACK_SENT_NO_CONFIRMATION_READ");
                            } else {
                                println!("CLIENT_DISCONNECT_BEFORE_ACK");
                            }
                            Err::<(), _>(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "intentional test disconnect",
                            ))
                        })
                        .await
                })
                .await;
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
                return;
            }
            if mode == "wrong-source" {
                let result = route.fetch(&key, &scope, &authority).await;
                assert!(result.is_err());
                println!("CLIENT_REJECTED no response");
                return;
            }
            if mode == "wrong-noise" {
                let wrong = Keypair::generate_ed25519();
                let request = query(route.routed(context(&scope, &authority, c).unwrap())).unwrap();
                let result = bounded(EXCHANGE, async {
                    dial_at(&wrong, route.host_ip, route.port, h)
                        .await?
                        .exchange_protocol(PROTOCOL, |mut stream, _, _| async move {
                            receive(&mut stream, request).await
                        })
                        .await
                })
                .await;
                assert!(result.is_err());
                println!("CLIENT_REJECTED no response");
                return;
            }
            assert_eq!(
                route.fetch(&key, &scope, &authority).await.unwrap(),
                RESPONSE
            );
            println!("CLIENT_PASS exact bytes and final confirmation");
        }
    }
}
