//! Explicit private IPv4 only. Neither endpoint is taken from a received frame.
use super::{Pending, Saved, Scope, VerifyingKey, context, query, receive};
use crate::{
    demo_payload_session::invalid,
    demo_payload_transport::{EXCHANGE, Listener, bounded, dial_at, parse_lan_ip},
};
use libp2p::{PeerId, identity::Keypair};
use sha2::{Digest, Sha256};
use std::{io, net::Ipv4Addr, path::Path};

const PROTOCOL: &str = "/decentralhost/lab/fixed-outcome/lan/1.0.0";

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
        Ok(Pending(listener, saved, PROTOCOL))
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
mod independent_lan {
    use super::*;
    #[test]
    fn rejects_invalid_routes() {
        let h = Keypair::generate_ed25519().public().to_peer_id();
        let c = Keypair::generate_ed25519().public().to_peer_id();
        for bad in [
            "8.8.8.8",
            "127.0.0.1",
            "0.0.0.0",
            "localhost",
            "::1",
            "169.254.1.1",
        ] {
            assert!(Route::new(bad, "10.1.2.3", 47190, h, c).is_err());
            assert!(Route::new("10.1.2.3", bad, 47190, h, c).is_err());
        }
        assert!(Route::new("10.1.2.3", "10.1.2.3", 47190, h, c).is_err());
        assert!(Route::new("10.1.2.3", "10.1.2.4", 0, h, c).is_err());
        assert!(Route::new("10.1.2.3", "10.1.2.4", 47190, h, h).is_err());
    }
    #[test]
    fn route_context_is_ordered_and_separated() {
        let h = Keypair::generate_ed25519().public().to_peer_id();
        let c = Keypair::generate_ed25519().public().to_peer_id();
        let base = [42; 32];
        let r = Route::new("10.1.2.3", "10.1.2.4", 47190, h, c).unwrap();
        let digest = r.routed(base);
        assert_ne!(digest, base);
        assert_ne!(PROTOCOL, super::super::PROTOCOL);
        for (a, b, p) in [
            ("10.1.2.4", "10.1.2.3", 47190),
            ("10.1.2.5", "10.1.2.4", 47190),
            ("10.1.2.3", "10.1.2.5", 47190),
            ("10.1.2.3", "10.1.2.4", 47191),
        ] {
            assert_ne!(digest, Route::new(a, b, p, h, c).unwrap().routed(base));
        }
    }
}

#[cfg(test)]
mod independent_lan_admission {
    use super::super::super::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[tokio::test]
    async fn rejects_before_network_access() {
        let host = Keypair::generate_ed25519();
        let client = Keypair::generate_ed25519();
        let wrong = Keypair::generate_ed25519();
        let (mut scope, authority, _) = restart_fixture();
        scope.peer = host.public().to_peer_id();
        scope.wasm = Sha256::digest(super::super::super::super::build_demo_wasm_app()).into();
        scope.resources = [1000, 512, 0, 0];
        let route = Route::new(
            "10.1.2.3",
            "10.1.2.4",
            47190,
            scope.peer,
            client.public().to_peer_id(),
        )
        .unwrap();
        let root = replay_fixture();
        let err = route
            .bind(root.path(), &host, &scope, &authority)
            .await
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "no verified local response");
        let err = route
            .bind(root.path(), &wrong, &scope, &authority)
            .await
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "result host differs from scope");
        let err = route.fetch(&wrong, &scope, &authority).await.unwrap_err();
        assert_eq!(err.to_string(), "private result client differs from pin");
        let mut foreign = scope.clone();
        foreign.peer = wrong.public().to_peer_id();
        assert_eq!(
            route
                .fetch(&client, &foreign, &authority)
                .await
                .unwrap_err()
                .to_string(),
            "private result host differs from scope"
        );
        let sig = SigningKey::from_bytes(&[12; 32]).sign(&scope.transcript().unwrap());
        let policy = LabHostPolicy {
            approved: true,
            backend_supported: true,
            privacy_satisfied: true,
            maximum_resources: scope.resources,
        };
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
        let response = root
            .path()
            .join(format!(
                "outcome-{}",
                hex::encode(consumption_id(&scope, &authority))
            ))
            .join("response");
        std::fs::write(response, b"corrupt").unwrap();
        assert_eq!(
            route
                .bind(root.path(), &host, &scope, &authority)
                .await
                .err()
                .unwrap()
                .to_string(),
            "no verified local response"
        );
        assert_records(root.path(), 1);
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
            let pending = route
                .bind(root.path(), &key, &scope, &authority)
                .await
                .unwrap();
            println!("READY");
            let result = pending.serve().await;
            if mode == "wrong-noise" {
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
            }
            assert_eq!(snapshot(root.path()), before);
            assert_records(root.path(), 1);
            println!("HOST_PASS unchanged records");
        } else {
            assert_eq!(role, "client");
            let mut go = String::new();
            println!("CLIENT_WAIT");
            std::io::stdin().read_line(&mut go).unwrap();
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
            println!("CLIENT_PASS exact bytes");
        }
    }
}
