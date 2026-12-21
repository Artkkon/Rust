use super::super::{build_hosting_swarm, HostingBehaviour};
use super::*;
use crate::economy::{HostOffer, ProtocolEconomicPolicy};
use ed25519_dalek::SigningKey;
use libp2p::kad::store::RecordStore;
use std::fs;

fn sealed() -> SealedWorkload {
    let key: [u8; 32] = rand::random();
    SealedWorkload::seal_for_tenant(&key, b"epoch-1", b"synthetic demo", 256).unwrap()
}

fn args(w: &SealedWorkload) -> Vec<String> {
    format!("12001 /ip4/127.0.0.1/tcp/12002/p2p/{} demo-reprovide --bind 127.0.0.1 --host {} --client {} --slot {} --sha256 {}",
        PeerId::random(),PeerId::random(),PeerId::random(),w.blind_slot_id,hex::encode(Sha256::digest(serde_json::to_vec(w).unwrap())))
    .split_whitespace().map(str::to_owned).collect()
}

fn file(base: &Path, w: &SealedWorkload) -> std::path::PathBuf {
    let path =
        base.join(SealedWorkload::stored_path(&w.blind_slot_id, WorkloadNamespace::Demo).unwrap());
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_vec(w).unwrap()).unwrap();
    path
}

#[test]
fn explicit_pins_and_private_endpoints_are_mandatory() {
    let valid = args(&sealed());
    let a = Approval::parse(&valid).unwrap();
    let mut lan = valid.clone();
    lan[4] = "192.168.10.3".into();
    lan[1] = format!("/ip4/192.168.10.4/tcp/12002/p2p/{}", a.seed);
    assert!(Approval::parse(&lan).is_ok());
    for (i, s) in [
        (0, "0"),
        (0, "bad"),
        (1, "/ip4/127.0.0.1/tcp/12002"),
        (1, &lan[1]),
        (4, "0.0.0.0"),
        (4, "203.0.113.8"),
        (5, "--client"),
        (6, &valid[8]),
        (8, &a.seed.to_string()),
        (10, "../demo"),
        (12, &"0".repeat(64)),
        (10, &"a".repeat(63)),
        (10, &"A".repeat(64)),
    ] {
        let mut bad = valid.clone();
        bad[i] = s.to_owned();
        assert!(
            Approval::parse(&bad).is_err(),
            "unexpected approval for field {i}"
        );
    }
    for n in 0..valid.len() {
        assert!(Approval::parse(&valid[..n]).is_err());
    }
    let mut extra = valid;
    extra.push("--force".into());
    assert!(Approval::parse(&extra).is_err());
}

#[test]
fn sender_reference_is_immutable_and_must_match_both_slot_and_discovery_key() {
    let tmp = owner_file_access::private_test_dir();
    let dir = tmp.path().join("owner");
    owner_file_access::init_private_directory(&dir).unwrap();
    let path = dir.join("approved.pin");
    let w = sealed();
    save_reference(&path, &w).unwrap();
    let saved = fs::read(&path).unwrap();
    assert!(save_reference(&path, &sealed()).is_err());
    assert_eq!(fs::read(&path).unwrap(), saved);
    let r = Reference::read(&path).unwrap();
    assert!(r.matches(&w));
    assert!(!r.matches(&sealed()));
    let mut argv = args(&w);
    argv.truncate(9);
    argv.extend(["--pin".into(), path.to_str().unwrap().into()]);
    let mut a = Approval::parse(&argv).unwrap();
    file(tmp.path(), &w);
    assert!(a.load(a.host, tmp.path()).is_ok());
    a.discovery.as_mut().unwrap()[0] ^= 1;
    assert!(a.load(a.host, tmp.path()).is_err());
    let wrong = tmp.path().join("wrong");
    for invalid in [
        vec![0; 257],
        saved[..saved.len() - 1].to_vec(),
        [saved, b"\n".to_vec()].concat(),
    ] {
        fs::write(&wrong, invalid).unwrap();
        assert!(Reference::read(&wrong).is_err());
    }
}

#[test]
fn no_fallback_to_a_different_host_slot_or_file() {
    let tmp = tempfile::tempdir().unwrap();
    let w = sealed();
    let mut a = Approval::parse(&args(&w)).unwrap();
    assert!(a.load(a.host, tmp.path()).is_err());
    let path = file(tmp.path(), &w);
    assert!(a.load(a.client, tmp.path()).is_err());
    a.digest[0] ^= 1;
    assert!(a.load(a.host, tmp.path()).is_err());
    a.digest[0] ^= 1;
    let s = a.load(a.host, tmp.path()).unwrap();
    assert_eq!(
        s.key(),
        RecordKey::new(&super::super::workload_dht_record_key(
            &w,
            WorkloadNamespace::Demo
        ))
    );
    assert_ne!(s.key(), RecordKey::new(&w.rendezvous_key));
    let other = sealed();
    let replaced = serde_json::to_vec(&other).unwrap();
    fs::write(&path, &replaced).unwrap();
    a.digest = Sha256::digest(&replaced).into();
    assert!(a.load(a.host, tmp.path()).is_err());
    // Changes to the disk cannot change the approved in-memory response.
    assert_eq!(s.workload.ciphertext, w.ciphertext);
    for bytes in [
        vec![b'a'; MAX_FILE + 1],
        b"bad json".to_vec(),
        [serde_json::to_vec(&w).unwrap(), b" ".to_vec()].concat(),
    ] {
        fs::write(&path, &bytes).unwrap();
        a.digest = Sha256::digest(&bytes).into();
        assert!(a.load(a.host, tmp.path()).is_err());
    }
}

#[test]
fn independent_digest_cannot_enable_state_or_change_the_demo_profile() {
    let tmp = tempfile::tempdir().unwrap();
    for change in [
        (|w: &mut SealedWorkload| w.state_seq = 1) as fn(&mut SealedWorkload),
        |w| w.state_nonce = Some([0; 12]),
        |w| w.encrypted_state = Some(vec![]),
        |w| w.privacy_profile = PrivacyProfile::Confidential,
        |w| w.privacy_profile = PrivacyProfile::Preferred,
        |w| w.capabilities.stateful_db = true,
        |w| w.capabilities.allow_outbound_net = true,
        |w| w.capabilities.execution_mode = ExecutionMode::AlwaysOnWorker,
        |w| w.rendezvous_key[0] ^= 1,
        |w| w.ciphertext.truncate(15),
    ] {
        let mut w = sealed();
        change(&mut w);
        let a = Approval::parse(&args(&w)).unwrap();
        file(tmp.path(), &w);
        assert!(a.load(a.host, tmp.path()).is_err());
    }
}

#[test]
fn only_the_approved_client_can_read_the_exact_demo_slot() {
    let w = sealed();
    let a = Approval::parse(&args(&w)).unwrap();
    let s = Snapshot {
        workload: w.clone(),
        client: a.client,
    };
    let read = HostRpcRequest::DemoFetchSealed {
        blind_slot_id: a.slot.clone(),
    };
    assert!(s.authorized(a.client, &read));
    assert!(!s.authorized(a.seed, &read));
    assert!(!s.authorized(PeerId::random(), &read));
    for r in [
        HostRpcRequest::FetchSealed {
            blind_slot_id: a.slot.clone(),
        },
        HostRpcRequest::DemoFetchSealed {
            blind_slot_id: sealed().blind_slot_id,
        },
        HostRpcRequest::DemoDeploySealed(w),
        HostRpcRequest::DemoSyncEncryptedState {
            blind_slot_id: a.slot,
            new_seq: 1,
            new_nonce: [1; 12],
            new_encrypted_state: vec![0; 32],
        },
    ] {
        assert!(!s.authorized(a.client, &r));
    }
}

#[tokio::test]
async fn stale_publication_cannot_complete_a_new_attempt() {
    let w = sealed();
    let a = Approval::parse(&args(&w)).unwrap();
    let key = Snapshot {
        workload: w,
        client: a.client,
    }
    .key();
    let mut kad = kad::Behaviour::new(a.host, MemoryStore::new(a.host));
    let mut p = Publication::default();
    p.tick(&mut kad, &key, Instant::now());
    assert!(p.pending.is_none());
    p.connected(&mut kad, &a);
    p.tick(&mut kad, &key, Instant::now());
    let stale = p.pending.unwrap();
    p.disconnected(&mut kad, &key);
    assert!(kad.store_mut().providers(&key).is_empty());
    p.connected(&mut kad, &a);
    let now = Instant::now();
    p.tick(&mut kad, &key, now);
    let current = p.pending.unwrap();
    assert_ne!(stale, current);
    p.result(stale, true, now);
    assert_eq!(p.pending, Some(current));
    p.result(current, false, now);
    p.tick(&mut kad, &key, now + Duration::from_secs(29));
    assert!(p.pending.is_none());
    p.tick(&mut kad, &key, now + Duration::from_secs(30));
    assert!(p.pending.is_some());
}

// Keep the seed alive while the independent client only knows its address.
// No address or provider entry for the serving host is injected into the client.
async fn start_seed(key: Keypair, listen: Multiaddr) -> Swarm<HostingBehaviour> {
    let mut node = build_hosting_swarm(key).await.unwrap();
    node.listen_on(listen.clone()).unwrap();
    loop {
        match node.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                assert_eq!(address, listen);
                node.add_external_address(address);
                return node;
            }
            SwarmEvent::ListenerClosed { .. } => panic!("cannot bind clean seed"),
            _ => {}
        }
    }
}

async fn observe(
    mut seed: Swarm<HostingBehaviour>,
    client: Keypair,
    a: &Approval,
    snapshot: &Snapshot,
) {
    let key = snapshot.key();
    let mut interval = tokio::time::interval(Duration::from_millis(50));
    loop {
        tokio::select! {
            _=seed.select_next_some()=>{}
            _=interval.tick()=>{
                if seed.behaviour_mut().kademlia.store_mut().providers(&key).iter()
                    .any(|p|p.provider==a.host && !p.addresses.is_empty()){
                    break
                }
            }
        }
    }
    println!("seed received provider record");
    let expected = Reference::from_workload(&snapshot.workload).unwrap();
    tokio::select! {
        _=async {loop{seed.select_next_some().await;}}=>unreachable!(),
        result=probe(client,a.bootstrap.clone(),a.seed,a.host,&expected)=>{
            result.unwrap();
            println!("cold observer discovered provider and verified exact ciphertext");
        }
    }
}

#[tokio::test]
async fn cold_bootstrap_learns_the_pinned_provider_again_and_an_untaught_client_fetches() {
    let host = Keypair::generate_ed25519();
    let client = Keypair::generate_ed25519();
    let seed = Keypair::generate_ed25519();
    let tmp = tempfile::tempdir().unwrap();
    let w = sealed();
    let path = file(tmp.path(), &w);
    let bind = || std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let one = bind();
    let two = bind();
    let mut argv = args(&w);
    argv[0] = one.local_addr().unwrap().port().to_string();
    let listen: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", two.local_addr().unwrap().port())
        .parse()
        .unwrap();
    argv[1] = listen
        .clone()
        .with(Protocol::P2p(seed.public().to_peer_id()))
        .to_string();
    argv[6] = host.public().to_peer_id().to_string();
    argv[8] = client.public().to_peer_id().to_string();
    let a = Approval::parse(&argv).unwrap();
    let snapshot = a.load(host.public().to_peer_id(), tmp.path()).unwrap();
    let swarm = build(host, &a).unwrap();
    // Never use the real node state or its ledger.
    let billing = SigningKey::generate(&mut rand_crypto::rng());
    let reply = |w: &SealedWorkload| {
        let receipt = ServiceReceipt::issue(
            &billing,
            &HostOffer::new_default(1),
            &ProtocolEconomicPolicy::default(),
            &w.blind_slot_id,
            "SERVE",
            w.ciphertext.len(),
            0,
            0,
        );
        HostRpcResponse::WorkloadData {
            workload: w.clone(),
            receipt,
        }
    };
    drop((one, two));
    let exercise = async {
        for round in 1..=2 {
            let fresh = start_seed(seed.clone(), listen.clone()).await;
            tokio::time::timeout(
                Duration::from_secs(17),
                observe(fresh, client.clone(), &a, &snapshot),
            )
            .await
            .unwrap_or_else(|_| panic!("missing external observation in round {round}"));
        }
    };
    tokio::select! {
        result=serve(swarm,&a,&snapshot,reply,std::future::pending())=>panic!("recovery ended: {result:?}"),
        result=tokio::time::timeout(Duration::from_secs(40),exercise)=>result.unwrap(),
    }
    assert_eq!(fs::read(path).unwrap(), serde_json::to_vec(&w).unwrap());
}
