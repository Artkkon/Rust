//! Isolated QUIC Circuit Relay A/B delivery lab, synthetic data only.
use futures::StreamExt;
use libp2p::{
    core::ConnectedPoint,
    identity::Keypair,
    multiaddr::Protocol,
    noise, relay,
    request_response::{self as rr, ProtocolSupport},
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        ConnectionId, NetworkBehaviour, SwarmEvent,
    },
    yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    io::Write,
    path::Path,
    time::Duration,
};
#[derive(Debug, Serialize, Deserialize)]
struct Data {
    id: u64,
    bytes: Vec<u8>,
    digest: [u8; 32],
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Ack {
    id: u64,
    digest: [u8; 32],
    duplicate: bool,
}
#[derive(NetworkBehaviour)]
struct Behaviour {
    client: relay::client::Behaviour,
    server: relay::Behaviour,
    data: rr::cbor::Behaviour<Data, Ack>,
}
fn payload(id: u64) -> Data {
    let bytes: Vec<u8> = (0..32768)
        .map(|i| ((i * 17 + id as usize * 29) % 251) as u8)
        .collect();
    let digest = Sha256::digest(&bytes).into();
    Data { id, bytes, digest }
}
fn arg(k: &str) -> String {
    env::var(k).expect(k)
}
fn addr(s: &str) -> Multiaddr {
    let a: Multiaddr = s.parse().unwrap();
    assert!(
        matches!(a.iter().collect::<Vec<_>>().as_slice(),[Protocol::Ip4(ip),Protocol::Udp(p),Protocol::QuicV1] if !ip.is_unspecified()&&!ip.is_multicast()&&*p>=1024)
    );
    a
}
// A per-operation record is both the synthetic effect and the deduplication marker.
// Committed records fail closed; an exact interrupted staging prefix is quarantined.
fn record(peer: PeerId, id: u64) -> Vec<u8> {
    let d = payload(id);
    let mut b = peer.to_bytes();
    b.extend(id.to_be_bytes());
    b.extend(d.digest);
    b.extend(d.bytes);
    b
}
fn commit(p: &Path, b: &[u8]) {
    let staged = p.with_extension("stage");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .unwrap();
    if p.file_name().and_then(|n| n.to_str()) == Some("op-2.bin")
        && env::var("LAB_WINDOW").as_deref() == Ok("partial")
        && env::var("LAB_RECOVER").as_deref() != Ok("1")
    {
        assert!(b.len() > 1024);
        f.write_all(&b[..1024]).unwrap();
        // Keep the handle open and stop between the two writes. The controller
        // terminates this exact process. No sync, completion or ACK occurs.
        println!(
            "PARTIAL_WRITE_READY pid={} bytes=1024 expected={}",
            std::process::id(),
            b.len()
        );
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    f.write_all(b).unwrap();
    f.sync_all().unwrap();
    drop(f);
    assert_eq!(fs::read(&staged).unwrap(), b);
    fs::hard_link(&staged, p).unwrap();
    if p.file_name().and_then(|n| n.to_str()) == Some("op-2.bin")
        && env::var("LAB_WINDOW").as_deref() == Ok("published")
        && env::var("LAB_RECOVER").as_deref() != Ok("1")
    {
        assert_eq!(fs::read(p).unwrap(), b);
        println!(
            "PUBLISHED_BEFORE_ACK pid={} bytes={}",
            std::process::id(),
            b.len()
        );
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    fs::remove_file(&staged).unwrap();
    assert_eq!(fs::read(p).unwrap(), b);
    if p.file_name().and_then(|n| n.to_str()) == Some("op-2.bin")
        && env::var("LAB_RECOVER").as_deref() == Ok("1")
        && env::var("LAB_POST_RECOVERY_CRASH").as_deref() == Ok("1")
    {
        println!("POST_RECOVERY_COMMIT_BEFORE_ACK pid={} bytes={}", std::process::id(), b.len());
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
// Optional read distinguishes absence from other I/O errors.
fn optional(p: &Path) -> Result<Option<Vec<u8>>, &'static str> {
    match fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("RECORD_READ"),
    }
}
// Controlled crash points only in the offline test recovery process.
fn recovery_pause(point: &str) {
    if env::var("LAB_RECOVERY_FAULT").as_deref() == Ok(point) {
        assert_eq!(env::var("LAB_INSPECT").as_deref(), Ok("1"));
        println!("RECOVERY_PAUSED point={point} pid={}", std::process::id());
        std::io::stdout().flush().unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
fn load_records(dir: &Path, peer: PeerId) -> Result<HashMap<u64, [u8; 32]>, &'static str> {
    let mut saved = HashMap::new();
    let first = record(peer, 1);
    if optional(&dir.join("op-1.bin"))?.as_deref() != Some(&first[..]) {
        return Err("RECORD1_CONTENT");
    }
    saved.insert(1, payload(1).digest);
    let expected = record(peer, 2);
    let path = dir.join("op-2.bin");
    let stage = path.with_extension("stage");
    let quarantine = path.with_extension("interrupted");
    let committed = optional(&path)?;
    let staged = optional(&stage)?;
    let interrupted = optional(&quarantine)?;
    if interrupted
        .as_ref()
        .is_some_and(|b| b.len() != 1024 || !expected.starts_with(b))
    {
        return Err("QUARANTINE_CONTENT");
    }
    match committed {
        Some(bytes) => {
            if bytes != expected {
                return Err("RECORD2_CONTENT");
            }
            if let Some(b) = staged {
                if b != expected {
                    return Err("PUBLISHED_STAGE_CONTENT");
                }
                fs::remove_file(&stage).map_err(|_| "STAGE_REMOVE")?;
                println!("PUBLISHED_STAGE_CLEANED");
            }
            saved.insert(2, payload(2).digest);
        }
        None => {
            if let Some(b) = staged {
                if b.len() != 1024 || !expected.starts_with(&b) {
                    return Err("STAGE_CONTENT");
                }
                if interrupted.is_none() {
                    fs::hard_link(&stage, &quarantine).map_err(|_| "QUARANTINE_LINK")?;
                    recovery_pause("link");
                }
                fs::remove_file(&stage).map_err(|_| "QUARANTINE_REMOVE")?;
                recovery_pause("unlink");
                println!("QUARANTINED_UNCOMMITTED bytes=1024");
            } else if interrupted.is_none() {
                return Err("RECORD2_AND_EVIDENCE_MISSING");
            } else {
                println!("QUARANTINE_ALREADY_PRESENT");
            }
        }
    }
    Ok(saved)
}
fn reject(reason: &str) -> ! {
    println!("REJECT {reason}");
    std::io::stdout().flush().unwrap();
    std::process::exit(87)
}
fn replay() -> Data {
    let mut d = payload(2);
    d.bytes[0] ^= 1;
    d.digest = Sha256::digest(&d.bytes).into();
    d
}
fn exists(p: &str) -> bool {
    Path::new(p).exists()
}
#[tokio::main]
async fn main() {
    tokio::time::timeout(Duration::from_secs(240), run())
        .await
        .expect("lab deadline");
}
async fn run() {
    let role = arg("LAB_ROLE");
    assert!(["A", "B", "send", "receive"].contains(&role.as_str()));
    let server = role == "A" || role == "B";
    let listen = addr(&arg("LAB_LISTEN"));
    let wan = addr(&arg("LAB_WAN"));
    let pins = arg("LAB_PINS");
    let stop = arg("LAB_STOP");
    let go = arg("LAB_GO");
    let recovering = role == "receive" && env::var("LAB_RECOVER").as_deref() == Ok("1");
    assert!((recovering || !exists(&pins)) && !exists(&stop) && !exists(&go));
    let state = if role == "receive" {
        Some(std::path::PathBuf::from(arg("LAB_STATE")))
    } else {
        None
    };
    let retry = arg("LAB_RETRY");
    let reconnect = arg("LAB_RECONNECT");
    let key = if let Some(dir) = &state {
        let path = dir.join("identity.key");
        if recovering {
            Keypair::from_protobuf_encoding(&fs::read(path).unwrap()).unwrap()
        } else {
            fs::create_dir(dir).unwrap();
            let key = Keypair::generate_ed25519();
            commit(&path, &key.to_protobuf_encoding().unwrap());
            key
        }
    } else {
        Keypair::generate_ed25519()
    };
    let me = key.public().to_peer_id();
    println!("IDENTITY {role} {me}");
    let mut roster: HashMap<String, (PeerId, Option<Multiaddr>)> = HashMap::new();
    loop {
        if let Ok(s) = fs::read_to_string(&pins) {
            for l in s.lines() {
                let x: Vec<_> = l.split_whitespace().collect();
                assert_eq!(x.len(), 3);
                let p: PeerId = x[1].parse().unwrap();
                assert_ne!(p, me);
                assert!(roster
                    .insert(
                        x[0].into(),
                        (p, if x[2] == "-" { None } else { Some(addr(x[2])) })
                    )
                    .is_none());
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(roster.len(), 3);
    assert_eq!(
        roster.values().map(|x| x.0).collect::<HashSet<_>>().len(),
        3
    );
    for n in ["A", "B", "send", "receive"] {
        assert_eq!(roster.contains_key(n), n != role);
    }
    let allowed = if server {
        vec!["send", "receive"]
    } else if recovering {
        vec!["B"]
    } else {
        vec!["A", "B"]
    };
    let direct: HashMap<PeerId, Multiaddr> = allowed
        .iter()
        .map(|n| (roster[*n].0, roster[*n].1.clone().unwrap()))
        .collect();
    let window = arg("LAB_WINDOW");
    assert!(window == "partial" || window == "published");
    let altered = false;
    let post_crash = env::var("LAB_POST_RECOVERY_CRASH").as_deref() == Ok("1");
    let mut saved = if recovering {
        match load_records(state.as_ref().unwrap(), roster["send"].0) {
            Ok(v) => {
                println!("RECOVERED records={}", v.len());
                v
            }
            Err(e) => reject(e),
        }
    } else {
        HashMap::new()
    };
    let recovered_count = saved.len();
    if env::var("LAB_INSPECT").as_deref() == Ok("1") {
        assert!(recovering);
        assert_eq!(
            recovered_count,
            arg("LAB_EXPECT_RECORDS").parse::<usize>().unwrap()
        );
        println!("INSPECT_PASS records={recovered_count}");
        return;
    }
    let expected_recovered = if window == "partial" && env::var("LAB_FINAL_RECOVERY").as_deref() != Ok("1") { 1 } else { 2 };
    if recovering {
        assert_eq!(recovered_count, expected_recovered);
    }
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, client| Behaviour {
            client,
            server: relay::Behaviour::new(
                me,
                relay::Config {
                    max_reservations: if server { 1 } else { 0 },
                    max_circuits: if server { 1 } else { 0 },
                    max_circuit_bytes: 512 * 1024,
                    ..Default::default()
                },
            ),
            data: rr::cbor::Behaviour::new(
                [(
                    StreamProtocol::new("/dh/test/recovery-crash-quic/1"),
                    ProtocolSupport::Full,
                )],
                rr::Config::default().with_request_timeout(Duration::from_secs(60)),
            ),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(180)))
        .build();
    if server {
        swarm.add_external_address(wan);
    }
    swarm.listen_on(listen.clone()).unwrap();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut live = HashSet::new();
    let mut ready = false;
    let mut reservations = HashSet::new();
    let mut connections = HashMap::<ConnectionId, String>::new();

    let mut attempts = 0;
    let mut new_commits = 0;
    let mut reconnected = false;
    let mut reservation_count = 0;
    let mut phase = 0;
    let mut pending = None;
    let mut ack2_sent = false;
    let mut circuits = 0;
    let other = if server {
        None
    } else {
        Some(roster[if role == "send" { "receive" } else { "send" }].0)
    };
    let circuit_addr = |r: &str| {
        roster[r]
            .1
            .clone()
            .unwrap()
            .with(Protocol::P2p(roster[r].0))
            .with(Protocol::P2pCircuit)
    };
    loop {
        tokio::select! {
        _=tick.tick()=>{
        if server&&exists(&stop){assert_eq!(circuits,if role=="B"&&post_crash{2}else{1});if role=="B"&&post_crash{assert_eq!(reservation_count,3);}println!("RELAY_STOP {role} circuits={circuits}");return}
        if !server&&role=="receive"&&exists(&stop){assert!(recovering);assert_eq!(attempts,2);assert_eq!(new_commits,2-recovered_count);assert_eq!(saved.len(),2);assert!(ack2_sent);assert_eq!(saved[&1],payload(1).digest);assert_eq!(saved[&2],payload(2).digest);println!("RECEIVER_PASS recovered={recovered_count} attempts_after_restart=2 new_commits={new_commits} duplicates={}",attempts-new_commits);return}
        if role=="send"&&phase==0&&live.len()==2&&exists(&go){phase=1;swarm.dial(circuit_addr("A").with(Protocol::P2p(other.unwrap()))).unwrap();}
        if role=="B"&&!reconnected&&reservation_count<2&&exists(&reconnect)&&!live.contains(&roster["receive"].0){reconnected=true;let(p,a)=&roster["receive"];let d=DialOpts::peer_id(*p).condition(PeerCondition::DisconnectedAndNotDialing).addresses(vec![a.clone().unwrap()]).override_role().allocate_new_port().build();swarm.dial(d).unwrap();println!("B_RECONNECT_DIAL");}
        if role=="send"&&phase==3&&exists(&retry)&&connections.is_empty()&&!live.contains(&roster["A"].0)&&live.contains(&roster["B"].0){phase=4;println!("RETRY_B");swarm.dial(circuit_addr("B").with(Protocol::P2p(other.unwrap()))).unwrap();}
        if role=="B"&&post_crash&&reservation_count==2&&reconnected&&exists(&format!("{reconnect}.second"))&&!live.contains(&roster["receive"].0){reconnected=false;let(p,a)=&roster["receive"];let d=DialOpts::peer_id(*p).condition(PeerCondition::DisconnectedAndNotDialing).addresses(vec![a.clone().unwrap()]).override_role().allocate_new_port().build();swarm.dial(d).unwrap();println!("B_SECOND_RECONNECT_DIAL");}
        if role=="send"&&post_crash&&phase==6&&exists(&format!("{retry}.second"))&&connections.is_empty()&&live.contains(&roster["B"].0){phase=7;println!("SECOND_RETRY_B");swarm.dial(circuit_addr("B").with(Protocol::P2p(other.unwrap()))).unwrap();}
        },
        ev=swarm.select_next_some()=>match ev{
        SwarmEvent::NewListenAddr{address,..}=>{
        if address==listen{assert!(!ready);ready=true;println!("LISTEN_READY {role}");for n in &allowed{let(p,a)=&roster[*n];let d=DialOpts::peer_id(*p).condition(PeerCondition::DisconnectedAndNotDialing).addresses(vec![a.clone().unwrap()]);let punch=role=="send"||server&&*n=="receive";let d=if punch{d.override_role().allocate_new_port().build()}else{d.build()};swarm.dial(d).unwrap();}}
        else{assert_eq!(role,"receive");let r=["A","B"].into_iter().find(|r|address==circuit_addr(r).with(Protocol::P2p(me))).expect("unexpected reservation");reservations.insert(r);println!("RESERVED {r}");if recovering{assert_eq!(r,"B");println!("RECOVERY_READY");}else if reservations.len()==2{println!("RECEIVER_READY");}}
        },
        SwarmEvent::ConnectionEstablished{peer_id,connection_id,endpoint,..}=>{
        if endpoint.is_relayed(){assert_eq!(Some(peer_id),other);let a=match &endpoint{ConnectedPoint::Dialer{address,..}=>address,ConnectedPoint::Listener{local_addr,..}=>local_addr};
        let r=["A","B"].into_iter().find(|r|a.iter().collect::<Vec<_>>().starts_with(&circuit_addr(r).iter().collect::<Vec<_>>())).expect("unexpected circuit");
        assert!(connections.is_empty());connections.insert(connection_id,r.into());println!("ENDPOINT_AUTHENTICATED route={r}");
        if role=="send"{assert!((phase==1&&r=="A")||((phase==4||phase==7)&&r=="B"));let id=if phase==1{1}else{2};pending=Some(swarm.behaviour_mut().data.send_request(&peer_id,if phase==4&&altered{replay()}else{payload(id)}));println!("SEND id={id} route={r}");}
        }else{let want=&direct[&peer_id];assert!(endpoint.get_remote_address().iter().collect::<Vec<_>>().starts_with(&want.iter().collect::<Vec<_>>()),"endpoint mismatch");if live.insert(peer_id){println!("DIRECT_AUTHENTICATED");if role=="receive"{let r=if peer_id==roster["A"].0{"A"}else{"B"};swarm.listen_on(circuit_addr(r)).unwrap();}if live.len()==2{println!("BOOTSTRAP_READY {role}");}}}
        },
        SwarmEvent::ConnectionClosed{peer_id,connection_id,num_established,..}=>{connections.remove(&connection_id);if num_established==0&&live.remove(&peer_id){println!("DIRECT_CLOSED {}",if server&&peer_id==roster["receive"].0{"receive"}else{"other"});}},
        SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::ReservationReqAccepted{src_peer_id,..}))=>{assert!(server);assert_eq!(src_peer_id,roster["receive"].0);reservation_count+=1;if role=="B"&&reservation_count>=2{reconnected=true;}println!("RESERVATION {role}");},
        SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::CircuitReqAccepted{src_peer_id,dst_peer_id}))=>{assert!(server);assert_eq!(src_peer_id,roster["send"].0);assert_eq!(dst_peer_id,roster["receive"].0);circuits+=1;println!("CIRCUIT {role}");},
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::Message{peer,connection_id,message}))=>{
        assert_eq!(Some(peer),other);let r=&connections[&connection_id];match message{
        rr::Message::Request{request,channel,..}=>{assert_eq!(role,"receive");attempts+=1;assert!([1,2].contains(&request.id));
        let expected=payload(request.id);let digest:[u8;32]=Sha256::digest(&request.bytes).into();if digest!=request.digest{reject("WIRE_DIGEST");}if request.bytes!=expected.bytes||digest!=expected.digest{if recovering&&saved.contains_key(&request.id){println!("CONFLICT id={} recovered={} new_commits={}",request.id,saved.len(),new_commits);reject("REPLAY_CONFLICT");}reject("UNEXPECTED_PAYLOAD");}
        let duplicate=if let Some(old)=saved.get(&request.id){assert_eq!(*old,digest);true}else{assert!((!recovering&&r=="A")||(recovering&&r=="B"&&request.id==2&&saved.len()==1));commit(&state.as_ref().unwrap().join(format!("op-{}.bin",request.id)),&record(peer,request.id));saved.insert(request.id,digest);new_commits+=1;println!("DISK_COMMIT id={}",request.id);false};
        println!("RECEIVE id={} route={r} duplicate={duplicate} processed={} sha256={:02x?}",request.id,saved.len(),digest);
        let ack=Ack{id:request.id,digest,duplicate};
        assert!((request.id==1&&r=="A"&&!duplicate)||(request.id==2&&r=="B"&&recovering));swarm.behaviour_mut().data.send_response(channel,ack).unwrap();
        },
        rr::Message::Response{request_id,response}=>{assert_eq!(role,"send");assert_eq!(Some(request_id),pending);let id=if phase==1{1}else{2};assert!(!(phase==4&&altered),"altered replay received ACK");assert!(!(post_crash&&phase==4),"second crash did not occur before ACK");assert_eq!(response,Ack{id,digest:payload(id).digest,duplicate:phase==5||phase==7||phase==8||(phase==4&&window=="published")});println!("ACK id={id} route={r} duplicate={}",response.duplicate);if phase==1{assert_eq!(r,"A");phase=2;pending=Some(swarm.behaviour_mut().data.send_request(&peer,payload(2)));println!("SEND id=2 route=A");}else if phase==4{assert_eq!(r,"B");phase=5;pending=Some(swarm.behaviour_mut().data.send_request(&peer,payload(2)));println!("SEND_DUPLICATE id=2 route=B");}else if phase==7{assert_eq!(r,"B");phase=8;pending=Some(swarm.behaviour_mut().data.send_request(&peer,payload(2)));println!("SEND_DUPLICATE id=2 route=B");}else{assert_eq!(phase,if post_crash{8}else{5});assert_eq!(r,"B");println!("SENDER_PASS");return}}
        }},
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::OutboundFailure{peer,request_id,error,..}))=>{assert_eq!(role,"send");assert_eq!(Some(peer),other);assert_eq!(Some(request_id),pending);if phase==4&&altered{println!("NEGATIVE_SENDER_NO_ACK {error}");return}if post_crash&&phase==4{println!("SECOND_ACK_NOT_RECEIVED {error}");phase=6;}else{assert_eq!(phase,2);println!("ACK_NOT_RECEIVED {error}");phase=3;}},
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::ResponseSent{peer,..}))=>{assert_eq!(Some(peer),other);if recovering&&attempts==2{ack2_sent=true;println!("DUPLICATE_ACK_SENT");}},
        SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>{if !peer_id.is_some_and(|p|live.contains(&p)){panic!("dial failed {error}")}},
        _=>{}
        }
        }
    }
}
