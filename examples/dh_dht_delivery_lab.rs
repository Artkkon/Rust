//! Manual, isolated Circuit Relay v2 delivery lab. No production state.
use futures::StreamExt;
use libp2p::{
    core::ConnectedPoint,
    identity::Keypair,
    multiaddr::Protocol,
    noise, relay, kad, identify,
    request_response::{self as rr, ProtocolSupport},
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, fs, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Data {
    id: u64,
    bytes: Vec<u8>,
    digest: [u8; 32],
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Ack {
    id: u64,
    digest: [u8; 32],
    duplicate: bool,
}
#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<kad::store::MemoryStore>,
    identify: identify::Behaviour,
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
fn direct(s: &str, pin: bool) -> Multiaddr {
    let a: Multiaddr = s.parse().unwrap();
    let p: Vec<_> = a.iter().collect();
    match p.as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(n)] if !pin && ip.is_private() && *n >= 1024 => {}
        [Protocol::Ip4(ip), Protocol::Tcp(n), Protocol::P2p(_)]
            if pin && ip.is_private() && *n >= 1024 => {}
        _ => panic!("explicit private TCP address required"),
    }
    a
}
fn pinned(a: &Multiaddr) -> PeerId {
    match a.iter().last().unwrap() {
        Protocol::P2p(p) => p,
        _ => panic!("missing pin"),
    }
}
fn route(addr: &Multiaddr, a: PeerId, b: PeerId) -> char {
    let p: Vec<_> = addr.iter().collect();
    let i = p
        .iter()
        .position(|v| matches!(v, Protocol::P2pCircuit))
        .expect("not circuit");
    assert!(i > 0);
    match p[i - 1] {
        Protocol::P2p(x) if x == a => 'A',
        Protocol::P2p(x) if x == b => 'B',
        _ => panic!("unexpected relay"),
    }
}
fn arg(n: &str) -> String {
    env::var(n).expect(n)
}
#[tokio::main]
async fn main() {
    tokio::time::timeout(Duration::from_secs(240), run())
        .await
        .expect("lab deadline");
}
async fn run() {
    let role = arg("LAB_ROLE");
    assert!(["bootstrap", "relay-a", "relay-b", "send", "receive"].contains(&role.as_str()));
    let server = role.starts_with("relay-");
    let key = Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|key, client| Behaviour {
            kad: kad::Behaviour::new(me,kad::store::MemoryStore::new(me)),
            identify: identify::Behaviour::new(identify::Config::new("/dh/test/delivery-dht/1".into(),key.public())),
            client,
            server: relay::Behaviour::new(
                me,
                if server {
                    relay::Config::default()
                } else {
                    relay::Config {
                        max_reservations: 0,
                        max_circuits: 0,
                        ..Default::default()
                    }
                },
            ),
            data: rr::cbor::Behaviour::new(
                [(
                    StreamProtocol::new("/dh/test/circuit-delivery/1"),
                    ProtocolSupport::Full,
                )],
                rr::Config::default().with_request_timeout(Duration::from_secs(45)),
            ),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    println!("IDENTITY role={role} peer={me}");
    swarm.behaviour_mut().kad.set_mode(Some(kad::Mode::Server));
    let service=kad::RecordKey::new(&b"dh-delivery-run10");
    if role!="bootstrap" {
        let boot=direct(&arg("LAB_BOOT"),true);
        swarm.behaviour_mut().kad.add_address(&pinned(&boot),boot.clone());
        swarm.dial(boot).unwrap();
    }
    if server || role=="bootstrap" {
        let mut advertised=false;
        let listen = direct(&arg("LAB_LISTEN"), false);
        let stop = arg("LAB_STOP");
        assert!(!std::path::Path::new(&stop).exists());
        swarm.listen_on(listen.clone()).unwrap();
        let mut circuits = 0;
        loop {
            tokio::select! {
                _ = tick.tick() => if std::path::Path::new(&stop).exists() {break},
                ev = swarm.select_next_some() => match ev {
                    SwarmEvent::NewListenAddr {address,..} => {
                        assert_eq!(address,listen);
                        swarm.add_external_address(address.clone());
                        println!("RELAY_READY {role} {address}");
                    },
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received{peer_id,info,..}))=>{
                        for a in info.listen_addrs {if matches!(a.iter().next(),Some(Protocol::Ip4(ip)) if ip.is_private()){swarm.behaviour_mut().kad.add_address(&peer_id,a);}}
                        if server && !advertised {advertised=true;swarm.behaviour_mut().kad.start_providing(service.clone()).unwrap();}
                    },
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::StartProviding(Ok(_)),..}))=>println!("PROVIDER_PUBLISHED {role}"),
                    SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::ReservationReqAccepted{src_peer_id,..})) => {
                        println!("RESERVATION {role} peer={src_peer_id}");
                    },
                    SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::CircuitReqAccepted{src_peer_id,dst_peer_id})) => {
                        circuits+=1;
                        println!("CIRCUIT {role} source={src_peer_id} dest={dst_peer_id} count={circuits}");
                    },
                    _ => {}
                }
            }
        }
        if server {assert!(circuits >= 1);}
        drop(swarm);
        println!("RELAY_STOP {role} count={circuits}");
        return;
    }
    let aid:PeerId=arg("LAB_A_ID").parse().unwrap();
    let bid:PeerId=arg("LAB_B_ID").parse().unwrap();
    let mut addresses=HashMap::<PeerId,Multiaddr>::new();
    let mut providers=std::collections::HashSet::new();
    let mut queried=std::collections::HashSet::new();
    let mut query_tick=tokio::time::interval(Duration::from_secs(3));
    while addresses.len()<2 {
        tokio::select!{
            _=query_tick.tick()=>{swarm.behaviour_mut().kad.get_providers(service.clone());},
            ev=swarm.select_next_some()=>match ev {
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received{peer_id,info,..}))=>{for a in info.listen_addrs {if matches!(a.iter().next(),Some(Protocol::Ip4(ip)) if ip.is_private()){swarm.behaviour_mut().kad.add_address(&peer_id,a);}}},
                SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders{providers:ps,..})),..}))=>{for p in ps {if p==aid||p==bid {providers.insert(p);if queried.insert(p){swarm.behaviour_mut().kad.get_closest_peers(p);}}}},
                SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::GetClosestPeers(Ok(ok)),..}))=>{for p in ok.peers {if providers.contains(&p.peer_id){for a in p.addrs {let a=match a.iter().last(){Some(Protocol::P2p(id)) if id==p.peer_id=>a,Some(Protocol::P2p(_))=>continue,_=>a.with(Protocol::P2p(p.peer_id))};if matches!(a.iter().next(),Some(Protocol::Ip4(ip)) if ip.is_private()) && a.iter().count()==3 {addresses.insert(p.peer_id,direct(&a.to_string(),true));println!("DHT_RELAY_FOUND {}",p.peer_id);break;}}}}},
                _=>{}
            }
        }
    }
    let a=addresses.remove(&aid).unwrap();
    let b=addresses.remove(&bid).unwrap();
    assert_ne!(aid, bid);
    assert_ne!(aid, me);
    assert_ne!(bid, me);
    let other: PeerId;
    if role == "receive" {
        other = arg("LAB_SENDER").parse().unwrap();
        swarm
            .listen_on(a.clone().with(Protocol::P2pCircuit))
            .unwrap();
        swarm
            .listen_on(b.clone().with(Protocol::P2pCircuit))
            .unwrap();
    } else {
        let dest = arg("LAB_DEST_FILE");
        loop {
            if let Ok(s) = fs::read_to_string(&dest) {
                if let Ok(p) = s.trim().parse::<PeerId>() {
                    other = p;
                    break;
                }
            }
            tick.tick().await;
        }
        swarm
            .dial(
                a.clone()
                    .with(Protocol::P2pCircuit)
                    .with(Protocol::P2p(other)),
            )
            .unwrap();
    }
    assert!(other != me && other != aid && other != bid);
    let mut connections = HashMap::<ConnectionId, char>::new();
    let mut saved = HashMap::<u64, [u8; 32]>::new();
    let mut held = Vec::<rr::ResponseChannel<Ack>>::new();
    let mut attempts = 0;
    let mut phase = 0;
    let mut reservation_a = false;
    let mut reservation_b = false;
    let mut pending = None;
    let mut failed = false;
    let mut retry_started = false;
    let mut ack2_sent = false;
    let stop = env::var("LAB_STOP").ok();
    loop {
        tokio::select! {
            _=tick.tick()=>{
                if role=="receive" && stop.as_ref().is_some_and(|p|std::path::Path::new(p).exists()) {
                    assert_eq!(attempts,3); assert_eq!(saved.len(),2); assert!(ack2_sent);
                    assert_eq!(saved[&1],payload(1).digest); assert_eq!(saved[&2],payload(2).digest);
                    println!("RECEIVER_PASS attempts={attempts} processed={} duplicates=1",saved.len());
                    break;
                }
                if role=="send" && failed && !retry_started && !swarm.is_connected(&other) {
                    retry_started=true;
                    println!("RETRY_PRIMARY");
                    swarm.dial(a.clone().with(Protocol::P2pCircuit).with(Protocol::P2p(other))).unwrap();
                }
            },
            ev=swarm.select_next_some()=>match ev {
                SwarmEvent::NewListenAddr{address,..}=>{
                    if !address.iter().any(|p|matches!(p,Protocol::P2pCircuit)){continue;}
                    let r=route(&address,aid,bid);
                    if r=='A' {reservation_a=true} else {reservation_b=true}
                    println!("RESERVED {r}");
                    if reservation_a && reservation_b {println!("RECEIVER_READY")}
                },
                SwarmEvent::ConnectionEstablished{peer_id,connection_id,endpoint,..} if peer_id==other =>{
                    assert!(endpoint.is_relayed(),"direct endpoint forbidden");
                    let address=match &endpoint {
                        ConnectedPoint::Dialer{address,..}=>address,
                        ConnectedPoint::Listener{local_addr,..}=>local_addr,
                    };
                    let r=route(address,aid,bid);
                    assert!(connections.is_empty());
                    connections.insert(connection_id,r);
                    println!("ENDPOINT_CONNECTED route={r}");
                    if role=="send" {
                        if phase==2 && failed && retry_started && r=='B' {phase=3;println!("BACKUP_CONNECTED_DURING_RETRY");}
                        assert!((phase==0 && r=='A') || (phase==3 && r=='B'));
                        let id=if phase==0 {1}else{2};
                        pending=Some(swarm.behaviour_mut().data.send_request(&other,payload(id)));
                        println!("SEND id={id} route={r}");
                    }
                },
                SwarmEvent::ConnectionClosed{connection_id,..}=>{connections.remove(&connection_id);},
                SwarmEvent::OutgoingConnectionError{peer_id,error,..} if role=="send" && peer_id==Some(other)=>{
                    if phase==3 {println!("LATE_PRIMARY_DIAL_ERROR {error}");continue;}
                    assert!(failed && retry_started && phase==2);
                    println!("PRIMARY_UNREACHABLE {error}");
                    phase=3;
                    swarm.dial(b.clone().with(Protocol::P2pCircuit).with(Protocol::P2p(other))).unwrap();
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::Message{peer,connection_id,message}))=>{
                    assert_eq!(peer,other);
                    let r=connections[&connection_id];
                    match message {
                        rr::Message::Request{request,channel,..}=>{
                            assert_eq!(role,"receive"); attempts+=1;
                            assert!([1,2].contains(&request.id));
                            let expected=payload(request.id);
                            let digest:[u8;32]=Sha256::digest(&request.bytes).into();
                            assert_eq!(request.bytes,expected.bytes); assert_eq!(digest,request.digest);
                            assert_eq!(digest,expected.digest);
                            let duplicate=if let Some(old)=saved.get(&request.id){assert_eq!(*old,digest);true}else{
                                saved.insert(request.id,digest);false
                            };
                            println!("RECEIVE id={} route={r} duplicate={duplicate} processed={} sha256={}",request.id,saved.len(),hex::encode(digest));
                            let ack=Ack{id:request.id,digest,duplicate};
                            if request.id==2 && !duplicate {
                                assert_eq!(r,'A');
                                held.push(channel);
                                println!("COMMITTED_ACK_WITHHELD");
                            } else {
                                assert!((request.id==1 && r=='A' && !duplicate)||(request.id==2 && r=='B' && duplicate));
                                swarm.behaviour_mut().data.send_response(channel,ack).unwrap();
                            }
                        },
                        rr::Message::Response{request_id,response}=>{
                            assert_eq!(role,"send"); assert_eq!(Some(request_id),pending);
                            let id=if phase==0 {1}else{2};
                            assert_eq!(response,Ack{id,digest:payload(id).digest,duplicate:id==2});
                            println!("ACK id={id} route={r} duplicate={} sha256={}",response.duplicate,hex::encode(response.digest));
                            if phase==0 {
                                assert_eq!(r,'A');phase=1;
                                pending=Some(swarm.behaviour_mut().data.send_request(&other,payload(2)));
                                println!("SEND id=2 route=A");
                            } else {
                                assert_eq!(phase,3);assert_eq!(r,'B');
                                println!("SENDER_PASS");break;
                            }
                        }
                    }
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::OutboundFailure{peer,request_id,error,..}))=>{
                    assert_eq!(role,"send");assert_eq!(peer,other);assert_eq!(Some(request_id),pending);assert_eq!(phase,1);
                    println!("ACK_NOT_RECEIVED {error}");phase=2;failed=true;
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::ResponseSent{peer,..}))=>{
                    assert_eq!(peer,other);
                    if attempts==3 {ack2_sent=true;}
                },
                _=>{}
            }
        }
    }
}
