//! Isolated 3-node QUIC experiment. Only ephemeral identities and synthetic bytes.
use futures::StreamExt;
use libp2p::{
    identity::Keypair,
    multiaddr::Protocol,
    noise, relay,
    request_response::{self as rr, ProtocolSupport},
    swarm::{
        dial_opts::{DialOpts, PeerCondition},
        NetworkBehaviour, SwarmEvent,
    },
    yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    time::Duration,
};
use tokio::time::Instant;

#[derive(Debug, Serialize, Deserialize)]
enum Req {
    Data(Vec<u8>, [u8; 32]),
    Discover(String),
}
#[derive(Debug, Serialize, Deserialize)]
enum Resp {
    Ack([u8; 32]),
    Wait,
    Found(String, String),
}
#[derive(NetworkBehaviour)]
struct Behaviour {
    client: relay::client::Behaviour,
    server: relay::Behaviour,
    data: rr::cbor::Behaviour<Req, Resp>,
}
fn arg(k: &str) -> String {
    env::var(k).expect(k)
}
fn addr(s: &str) -> Multiaddr {
    let a: Multiaddr = s.parse().unwrap();
    assert!(matches!(a.iter().collect::<Vec<_>>().as_slice(),
 [Protocol::Ip4(ip),Protocol::Udp(p),Protocol::QuicV1] if !ip.is_unspecified()&&!ip.is_multicast()&&*p>=1024));
    a
}
fn payload(from: PeerId, to: PeerId) -> (Vec<u8>, [u8; 32]) {
    let mut h = Sha256::new();
    h.update(from.to_bytes());
    h.update(to.to_bytes());
    let seed = h.finalize();
    let bytes: Vec<u8> = (0..65536)
        .map(|i| seed[i % 32] ^ ((i * 17) % 251) as u8)
        .collect();
    let digest = Sha256::digest(&bytes).into();
    (bytes, digest)
}
struct State {
    name: String,
    dest: Multiaddr,
    inbound: Option<rr::InboundRequestId>,
    punch: bool,
    dialed: bool,
    out: Option<rr::OutboundRequestId>,
    received: bool,
    ack: bool,
    sent: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            name: String::new(),
            dest: Multiaddr::empty(),
            inbound: None,
            punch: false,
            dialed: false,
            out: None,
            received: false,
            ack: false,
            sent: false,
        }
    }
}
fn stamp() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}
#[tokio::main]
async fn main() {
    tokio::time::timeout(Duration::from_secs(180), run())
        .await
        .expect("lab deadline");
}
async fn run() {
    let role = arg("DH_NODE");
    assert!(["Ubuntu", "Iron", "Ryzen"].contains(&role.as_str()));
    let hub_name = env::var("DH_HUB").unwrap_or_else(|_| "Iron".into());
    assert_eq!(hub_name, "Ryzen");
    let hub = role == hub_name;
    let listen = addr(&arg("DH_LISTEN"));
    let wan = addr(&arg("DH_WAN"));
    let f = arg("DH_PINS");
    assert!(!std::path::Path::new(&f).exists());
    let key = Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    println!("IDENTITY {role} {me}");
    let mut peers: HashMap<PeerId, State> = HashMap::new();
    loop {
        if let Ok(s) = fs::read_to_string(&f) {
            let lines: Vec<_> = s.lines().filter(|l| !l.trim().is_empty()).collect();
            if lines.len() == if hub { 2 } else { 1 } {
                for line in lines {
                    let x: Vec<_> = line.split_whitespace().collect();
                    assert_eq!(x.len(), 4);
                    let p: PeerId = x[1].parse().unwrap();
                    assert_ne!(p, me);
                    assert!(peers
                        .insert(
                            p,
                            State {
                                name: x[0].into(),
                                dest: addr(x[2]),
                                punch: x[3] == "punch",
                                ..Default::default()
                            }
                        )
                        .is_none());
                }
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(if hub {
        peers.values().any(|x| x.name == "Ubuntu")
            && peers
                .values()
                .any(|x| x.name == if hub_name == "Iron" { "Ryzen" } else { "Iron" })
    } else {
        peers.values().all(|x| x.name == hub_name)
    });
    let bootstrap = if hub {
        None
    } else {
        Some(*peers.keys().next().unwrap())
    };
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
                    max_circuit_bytes: 512 * 1024,
                    max_reservations: if hub { 1 } else { 0 },
                    max_circuits: if hub { 1 } else { 0 },
                    ..Default::default()
                },
            ),
            data: rr::cbor::Behaviour::new(
                [(
                    StreamProtocol::new("/dh/test/fallback-quic/1"),
                    ProtocolSupport::Full,
                )],
                rr::Config::default().with_request_timeout(Duration::from_secs(20)),
            ),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm.listen_on(listen.clone()).unwrap();
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    let mut live = HashSet::new();
    let mut ready = false;
    let mut candidates: HashMap<PeerId, Multiaddr> = HashMap::new();
    let mut discover_id = None;
    let mut next_discovery = Instant::now();
    let mut third_at = None;
    let mut done = None;
    let mut overlap = false;
    let mut fallback = false;
    let mut circuit = false;
    let mut reserved = false;
    let mut via: Option<Multiaddr> = None;
    let mut circuit_dial = None;
    if hub {
        swarm.add_external_address(wan.clone());
    }
    loop {
        tokio::select! {
        _=ticks.tick()=>{
         if ready{
          if circuit_dial.is_some_and(|t|Instant::now()>=t){
            circuit_dial=None;
            let other=*peers.keys().find(|p|Some(**p)!=bootstrap).unwrap();
            let a:Multiaddr=via.clone().unwrap();
            swarm.dial(a.with(Protocol::P2p(other))).unwrap();
            println!("CIRCUIT_DIAL");
          }
          for (&p,s) in peers.iter_mut(){
           if !s.dialed && (s.name==hub_name||hub||third_at.is_some_and(|t|Instant::now()>=t)){
            s.dialed=true;
            if !live.contains(&p){
             let d=DialOpts::peer_id(p).condition(PeerCondition::DisconnectedAndNotDialing).addresses(vec![s.dest.clone()]);
             let d=if s.punch{d.override_role().allocate_new_port().build()}else{d.build()};
             swarm.dial(d).unwrap();println!("DIAL {}",s.name);
            }
           }
          }
          if let Some(b)=bootstrap{
           if peers.len()==1 && live.contains(&b) && discover_id.is_none() && Instant::now()>=next_discovery{
            discover_id=Some(swarm.behaviour_mut().data.send_request(&b,Req::Discover(wan.to_string())));
           }
          }
          if live.len()==2 && !overlap{overlap=true;println!("MESH_LIVE peers=2 unix_ms={}",stamp());}
          let complete=circuit && (role=="Ubuntu"||reserved) && peers.len()==2 && peers.values().all(|s|s.received&&s.ack&&s.sent);
          if complete && live.len()==2 && done.is_none(){done=Some(Instant::now()+Duration::from_secs(if hub{18}else{4}));println!("MESH_COMPLETE two_live=true unix_ms={}",stamp());}
          if done.is_some_and(|t|Instant::now()>=t){assert!(complete&&overlap);println!("LOCAL_PASS {role} circuit=true inbound=2 outbound=2 bytes_each=65536 unix_ms={}",stamp());return}
         }
        },
        ev=swarm.select_next_some()=>match ev{
        SwarmEvent::NewListenAddr{address,..}=>{
         if address==listen{ready=true;println!("LISTEN_READY {role}");}
         else {assert_eq!(role,"Iron");assert_eq!(address,via.clone().unwrap().with(Protocol::P2p(me)));reserved=true;println!("RESERVED");}
        },
        SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::ReservationReqAccepted{src_peer_id,..}))=>{
          assert!(hub);assert_eq!(peers[&src_peer_id].name,"Iron");reserved=true;println!("RESERVATION Iron");
        },
        SwarmEvent::Behaviour(BehaviourEvent::Server(relay::Event::CircuitReqAccepted{src_peer_id,dst_peer_id}))=>{
          assert!(hub&&reserved&&!circuit);assert_eq!(peers[&src_peer_id].name,"Ubuntu");assert_eq!(peers[&dst_peer_id].name,"Iron");circuit=true;println!("CIRCUIT Ubuntu -> Iron");
        },
        SwarmEvent::ConnectionEstablished{peer_id,endpoint,..}=>{
         let s=peers.get_mut(&peer_id).expect("unknown identity");if endpoint.is_relayed(){
           assert!(fallback&&!hub&&Some(peer_id)!=bootstrap&&!circuit);
           let route=match &endpoint{libp2p::core::ConnectedPoint::Dialer{address,..}=>address,libp2p::core::ConnectedPoint::Listener{local_addr,..}=>local_addr};
           assert!(route.iter().collect::<Vec<_>>().starts_with(&via.as_ref().unwrap().iter().collect::<Vec<_>>()));
           circuit=true;println!("RELAY_AUTHENTICATED {} via Ryzen",s.name);
         }else{
         assert!(hub||Some(peer_id)==bootstrap,"direct path succeeded, fallback not exercised");
         let actual:Vec<_>=endpoint.get_remote_address().iter().collect();let want:Vec<_>=s.dest.iter().collect();assert!(actual.starts_with(&want),"endpoint mismatch");
         println!("DIRECT_AUTHENTICATED {}",s.name);}
         live.insert(peer_id);
         if s.out.is_none(){let (b,d)=payload(me,peer_id);s.out=Some(swarm.behaviour_mut().data.send_request(&peer_id,Req::Data(b,d)));}
        },
        SwarmEvent::ConnectionClosed{peer_id,num_established,..}=>{if num_established==0{live.remove(&peer_id);println!("DISCONNECTED unix_ms={}",stamp());if done.is_none(){panic!("connection lost before complete")}}},
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::Message{peer,message,..}))=>{
         assert!(live.contains(&peer));let s=peers.get_mut(&peer).unwrap();
         match message{
          rr::Message::Request{request_id,request,channel}=>{
           let response=match request{
            Req::Data(b,d)=>{let (want,hash)=payload(peer,me);assert_eq!(b,want);assert_eq!(d,hash);assert!(!s.received);s.received=true;s.inbound=Some(request_id);println!("PAYLOAD_VERIFIED {} bytes=65536",s.name);Resp::Ack(d)},
            Req::Discover(w)=>{assert!(hub);let w=addr(&w);if let Some(old)=candidates.insert(peer,w.clone()){assert_eq!(old,w)}
             if let Some((p,a))=candidates.iter().find(|(p,_)|**p!=peer){println!("DISCOVERY_RESPONSE {}",s.name);Resp::Found(p.to_string(),a.to_string())}else{Resp::Wait}
            }
           };
           swarm.behaviour_mut().data.send_response(channel,response).unwrap();
          },
          rr::Message::Response{request_id,response}=>match response{
           Resp::Ack(d)=>{assert_eq!(Some(request_id),s.out);assert_eq!(d,payload(me,peer).1);assert!(!s.ack);s.ack=true;println!("ACK_VERIFIED {}",s.name)},
           Resp::Wait=>{assert_eq!(Some(peer),bootstrap);assert_eq!(Some(request_id),discover_id);discover_id=None;next_discovery=Instant::now()+Duration::from_millis(500)},
           Resp::Found(p,a)=>{assert_eq!(Some(peer),bootstrap);assert_eq!(Some(request_id),discover_id);assert_eq!(peers.len(),1);
            let p:PeerId=p.parse().unwrap();assert_ne!(p,me);assert_ne!(p,peer);
            let name=if role=="Ubuntu"{if hub_name=="Iron"{"Ryzen"}else{"Iron"}}else{"Ubuntu"};
            peers.insert(p,State{name:name.into(),dest:addr(&a),punch:role=="Ubuntu",..Default::default()});
            third_at=Some(Instant::now()+Duration::from_secs(3));println!("AUTO_DISCOVERED {name} via pinned {hub_name}");
           }
          }
         }
        },
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::ResponseSent{peer,request_id,..}))=>{
         let s=peers.get_mut(&peer).unwrap(); // Data ACK has a separate inbound request ID below.
         if s.inbound==Some(request_id) && !s.sent {s.sent=true;println!("RESPONSE_SENT {}",s.name);}
        },
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::OutboundFailure{error,..}))=>panic!("outbound: {error}"),
        SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::InboundFailure{error,..}))=>panic!("inbound: {error}"),
        SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>{let p=peer_id.expect("missing peer");
          assert!(!hub && Some(p)!=bootstrap && peers.contains_key(&p) && !fallback && !live.contains(&p) && live.contains(&bootstrap.unwrap()) && error.to_string().contains("Handshake with the remote timed out"),"dial failure outside fallback policy: {error}");
          fallback=true;println!("DIRECT_TIMEOUT {}",peers[&p].name);
          let b=bootstrap.unwrap();
          let a=peers[&b].dest.clone().with(Protocol::P2p(b)).with(Protocol::P2pCircuit);
          via=Some(a.clone());
          if role=="Iron"{swarm.listen_on(a).unwrap();}else{circuit_dial=Some(Instant::now()+Duration::from_secs(4));}},
        SwarmEvent::ListenerError{error,..}=>panic!("listener {error}"),
        _=>{}
        }
        }
    }
}
