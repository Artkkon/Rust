//! Isolated DCUtR experiment; explicit private VPN addresses, ephemeral identities.
use futures::StreamExt;
use libp2p::{dcutr, identify, identity::Keypair, noise, relay, tcp, yamux, ping, Multiaddr, PeerId, SwarmBuilder, multiaddr::Protocol, swarm::{NetworkBehaviour, SwarmEvent, FromSwarm, NewExternalAddrCandidate}};
use sha2::{Digest,Sha256};
use libp2p::request_response::{self as rr, ProtocolSupport};
use libp2p::StreamProtocol;
use std::{env, time::Duration, collections::{HashMap, HashSet}};
#[derive(NetworkBehaviour)]
struct Behaviour {
    relay_client: relay::client::Behaviour,
    relay_server: relay::Behaviour,
    identify: identify::Behaviour,
    dcutr: dcutr::Behaviour,
    ping: ping::Behaviour,
    data: rr::cbor::Behaviour<Vec<u8>, Vec<u8>>,
}
fn arg(k: &str)->String {env::var(k).expect(k)}
fn address(s:&str, pinned:bool)->Multiaddr {
    let a:Multiaddr=s.parse().unwrap();
    let p:Vec<_>=a.iter().collect();
    match p.as_slice(){
        [Protocol::Ip4(ip),Protocol::Tcp(port)] if !pinned && ip.is_private() && *port>=1024=>{},
        [Protocol::Ip4(ip),Protocol::Tcp(port),Protocol::P2p(_)] if pinned && ip.is_private() && *port>=1024=>{},
        _=>panic!("private TCP address required"),
    }
    a
}
#[tokio::main]
async fn main(){
    tokio::time::timeout(Duration::from_secs(150),run()).await.expect("lab deadline");
}
async fn run(){
    let role=arg("LAB_ROLE");
    assert!(["relay","send","receive"].contains(&role.as_str()));
    let key=Keypair::generate_ed25519();
    let me=key.public().to_peer_id();
    let mut swarm=SwarmBuilder::with_existing_identity(key).with_tokio()
        .with_tcp(tcp::Config::default().nodelay(true),noise::Config::new,yamux::Config::default).unwrap()
        .with_relay_client(noise::Config::new,yamux::Config::default).unwrap()
        .with_behaviour(|key,relay_client|Behaviour{
            relay_client,
            relay_server:relay::Behaviour::new(me,if role=="relay"{relay::Config::default()}else{relay::Config{max_reservations:0,max_circuits:0,..Default::default()}}),
            identify:identify::Behaviour::new(identify::Config::new("/dh/test/dcutr/1".into(),key.public())),
            dcutr:dcutr::Behaviour::new(me),
            data:rr::cbor::Behaviour::new([(StreamProtocol::new("/dh/test/dcutr-payload/1"),ProtocolSupport::Full)],rr::Config::default()),
            ping:ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(1))),
        }).unwrap().with_swarm_config(|c|c.with_idle_connection_timeout(Duration::from_secs(120))).build();
    let listen=address(&arg("LAB_LISTEN"),false);
    swarm.listen_on(listen.clone()).unwrap();
    println!("IDENTITY role={role} peer={me}");
    let relay=if role=="relay"{None}else{Some(address(&arg("LAB_RELAY"),true))};
    let mut other=if role=="receive"{Some(arg("LAB_OTHER").parse::<PeerId>().unwrap())}else{None};
    let mut tick=tokio::time::interval(Duration::from_millis(100));
    let mut connections=HashMap::new();
    let mut upgraded=HashSet::new();
    let mut relayed=false;
    let mut direct_ping=false;
    let mut dialed=false;
    let mut sent=false;
    let mut payload_ok=false;
    let mut relay_closed=false;
    let relay_peer=relay.as_ref().and_then(|a|match a.iter().last(){Some(Protocol::P2p(p))=>Some(p),_=>None});
    let payload:Vec<u8>=(0..262144).map(|i| (i%251) as u8).collect();
    let digest=Sha256::digest(&payload).to_vec();
    let stop=arg("LAB_STOP");
    assert!(!std::path::Path::new(&stop).exists());
    loop{
        tokio::select!{
            _=tick.tick()=>{
                if std::path::Path::new(&stop).exists(){
                    if role!="relay"{assert!(relayed && direct_ping && payload_ok,"no verified direct payload");}
                    println!("LAB_STOP role={role}");break;
                }
                if role=="send" && direct_ping && !sent && !connections.values().any(|r|*r) && std::path::Path::new(&arg("LAB_GO")).exists(){
                    sent=true; swarm.behaviour_mut().data.send_request(&other.unwrap(),payload.clone()); println!("PAYLOAD_SENT");
                }
                if role=="send" && !dialed{
                    if let Ok(s)=std::fs::read_to_string(arg("LAB_DEST_FILE")){
                        if let Ok(p)=s.trim().parse::<PeerId>(){
                            other=Some(p);dialed=true;
                            swarm.dial(relay.clone().unwrap().with(Protocol::P2pCircuit).with(Protocol::P2p(p))).unwrap();
                        }
                    }
                }
            },
            ev=swarm.select_next_some()=>match ev{
                SwarmEvent::NewListenAddr{address,..}=>{
                    if address==listen{
                        swarm.add_external_address(address.clone());
                        // Explicit lab-only VPN candidate, not an AutoNAT observation.
                        swarm.behaviour_mut().dcutr.on_swarm_event(FromSwarm::NewExternalAddrCandidate(NewExternalAddrCandidate{addr:&address}));
                        println!("DIRECT_LISTEN {address}");
                        if role=="receive"{swarm.listen_on(relay.clone().unwrap().with(Protocol::P2pCircuit)).unwrap();}
                    }else{println!("CIRCUIT_LISTEN {address}");}
                },
                SwarmEvent::ConnectionEstablished{peer_id,connection_id,endpoint,..} if Some(peer_id)==other=>{
                    let is_relayed=endpoint.is_relayed();
                    relayed|=is_relayed;
                    connections.insert(connection_id,is_relayed);
                    println!("ENDPOINT peer={peer_id} connection={connection_id:?} relayed={is_relayed}");
                },
                SwarmEvent::ConnectionClosed{peer_id,connection_id,..}=>{connections.remove(&connection_id); if Some(peer_id)==relay_peer{relay_closed=true;} println!("CLOSED {peer_id} {connection_id:?}");},
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::Message{peer,connection_id,message}))=>{
                    assert_eq!(Some(peer),other); assert_eq!(connections.get(&connection_id),Some(&false)); assert!(upgraded.contains(&connection_id)); assert!(!connections.values().any(|r|*r));
                    match message {
                        rr::Message::Request{request,channel,..}=>{assert_eq!(role,"receive"); assert!(relay_closed); assert_eq!(request,payload); assert_eq!(Sha256::digest(&request).to_vec(),digest); swarm.behaviour_mut().data.send_response(channel,digest.clone()).unwrap(); println!("PAYLOAD_RECEIVED sha256={}",hex::encode(&digest));},
                        rr::Message::Response{response,..}=>{assert_eq!(role,"send"); assert_eq!(response,digest); payload_ok=true; println!("PAYLOAD_ACK_PASS sha256={}",hex::encode(&digest));}
                    }
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::ResponseSent{peer,..}))=>{assert_eq!(Some(peer),other);payload_ok=true;},
                SwarmEvent::Behaviour(BehaviourEvent::Dcutr(e)) if Some(e.remote_peer_id)==other=>{
                    println!("DCUTR {:?}",e.result);
                    if let Ok(id)=e.result{upgraded.insert(id);}
                },
                SwarmEvent::Behaviour(BehaviourEvent::Ping(e)) if Some(e.peer)==other=>{
                    if e.result.is_ok() && upgraded.contains(&e.connection) && connections.get(&e.connection)==Some(&false) && relayed && !direct_ping{
                        direct_ping=true;println!("DCUTR_DIRECT_PING_PASS connection={:?}",e.connection);
                    }
                },
                SwarmEvent::Behaviour(BehaviourEvent::RelayServer(relay::Event::CircuitReqAccepted{src_peer_id,dst_peer_id}))=>println!("CIRCUIT source={src_peer_id} dest={dst_peer_id}"),
                SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>println!("DIAL_ERROR {peer_id:?} {error}"),
                _=>{}
            }
        }
    }
}
