//! Isolated DCUtR experiment; explicit private VPN addresses, ephemeral identities.
use futures::StreamExt;
use libp2p::{autonat, dcutr, identify, identity::Keypair, noise, relay, tcp, yamux, ping, Multiaddr, PeerId, SwarmBuilder, multiaddr::Protocol, swarm::{NetworkBehaviour, SwarmEvent, FromSwarm, NewExternalAddrCandidate}};
use std::{env, time::Duration, collections::{HashMap, HashSet}};
#[derive(NetworkBehaviour)]
struct Behaviour {
    relay_client: relay::client::Behaviour,
    relay_server: relay::Behaviour,
    identify: identify::Behaviour,
    dcutr: dcutr::Behaviour,
    ping: ping::Behaviour,
    autonat: autonat::Behaviour,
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
            autonat:autonat::Behaviour::new(me,autonat::Config{only_global_ips:false,boot_delay:Duration::from_secs(2),retry_interval:Duration::from_secs(5),throttle_server_period:Duration::from_secs(3),use_connected:false,..Default::default()}),
            ping:ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(1))),
        }).unwrap().with_swarm_config(|c|c.with_idle_connection_timeout(Duration::from_secs(120))).build();
    let listen=address(&arg("LAB_LISTEN"),false);
    swarm.listen_on(listen.clone()).unwrap();
    println!("IDENTITY role={role} peer={me}");
    let relay=if role=="relay"{None}else{Some(address(&arg("LAB_RELAY"),true))};
    if let Some(a)=relay.clone(){if let Some(Protocol::P2p(p))=a.iter().last(){swarm.behaviour_mut().autonat.add_server(p,Some(a.clone()));swarm.dial(a).unwrap();}}
    let mut nat_ok=false;
    let mut other=if role=="receive"{Some(arg("LAB_OTHER").parse::<PeerId>().unwrap())}else{None};
    let mut tick=tokio::time::interval(Duration::from_millis(100));
    let mut connections=HashMap::new();
    let mut upgraded=HashSet::new();
    let mut relayed=false;
    let mut direct_ping=false;
    let mut dialed=false;
    let stop=arg("LAB_STOP");
    assert!(!std::path::Path::new(&stop).exists());
    loop{
        tokio::select!{
            _=tick.tick()=>{
                if std::path::Path::new(&stop).exists(){
                    if role!="relay"{assert!(relayed && direct_ping && nat_ok,"no verified DCUtR direct ping");}
                    println!("LAB_STOP role={role}");break;
                }
                if role=="send" && !dialed && nat_ok{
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

                        println!("DIRECT_LISTEN {address}");

                    }else{println!("CIRCUIT_LISTEN {address}");}
                },
                SwarmEvent::Behaviour(BehaviourEvent::Autonat(e))=>{
                    println!("AUTONAT {e:?}");
                    if let autonat::Event::StatusChanged{new:autonat::NatStatus::Public(a),..}=e{
                        if role!="relay" && !nat_ok {assert_eq!(a.iter().next(),listen.iter().next()); swarm.behaviour_mut().dcutr.on_swarm_event(FromSwarm::NewExternalAddrCandidate(NewExternalAddrCandidate{addr:&a})); nat_ok=true;println!("AUTONAT_REACHABLE {a}");if role=="receive"{swarm.listen_on(relay.clone().unwrap().with(Protocol::P2pCircuit)).unwrap();}}
                    }
                },
                SwarmEvent::NewExternalAddrCandidate{address}=>println!("CANDIDATE {address}"),
                SwarmEvent::ConnectionEstablished{peer_id,connection_id,endpoint,..} if Some(peer_id)==other=>{
                    let is_relayed=endpoint.is_relayed();
                    relayed|=is_relayed;
                    connections.insert(connection_id,is_relayed);
                    println!("ENDPOINT peer={peer_id} connection={connection_id:?} relayed={is_relayed}");
                },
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
