//! Isolated private VPN Kademlia discovery lab.
use futures::StreamExt;
use libp2p::{kad,relay,identify,identity::Keypair,noise,tcp,yamux,ping,Multiaddr,PeerId,SwarmBuilder,multiaddr::Protocol,swarm::{NetworkBehaviour,SwarmEvent}};
use std::{env,time::Duration};
#[derive(NetworkBehaviour)]
struct Behaviour{relay_client:relay::client::Behaviour,relay_server:relay::Behaviour,kad:kad::Behaviour<kad::store::MemoryStore>,identify:identify::Behaviour,ping:ping::Behaviour}
fn arg(k:&str)->String{env::var(k).expect(k)}
fn private(a:&Multiaddr)->bool{matches!(a.iter().next(),Some(Protocol::Ip4(ip)) if ip.is_private())}
#[tokio::main]
async fn main(){tokio::time::timeout(Duration::from_secs(150),run()).await.expect("deadline");}
async fn run(){
let role=arg("LAB_ROLE");assert!(["bootstrap","send","relay","backup"].contains(&role.as_str()));
let key=Keypair::generate_ed25519();let me=key.public().to_peer_id();
let mut swarm=SwarmBuilder::with_existing_identity(key).with_tokio().with_tcp(tcp::Config::default(),noise::Config::new,yamux::Config::default).unwrap().with_relay_client(noise::Config::new,yamux::Config::default).unwrap().with_behaviour(|key,relay_client|Behaviour{relay_client,relay_server:relay::Behaviour::new(me,if role=="relay" || role=="backup"{relay::Config::default()}else{relay::Config{max_reservations:0,max_circuits:0,..Default::default()}}),kad:kad::Behaviour::new(me,kad::store::MemoryStore::new(me)),identify:identify::Behaviour::new(identify::Config::new("/dh/test/kad/1".into(),key.public())),ping:ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(1)))}).unwrap().with_swarm_config(|c|c.with_idle_connection_timeout(Duration::from_secs(120))).build();
swarm.behaviour_mut().kad.set_mode(Some(kad::Mode::Server));
let listen:Multiaddr=arg("LAB_LISTEN").parse().unwrap();assert!(private(&listen));swarm.listen_on(listen).unwrap();
println!("IDENTITY role={role} peer={me}");
if role!="bootstrap"{let a:Multiaddr=arg("LAB_BOOT").parse().unwrap();assert!(private(&a));let Some(Protocol::P2p(p))=a.iter().last() else{panic!("pinned bootstrap required")};swarm.behaviour_mut().kad.add_address(&p,a.clone());swarm.dial(a).unwrap();}
let service=kad::RecordKey::new(&b"dh-test-relay-run09");let mut advertised=false;let mut queried=false;let mut target=None;let mut found=false;let mut connected=false;let mut passed=false;let mut primary_pass=false;let mut failed_over=false;let mut tick=tokio::time::interval(Duration::from_millis(200));
loop{tokio::select!{
_=tick.tick()=>{
if std::path::Path::new(&arg("LAB_STOP")).exists(){if role=="send"{assert!(passed && primary_pass && failed_over);}println!("LAB_STOP {role}");break;}
if role=="send" && !queried && std::path::Path::new(&arg("LAB_GO")).exists(){queried=true;swarm.behaviour_mut().kad.get_providers(service.clone());println!("PROVIDER_QUERY");}
},
ev=swarm.select_next_some()=>match ev{
SwarmEvent::NewListenAddr{address,..}=>{println!("LISTEN {address}");if address.iter().any(|p|matches!(p,Protocol::P2pCircuit)){let p=address.iter().find_map(|p|if let Protocol::P2p(id)=p{Some(id)}else{None}).unwrap();assert_eq!(Some(p),target);if failed_over{passed=true;println!("BACKUP_RESERVATION_PASS {p}");}else{primary_pass=true;println!("PRIMARY_RESERVATION_PASS {p}");}}else{swarm.add_external_address(address);}},
SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received{peer_id,info,..}))=>{for a in info.listen_addrs.into_iter().filter(private){swarm.behaviour_mut().kad.add_address(&peer_id,a);}if (role=="relay" || role=="backup") && !advertised{advertised=true;swarm.behaviour_mut().kad.start_providing(service.clone()).unwrap();}},
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::StartProviding(Ok(_)),..}))=>println!("PROVIDER_PUBLISHED"),
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders{providers,..})),..}))=>{let authorized:PeerId=arg(if failed_over{"LAB_BACKUP"}else{"LAB_AUTHORIZED"}).parse().unwrap();if providers.contains(&authorized)&&target.is_none(){target=Some(authorized);println!("AUTHORIZED_PROVIDER {authorized}");swarm.behaviour_mut().kad.get_closest_peers(authorized);}},
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::RoutingUpdated{peer,..}))=>println!("ROUTING {peer}"),
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::GetClosestPeers(Ok(ok)),..}))=>{for p in ok.peers{if Some(p.peer_id)==target && !found{for a in p.addrs.into_iter().filter(private){found=true;println!("DHT_FOUND {} {}",p.peer_id,a);let a=match a.iter().last(){Some(Protocol::P2p(id))=>{assert_eq!(id,p.peer_id);a},_=>a.with(Protocol::P2p(p.peer_id))};swarm.listen_on(a.with(Protocol::P2pCircuit)).unwrap();break;}}}},
SwarmEvent::ConnectionEstablished{peer_id,..} if Some(peer_id)==target=>{connected=true;println!("AUTHENTICATED {peer_id}");},
SwarmEvent::Behaviour(BehaviourEvent::Ping(e)) if Some(e.peer)==target && connected && e.result.is_ok()=>{println!("RELAY_PEER_PING");},
SwarmEvent::ConnectionClosed{peer_id,num_established,..} if role=="send" && Some(peer_id)==target && num_established==0 && primary_pass && !failed_over=>{failed_over=true;target=None;found=false;connected=false;println!("PRIMARY_LOST {peer_id}");swarm.behaviour_mut().kad.get_providers(service.clone());println!("BACKUP_PROVIDER_QUERY");},
SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>println!("DIAL_ERROR {peer_id:?} {error}"),
_=>{}
}}}
}
