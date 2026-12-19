//! Isolated private VPN Kademlia discovery lab.
use futures::StreamExt;
use libp2p::{kad,identify,identity::Keypair,noise,tcp,yamux,ping,Multiaddr,PeerId,SwarmBuilder,multiaddr::Protocol,swarm::{NetworkBehaviour,SwarmEvent}};
use std::{env,time::Duration};
#[derive(NetworkBehaviour)]
struct Behaviour{kad:kad::Behaviour<kad::store::MemoryStore>,identify:identify::Behaviour,ping:ping::Behaviour}
fn arg(k:&str)->String{env::var(k).expect(k)}
fn private(a:&Multiaddr)->bool{matches!(a.iter().next(),Some(Protocol::Ip4(ip)) if ip.is_private())}
#[tokio::main]
async fn main(){tokio::time::timeout(Duration::from_secs(150),run()).await.expect("deadline");}
async fn run(){
let role=arg("LAB_ROLE");assert!(["bootstrap","send","receive"].contains(&role.as_str()));
let key=Keypair::generate_ed25519();let me=key.public().to_peer_id();
let mut swarm=SwarmBuilder::with_existing_identity(key).with_tokio().with_tcp(tcp::Config::default(),noise::Config::new,yamux::Config::default).unwrap().with_behaviour(|key|Behaviour{kad:kad::Behaviour::new(me,kad::store::MemoryStore::new(me)),identify:identify::Behaviour::new(identify::Config::new("/dh/test/kad/1".into(),key.public())),ping:ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(1)))}).unwrap().with_swarm_config(|c|c.with_idle_connection_timeout(Duration::from_secs(120))).build();
swarm.behaviour_mut().kad.set_mode(Some(kad::Mode::Server));
let listen:Multiaddr=arg("LAB_LISTEN").parse().unwrap();assert!(private(&listen));swarm.listen_on(listen).unwrap();
println!("IDENTITY role={role} peer={me}");
if role!="bootstrap"{let a:Multiaddr=arg("LAB_BOOT").parse().unwrap();assert!(private(&a));let Some(Protocol::P2p(p))=a.iter().last() else{panic!("pinned bootstrap required")};swarm.behaviour_mut().kad.add_address(&p,a.clone());swarm.dial(a).unwrap();}
let mut target=None;let mut found=false;let mut connected=false;let mut passed=false;let mut tick=tokio::time::interval(Duration::from_millis(200));
loop{tokio::select!{
_=tick.tick()=>{
if std::path::Path::new(&arg("LAB_STOP")).exists(){if role=="send"{assert!(passed);}println!("LAB_STOP {role}");break;}
if role=="send" && target.is_none(){if let Ok(s)=std::fs::read_to_string(arg("LAB_DEST_FILE")){if let Ok(p)=s.trim().parse::<PeerId>(){target=Some(p);swarm.behaviour_mut().kad.get_closest_peers(p);println!("QUERY {p}");}}}
},
ev=swarm.select_next_some()=>match ev{
SwarmEvent::NewListenAddr{address,..}=>println!("LISTEN {address}"),
SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received{peer_id,info,..}))=>{for a in info.listen_addrs.into_iter().filter(private){swarm.behaviour_mut().kad.add_address(&peer_id,a);}},
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::RoutingUpdated{peer,..}))=>println!("ROUTING {peer}"),
SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{result:kad::QueryResult::GetClosestPeers(Ok(ok)),..}))=>{for p in ok.peers{if Some(p.peer_id)==target && !found{for a in p.addrs.into_iter().filter(private){found=true;println!("DHT_FOUND {} {}",p.peer_id,a);let a=match a.iter().last(){Some(Protocol::P2p(id))=>{assert_eq!(id,p.peer_id);a},_=>a.with(Protocol::P2p(p.peer_id))};if swarm.is_connected(&p.peer_id){connected=true;println!("AUTHENTICATED_EXISTING {}",p.peer_id);}else{swarm.dial(a).unwrap();}break;}}}},
SwarmEvent::ConnectionEstablished{peer_id,..} if Some(peer_id)==target=>{assert!(found);connected=true;println!("AUTHENTICATED {peer_id}");},
SwarmEvent::Behaviour(BehaviourEvent::Ping(e)) if Some(e.peer)==target && connected && e.result.is_ok()=>{if !passed{passed=true;println!("DHT_PING_PASS");}},
SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>println!("DIAL_ERROR {peer_id:?} {error}"),
_=>{}
}}}
}
