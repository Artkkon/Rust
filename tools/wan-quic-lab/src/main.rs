//! Isolated QUIC-only WAN lab. No production state or keys.
use futures::StreamExt;
use libp2p::{
    identity::Keypair, multiaddr::Protocol,
    request_response::{self as rr, ProtocolSupport},
    swarm::{dial_opts::{DialOpts, PeerCondition}, NetworkBehaviour, SwarmEvent},
    Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{env, fs, time::Duration};

#[derive(Debug, Serialize, Deserialize)]
struct Data { bytes: Vec<u8>, digest: [u8;32] }
#[derive(Debug, Serialize, Deserialize)]
struct Ack { digest: [u8;32] }
#[derive(NetworkBehaviour)]
struct Behaviour { data: rr::cbor::Behaviour<Data,Ack> }

fn arg(k: &str) -> String { env::var(k).expect(k) }
fn payload(peer: PeerId) -> Data {
    let seed = Sha256::digest(peer.to_bytes());
    let bytes: Vec<u8> = (0..65536).map(|i| seed[i%32] ^ ((i*17)%251) as u8).collect();
    let digest = Sha256::digest(&bytes).into();
    Data { bytes, digest }
}
fn valid_addr(a: &Multiaddr) -> bool {
    matches!(a.iter().collect::<Vec<_>>().as_slice(),
        [Protocol::Ip4(ip), Protocol::Udp(port), Protocol::QuicV1]
        if !ip.is_unspecified() && !ip.is_multicast() && *port >= 1024)
}
#[tokio::main]
async fn main() {
    tokio::time::timeout(Duration::from_secs(150), run()).await.expect("lab deadline");
}
async fn run() {
    let role=arg("DH_ROLE"); assert!(role=="dialer" || role=="puncher");
    let listen: Multiaddr=arg("DH_LISTEN").parse().unwrap(); assert!(valid_addr(&listen));
    let file=arg("DH_PEER_FILE"); assert!(!std::path::Path::new(&file).exists());
    let key=Keypair::generate_ed25519();
    let me=key.public().to_peer_id();
    let mut swarm=SwarmBuilder::with_existing_identity(key).with_tokio().with_quic()
        .with_behaviour(|_| Behaviour {
            data: rr::cbor::Behaviour::new(
              [(StreamProtocol::new("/dh/test/wan-quic/1"),ProtocolSupport::Full)],
              rr::Config::default().with_request_timeout(Duration::from_secs(20))),
        }).unwrap().with_swarm_config(|c|c.with_idle_connection_timeout(Duration::from_secs(45))).build();
    swarm.listen_on(listen.clone()).unwrap();
    let mut ticks=tokio::time::interval(Duration::from_millis(100));
    let mut expected: Option<(PeerId,Multiaddr)>=None;
    let mut ready=false;
    let mut out=None;
    let mut received=0u32;
    let mut ack_sent=false;
    let mut ack_received=false;
    let mut complete_at=None;
    loop {
        tokio::select! {
            _=ticks.tick()=>{
                if let Some(t)=complete_at {
                    if tokio::time::Instant::now() >= t {
                        assert_eq!(received,1); assert!(ack_sent && ack_received);
                        println!("PASS role={role} direct_quic=true authenticated=true bytes_each=65536 received_once=true");
                        return;
                    }
                }
                if ready && expected.is_none() {
                    if let Ok(line)=fs::read_to_string(&file) {
                        let p:Vec<_>=line.split_whitespace().collect();
                        if p.len()!=2 {continue}
                        let peer:PeerId=p[0].parse().unwrap(); assert_ne!(peer,me);
                        let addr:Multiaddr=p[1].parse().unwrap(); assert!(valid_addr(&addr));
                        expected=Some((peer,addr.clone()));
                        let d=DialOpts::peer_id(peer).condition(PeerCondition::Always).addresses(vec![addr]);
                        let d=if role=="puncher"{d.override_role().allocate_new_port().build()}else{d.build()};
                        swarm.dial(d).unwrap();
                        println!("DIAL_STARTED role={role}");
                    }
                }
                if ack_sent && ack_received && complete_at.is_none(){
                    complete_at=Some(tokio::time::Instant::now()+Duration::from_secs(3));
                }
            },
            ev=swarm.select_next_some()=>match ev {
                SwarmEvent::NewListenAddr{ address,.. }=>{
                    assert_eq!(address,listen);
                    ready=true; println!("READY role={role} peer={me} listen={address}");
                },
                SwarmEvent::ConnectionEstablished{peer_id,endpoint,..}=>{
                    let (peer,addr)=expected.as_ref().expect("unplanned incoming connection");
                    assert_eq!(peer_id,*peer,"unexpected peer");
                    assert!(!endpoint.is_relayed());
                    let actual:Vec<_>=endpoint.get_remote_address().iter().collect();
                    let want:Vec<_>=addr.iter().collect();
                    assert!(actual.starts_with(&want),"unexpected network endpoint");
                    println!("DIRECT_AUTHENTICATED role={role} endpoint={:?}",endpoint);
                    if out.is_none() {
                        out=Some(swarm.behaviour_mut().data.send_request(&peer_id,payload(me)));
                    }
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::Message{peer,message,..}))=>{
                    assert_eq!(peer,expected.as_ref().unwrap().0,"wrong peer");
                    match message {
                        rr::Message::Request{request,channel,..}=>{
                            let want=payload(peer);
                            assert_eq!(request.bytes,want.bytes);
                            assert_eq!(request.digest,want.digest);
                            assert_eq!(<[u8;32]>::from(Sha256::digest(&request.bytes)),request.digest);
                            received+=1; assert_eq!(received,1);
                            println!("PAYLOAD_VERIFIED bytes={} digest={:02x?}",request.bytes.len(),request.digest);
                            swarm.behaviour_mut().data.send_response(channel,Ack{digest:request.digest}).unwrap();
                        },
                        rr::Message::Response{request_id,response}=>{
                            assert_eq!(Some(request_id),out);
                            assert_eq!(response.digest,payload(me).digest);
                            assert!(!ack_received); ack_received=true;
                            println!("ACK_VERIFIED digest={:02x?}",response.digest);
                        },
                    }
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::ResponseSent{peer,..}))=>{
                    assert_eq!(peer,expected.as_ref().unwrap().0); assert!(!ack_sent); ack_sent=true;
                    println!("ACK_SENT");
                },
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::OutboundFailure{error,..}))=>panic!("outbound request failed: {error}"),
                SwarmEvent::Behaviour(BehaviourEvent::Data(rr::Event::InboundFailure{error,..}))=>panic!("inbound request failed: {error}"),
                SwarmEvent::OutgoingConnectionError{peer_id,error,..}=>panic!("dial failed for {peer_id:?}: {error}"),
                SwarmEvent::ListenerError{error,..}=>panic!("listener failed: {error}"),
                _=>{}
            }
        }
    }
}
