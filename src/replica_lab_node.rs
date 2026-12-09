//! Explicit one-shot LAN laboratory commands; no normal daemon changes.
use crate::demo_payload_transport::{bounded,parse_lan_ip,Listener};
use crate::{replica_lab,replica_journal,replica_server};
use libp2p::identity::Keypair;
use std::{ffi::{OsStr,OsString},path::PathBuf,time::Duration};

pub(super) fn run(command:&str,mut args:impl Iterator<Item=OsString>)
    ->Result<(),Box<dyn std::error::Error+Send+Sync>>{
    if command=="demo-dhrp-verify-receipt"{return Ok(replica_lab::verify_saved(args)?);}
    let root=PathBuf::from(args.next().ok_or("missing private laboratory journal path")?);
    if command=="demo-dhrp-check"{
        if args.next().is_some(){return Err("unexpected laboratory check argument".into());}
        let ticket=replica_lab::prompt_ticket()?;
        let (membership,genesis)=ticket.verified()?;
        let head=replica_journal::load(&root,&genesis,&membership,&ticket.approval.operation_hash)?;
        println!("DHCJ journal verified: sequence {}, operation {}",head.sequence(),hex::encode(head.hash()));
        println!("Approved ciphertext hash: {}",hex::encode(ticket.approval.record_hash));
        return Ok(());
    }
    if command=="demo-dhrp-export"{
        let output=PathBuf::from(args.next().ok_or("missing new private sibling DHDR path")?);
        if args.next().is_some(){return Err("unexpected laboratory export argument".into());}
        let ticket=replica_lab::prompt_ticket()?;
        let (membership,genesis)=ticket.verified()?;
        let a=ticket.approval;
        replica_journal::export_latest(&root,&genesis,&membership,&a.operation_hash,a.sequence,
            &a.record_hash,a.record_len,&output)?;
        println!("Verified DHDR exported: {} bytes, BLAKE3 {}",a.record_len,hex::encode(a.record_hash));
        return Ok(());
    }
    let fetch=command=="demo-dhrf-serve-pinned";
    let pinned=command=="demo-dhrp-receive-pinned" || fetch;
    if command!="demo-dhrp-receive" && !pinned{return Err("unknown laboratory command".into());}
    let port:u16=args.next().and_then(|v|v.into_string().ok()).ok_or("missing laboratory port")?.parse()?;
    if port==0{return Err("laboratory requires explicit nonzero port".into());}
    #[cfg(any(windows, target_os="linux"))]
    let identity_pin=if pinned{
        if args.next().as_deref()!=Some(OsStr::new("--instance")){return Err("persistent receiver requires --instance <dhrp-lab-name> --expect-peer-id <peer>".into());}
        Some(crate::replica_lab_identity::take_pin(&mut args)?)
    }else{None};
    #[cfg(not(any(windows, target_os="linux")))]
    if pinned{return Err("protected laboratory receiver is supported on Windows/Linux only".into());}
    let (bind_ip,client_ip)=match args.next(){
        None=>(std::net::Ipv4Addr::LOCALHOST,std::net::Ipv4Addr::LOCALHOST),
        Some(flag) if flag=="--lan-ip"=>{
            let bind=parse_lan_ip(&args.next().and_then(|v|v.into_string().ok()).ok_or("missing LAN bind IP")?)?;
            if args.next().as_deref()!=Some(OsStr::new("--client-ip")){return Err("missing --client-ip".into());}
            let client=parse_lan_ip(&args.next().and_then(|v|v.into_string().ok()).ok_or("missing LAN sender IP")?)?;
            (bind,client)
        }
        _=>return Err("unexpected laboratory argument".into()),
    };
    if args.next().is_some(){return Err("unexpected laboratory arguments".into());}
    #[cfg(any(windows, target_os="linux"))]
    let (key,_identity_lock)=match identity_pin{
        Some((instance,expected))=>{
            let (key,lock)=crate::replica_lab_identity::load(&instance,&expected)?;
            (key,Some(lock))
        }
        None=>(Keypair::generate_ed25519(),None),
    };
    #[cfg(not(any(windows, target_os="linux")))]
    let key=Keypair::generate_ed25519();
    let local=key.public().to_peer_id();
    println!("Laboratory receiver PeerId: {local}");
    println!("No socket is listening during manual approval.");
    let ticket=replica_lab::prompt_ticket()?;
    if ticket.approval.receiver!=local{return Err("ticket differs from this receiver PeerId".into());}
    let (membership,genesis)=ticket.verified()?;
    if fetch{
        // No journal creation, repair, export, or pin advancement here.
        let current=ticket.approval.operation_hash;
        let pin=*blake3::hash(ticket.text().as_bytes()).as_bytes();
        let client_text=replica_lab::line("Enter the independently compared NEW DHRF client PeerId:",127)?;
        let client:libp2p::PeerId=client_text.parse()?;
        if client.to_string()!=client_text{return Err("noncanonical DHRF client PeerId".into());}
        let scope=crate::replica_fetch_auth::Scope::from_ticket(&ticket,&pin,client)?;
        // Do not touch the journal until fresh proof and EOF are verified.
        // fetch_authorized replays the exact pinned existing head.
        let policy=crate::replica_fetch_server::Policy{root,genesis,membership,current,scope};
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async{
            let listener=bounded(Duration::from_secs(8),Listener::bind_at(&key,port,bind_ip,client_ip)).await?;
            println!("DHRF READY on {bind_ip}:{}; now confirm retrieval on owner.",listener.port);
            let connection=bounded(Duration::from_secs(300),listener.accept(client)).await?;
            bounded(crate::demo_payload_transport::EXCHANGE,connection.exchange_replica_fetch(|mut stream,remote,local|async move{
                crate::replica_fetch_server::serve(&mut stream,policy,remote,local).await
            })).await
        })?;
        println!("DHRF laboratory response sent; no proof of owner receipt or decryption.");
        return Ok(());
    }
    replica_journal::init(&root,&genesis)?;
    let current=*genesis.hash();
    let policy=replica_server::Policy{root,genesis,membership,current,approval:ticket.approval};
    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async{
        let listener=bounded(Duration::from_secs(8),Listener::bind_at(&key,port,bind_ip,client_ip)).await?;
        println!("DHRP READY on {bind_ip}:{}; now confirm transfer on sender.",listener.port);
        let host=&key;
        let expected=policy.approval.sender;
        bounded(Duration::from_secs(300),async move{
            listener.accept(expected).await?.exchange_replica(|mut s,remote,local|async move{
                replica_server::serve(&mut s,policy,remote,local,host,replica_lab::clock).await
            }).await
        }).await
    })?;
    println!("DHRP laboratory receive complete; signed receipt sent. Preserve ticket and journal.");
    Ok(())
}
