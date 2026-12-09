//! Explicit single-replica laboratory setup. The public ticket is manually
//! pinned by the operator on both machines, never accepted from the network.
use crate::demo_payload_transport::hex_field;
use crate::replica_grant::Permission;
use crate::replica_membership::{Context,VerifiedMembership};
use crate::replica_operation::{Head,Policy};
use crate::replica_receipt;
use crate::replica_session::Approval;
use libp2p::PeerId;
use std::{io::{self,BufRead,Read,Write},path::Path,time::{SystemTime,UNIX_EPOCH}};

const MAX_TICKET:usize=4096;

pub(super) fn clock()->Result<u64,&'static str>{
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs()).map_err(|_|"invalid local Unix clock")
}

pub(super) fn line(prompt:&str,limit:usize)->Result<String,&'static str>{
    eprintln!("{prompt}");
    io::stderr().flush().map_err(|_|"cannot flush laboratory prompt")?;
    let mut line=String::new();
    io::stdin().lock().take((limit+2) as u64).read_line(&mut line).map_err(|_|"cannot read laboratory input")?;
    if !line.ends_with('\n'){return Err("incomplete or overlong laboratory input");}
    line.pop();
    if line.ends_with('\r'){line.pop();}
    if line.len()>limit || !line.is_ascii(){return Err("invalid laboratory input");}
    Ok(line)
}

pub(super) struct Ticket{
    pub(super) context:Context,
    pub(super) policy:Policy,
    pub(super) authority:[u8;32],
    pub(super) roster:Vec<u8>,
    pub(super) membership_hash:[u8;32],
    pub(super) approval:Approval,
}

impl Ticket {
    pub(super) fn text(&self)->String{
        let a=self.approval;
        format!("DHRP-LAB-1 {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            a.sender,a.receiver,hex::encode(self.context.workload),self.context.key_epoch,self.policy.profile,
            hex::encode(self.policy.manifest),hex::encode(self.policy.envelope),hex::encode(self.authority),
            hex::encode(&self.roster),hex::encode(self.membership_hash),hex::encode(a.operation_hash),
            hex::encode(a.grant_hash),hex::encode(a.record_hash),a.record_len)
    }

    pub(super) fn parse(text:&str,pin:&[u8;32])->Result<Self,&'static str>{
        if text.len()>MAX_TICKET || !text.is_ascii() || blake3::hash(text.as_bytes()).as_bytes()!=pin{
            return Err("laboratory ticket does not match independently approved hash");
        }
        let fields:Vec<_>=text.split(' ').collect();
        if fields.len()!=15 || fields[0]!="DHRP-LAB-1"{return Err("invalid laboratory ticket format");}
        let sender:PeerId=fields[1].parse().map_err(|_|"invalid laboratory sender")?;
        let receiver:PeerId=fields[2].parse().map_err(|_|"invalid laboratory receiver")?;
        let context=Context{workload:hex_field(fields[3])?,key_epoch:fields[4].parse().map_err(|_|"invalid key epoch")?,replica_epoch:1};
        let policy=Policy{profile:fields[5].parse().map_err(|_|"invalid privacy profile")?,manifest:hex_field(fields[6])?,envelope:hex_field(fields[7])?};
        let authority=hex_field(fields[8])?;
        if fields[9].len()>1024{return Err("laboratory roster exceeds limit");}
        let roster=hex::decode(fields[9]).map_err(|_|"invalid laboratory roster")?;
        let membership_hash=hex_field(fields[10])?;
        let approval=Approval{sender,receiver,permission:Permission::Store,operation_hash:hex_field(fields[11])?,
            grant_hash:hex_field(fields[12])?,record_hash:hex_field(fields[13])?,
            record_len:fields[14].parse().map_err(|_|"invalid laboratory record length")?,sequence:1};
        let ticket=Self{context,policy,authority,roster,membership_hash,approval};
        if ticket.text()!=text{return Err("noncanonical laboratory ticket");}
        ticket.verified()?;
        Ok(ticket)
    }

    pub(super) fn verified(&self)->Result<(VerifiedMembership,Head),&'static str>{
        self.approval.validate().map_err(|_|"invalid laboratory approval")?;
        if self.context.replica_epoch!=1 || self.approval.sequence!=1
            || self.approval.permission!=Permission::Store || self.policy.profile!=0
            || self.roster.get(46..48)!=Some(&[0,1][..]){
            return Err("laboratory requires one Standard storage replica and initial sequence");
        }
        let membership=VerifiedMembership::verify(&self.roster,self.context,&self.membership_hash,&self.authority)?;
        membership.grant_scope(&self.approval.receiver,Permission::Store)?;
        let genesis=Head::initial(&membership,self.approval.receiver,self.policy)?;
        Ok((membership,genesis))
    }

    pub(super) fn receipt_scope(&self)->replica_receipt::Scope{
        let a=self.approval;
        replica_receipt::Scope{workload:self.context.workload,key_epoch:self.context.key_epoch,
            replica_epoch:self.context.replica_epoch,membership:self.membership_hash,sequence:a.sequence,
            permission:a.permission,operation:a.operation_hash,grant:a.grant_hash,record:a.record_hash,
            record_len:a.record_len,replica:a.receiver}
    }
}

pub(super) fn prompt_ticket()->Result<Ticket,&'static str>{
    let text=line("Paste the public DHRP laboratory ticket from the owner console:",MAX_TICKET)?;
    let pin=hex_field(&line("Enter the independently compared ticket BLAKE3 hash (64 hex):",64)?)?;
    Ticket::parse(&text,&pin)
}

/// Load a previously retained exact ticket and verify its original receipt.
/// The caller provides an independently retained ticket pin.
pub(super) fn load_saved(ticket:&Path,pin:&[u8;32],receipt:&Path)->Result<Ticket,&'static str>{
    let read=|path:&Path,limit:usize|->Result<Vec<u8>,&'static str>{
        let mut bytes=Vec::new();
        crate::owner_file_access::open_regular(path,true)?.take((limit+1) as u64)
            .read_to_end(&mut bytes).map_err(|_|"cannot read laboratory file")?;
        if bytes.len()>limit{return Err("laboratory file exceeds limit");}
        Ok(bytes)
    };
    let bytes=read(ticket,MAX_TICKET)?;
    let ticket=Ticket::parse(std::str::from_utf8(&bytes).map_err(|_|"invalid ticket encoding")?,pin)?;
    replica_receipt::verify(&ticket.receipt_scope(),&read(receipt,replica_receipt::LEN)?)?;
    Ok(ticket)
}

pub(super) fn verify_saved(mut args:impl Iterator<Item=std::ffi::OsString>)->Result<(),&'static str>{
    let usage="demo-dhrp-verify-receipt <private-ticket> <independent-ticket-hash> <private-receipt>";
    let ticket=args.next().ok_or(usage)?;
    let pin=hex_field(&args.next().and_then(|v|v.into_string().ok()).ok_or(usage)?)?;
    let receipt=args.next().ok_or(usage)?;
    if args.next().is_some(){return Err(usage);}
    load_saved(Path::new(&ticket),&pin,Path::new(&receipt))?;
    println!("DHRC signature and exact approved replica operation verified. No proof of continued retention.");
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::replica_membership::{self,Member};
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;

    fn fixture()->Ticket{
        let sender=Keypair::generate_ed25519().public().to_peer_id();
        let receiver=Keypair::generate_ed25519().public().to_peer_id();
        let key=SigningKey::generate(&mut rand::rngs::OsRng);
        let context=Context{workload:[7;32],key_epoch:1,replica_epoch:1};
        let roster=replica_membership::issue(&context,&[Member{peer:receiver,store:true,catch_up:false}],&key).unwrap();
        Ticket{context,policy:Policy{profile:0,manifest:[2;32],envelope:[3;32]},authority:key.verifying_key().to_bytes(),
            membership_hash:*blake3::hash(&roster).as_bytes(),roster,
            approval:Approval{sender,receiver,permission:Permission::Store,operation_hash:[4;32],
                grant_hash:[5;32],record_hash:[6;32],record_len:255,sequence:1}}
    }

    #[test]
    fn public_ticket_exact_pin_and_canonical_context(){
        let t=fixture();let text=t.text();let hash=blake3::hash(text.as_bytes());
        let parsed=Ticket::parse(&text,hash.as_bytes()).unwrap();
        assert_eq!(parsed.text(),text);
        assert!(Ticket::parse(&text,&[0;32]).is_err());
        let mut fields:Vec<_>=text.split(' ').map(str::to_owned).collect();
        for (i,replacement) in [(0,"DHRP-LAB-2"),(4,"01"),(5,"2"),(9,"00"),(14,"0")]{
            let original=std::mem::replace(&mut fields[i],replacement.to_owned());
            let wrong=fields.join(" ");
            assert!(Ticket::parse(&wrong,blake3::hash(wrong.as_bytes()).as_bytes()).is_err());
            fields[i]=original;
        }
    }

    #[test]
    fn ticket_cannot_replace_receiver_or_authority(){
        let mut t=fixture();
        t.approval.receiver=Keypair::generate_ed25519().public().to_peer_id();
        let text=t.text();
        assert!(Ticket::parse(&text,blake3::hash(text.as_bytes()).as_bytes()).is_err());
        let mut t=fixture();t.authority=SigningKey::generate(&mut rand::rngs::OsRng).verifying_key().to_bytes();
        let text=t.text();
        assert!(Ticket::parse(&text,blake3::hash(text.as_bytes()).as_bytes()).is_err());
    }
}
