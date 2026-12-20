//! Test-only owner for the physical DHRP/DHRF experiment. Private keys,
//! grants and the plaintext stay in this process. No workload execution.
#[path = "common.rs"]
mod common;
use crate::{
    demo_payload_transport::{self as transport, bounded, EXCHANGE},
    owner_data::{self, DataContext, DataKind},
    privacy_profile::PrivacyProfile,
    replica_batch::{InitialBatch, TicketEvidence},
    replica_fetch_auth::Scope,
    replica_fetch_session,
    replica_grant::{self, Permission},
    replica_lab::{self, MultiTicket, Ticket},
    replica_membership::{self, Context, Member, VerifiedMembership},
    replica_operation::{self, Head, Policy, Transfer},
    replica_receipt,
    replica_session::{self, Approval},
    tenant_identity::WorkloadId,
    workload_envelope::{OwnerEncryptionKey, OwnerWrappedWorkloadKey},
    workload_keys::WorkloadKeyMaterial,
};
use common::{Result, Run};
use ed25519_dalek::SigningKey;
use libp2p::{identity::Keypair, PeerId};
use std::net::SocketAddrV4;

const PLAIN: &[u8] = b"\0asm\x01\0\0\0";

struct Placement {
    signer: SigningKey,
    roster: Vec<u8>,
    membership: VerifiedMembership,
    policy: Policy,
    dek: WorkloadKeyMaterial,
    context: DataContext,
    record: Vec<u8>,
}

struct Target {
    address: SocketAddrV4,
    sender: Keypair,
    ticket: MultiTicket,
    text: String,
    pin: [u8; 32],
    operation: Vec<u8>,
    grant: Vec<u8>,
}

impl Placement {
    fn new(peers: [PeerId; 2]) -> Result<Self> {
        let workload_id = WorkloadId::from_bytes(rand::random());
        let dek = WorkloadKeyMaterial::generate(workload_id)?;
        let profile = PrivacyProfile::Standard;
        let manifest_hash = *blake3::hash(b"DH-DHRP-PHYSICAL-01 synthetic module").as_bytes();
        let owner = OwnerEncryptionKey::generate()?;
        let envelope =
            OwnerWrappedWorkloadKey::seal(&dek, &owner.public_key_bytes(), profile, manifest_hash)?;
        let context = DataContext {
            workload_id,
            epoch: 1,
            profile,
            manifest_hash,
            kind: DataKind::Payload,
            sequence: 0,
            record_id: rand::random(),
            envelope_hash: *blake3::hash(&envelope.to_bytes()).as_bytes(),
        };
        let record = owner_data::seal(&dek, context, PLAIN)?;
        let policy = Policy {
            profile: 0,
            manifest: manifest_hash,
            envelope: context.envelope_hash,
        };
        let signer = SigningKey::generate(&mut rand_crypto::rng());
        let ctx = Context {
            workload: *workload_id.as_bytes(),
            key_epoch: 1,
            replica_epoch: 1,
        };
        let members = peers.map(|peer| Member {
            peer,
            store: true,
            catch_up: false,
        });
        let roster = replica_membership::issue(&ctx, &members, &signer)?;
        let membership = VerifiedMembership::verify(
            &roster,
            ctx,
            blake3::hash(&roster).as_bytes(),
            signer.verifying_key().as_bytes(),
        )?;
        Ok(Self {
            signer,
            roster,
            membership,
            policy,
            dek,
            context,
            record,
        })
    }

    fn issue(
        &self,
        receiver: PeerId,
        address: SocketAddrV4,
        now: u64,
        expires: u64,
    ) -> Result<Target> {
        let sender = Keypair::generate_ed25519();
        let peer = sender.public().to_peer_id();
        let permission = Permission::Store;
        let head = Head::initial(&self.membership, receiver, self.policy)?;
        let grant = replica_grant::issue(
            &self.membership.grant_scope(&receiver, permission)?,
            now,
            expires,
            &self.signer,
        )?;
        let transfer = Transfer {
            sender: &peer,
            permission,
            grant: &grant,
            record: &self.record,
        };
        let operation = replica_operation::issue(
            &head,
            &self.membership,
            &transfer,
            now,
            expires,
            &self.signer,
        )?;
        let approval = Approval {
            sender: peer,
            receiver,
            permission,
            operation_hash: *blake3::hash(&operation).as_bytes(),
            grant_hash: *blake3::hash(&grant).as_bytes(),
            record_hash: *blake3::hash(&self.record).as_bytes(),
            record_len: self.record.len() as u32,
            sequence: 1,
        };
        let ticket = MultiTicket::new(Ticket {
            context: self.membership.context(),
            policy: self.policy,
            authority: *self.membership.authority(),
            roster: self.roster.clone(),
            membership_hash: *self.membership.hash(),
            approval,
        })?;
        let text = ticket.text();
        let pin = *blake3::hash(text.as_bytes()).as_bytes();
        Ok(Target {
            address,
            sender,
            ticket,
            text,
            pin,
            operation,
            grant,
        })
    }
}

impl Target {
    fn evidence(&self) -> TicketEvidence<'_> {
        TicketEvidence {
            text: &self.text,
            pin: &self.pin,
            operation: &self.operation,
            grant: &self.grant,
        }
    }

    fn approval(&self) -> Approval {
        self.ticket.fields().approval
    }

    async fn exchange(
        &self,
        record: &[u8],
        replay: bool,
    ) -> Result<Option<[u8; replica_receipt::LEN]>> {
        let a = self.approval();
        let conn = bounded(
            EXCHANGE,
            transport::dial_at(
                &self.sender,
                *self.address.ip(),
                self.address.port(),
                a.receiver,
            ),
        )
        .await
        .map_err(|_| "DHRP peer connection failed")?;
        let response = bounded(
            EXCHANGE,
            conn.exchange_replica(|mut stream, remote, local| async move {
                replica_session::client(
                    &mut stream,
                    a,
                    remote,
                    local,
                    &self.operation,
                    &self.grant,
                    record,
                )
                .await
            }),
        )
        .await;
        match response {
            Ok(_) if replay => Err("unexpected second receipt"),
            Ok(receipt) => Ok(Some(receipt)),
            // A disconnect alone proves nothing. The second process must
            // independently verify the precise rejection and retained head
            // before it can release the fetch stage.
            Err(e)
                if replay
                    && !matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::InvalidInput
                    ) =>
            {
                Ok(None)
            }
            Err(_) => Err("DHRP session failed"),
        }
    }

    async fn store(
        &self,
        dir: &Run,
        name: &str,
        record: &[u8],
    ) -> Result<[u8; replica_receipt::LEN]> {
        let receipt = self
            .exchange(record, false)
            .await?
            .ok_or("missing receipt")?;
        replica_receipt::verify(&self.ticket.receipt_scope(), &receipt)?;
        let file = format!("{name}.dhrc");
        dir.publish(&file, receipt)?;
        replica_lab::load_multi_saved(
            &dir.0.join(format!("{name}.ticket")),
            &self.pin,
            &dir.0.join(file),
            &self.ticket.fields().membership_hash,
        )?;
        println!("LAB {name} DHRC verified");
        Ok(receipt)
    }

    async fn fetch(&self, client: &Keypair, signer: &SigningKey) -> Result<Vec<u8>> {
        let scope =
            Scope::from_multi_ticket(&self.ticket, &self.pin, client.public().to_peer_id())?;
        bounded(EXCHANGE, async {
            let conn = transport::dial_at(
                client,
                *self.address.ip(),
                self.address.port(),
                self.approval().receiver,
            )
            .await?;
            conn.exchange_replica_fetch(|mut stream, remote, local| async move {
                replica_fetch_session::client(&mut stream, scope, remote, local, |s, challenge| {
                    s.sign(challenge, signer)
                })
                .await
            })
            .await
        })
        .await
        .map_err(|_| "alternate DHRF failed")
    }
}

async fn run() -> Result<()> {
    let first = SocketAddrV4::new(common::ip("DH_DHRP_IP1")?, common::port("DH_DHRP_PORT1")?);
    let second = SocketAddrV4::new(common::ip("DH_DHRP_IP2")?, common::port("DH_DHRP_PORT2")?);
    if first == second
        || first.ip().is_loopback() != second.ip().is_loopback()
        || (first.ip() == second.ip() && !first.ip().is_loopback())
    {
        return Err("expected two distinct private endpoints or two loopback endpoints");
    }
    let dir = Run::create("owner")?;
    let p1 = common::peer(&dir.input("host1.peer").await?)?;
    let p2 = common::peer(&dir.input("host2.peer").await?)?;
    if p1 == p2 || dir.input("issue").await? != "both-ready" {
        return Err("two independently confirmed receivers required");
    }
    let placement = Placement::new([p1, p2])?;
    let client = Keypair::generate_ed25519();
    // Start the real, unmodified operation window only after both receivers
    // have bound and the operator has confirmed both out-of-band peer pins.
    let now = replica_lab::clock()?;
    let expires = now.checked_add(300).ok_or("invalid expiration")?;
    let a = placement.issue(p1, first, now, expires)?;
    let b = placement.issue(p2, second, now, expires)?;
    let record = &placement.record;
    let batch = InitialBatch::verify_tickets(
        &placement.membership,
        placement.policy,
        record,
        blake3::hash(record).as_bytes(),
        &[a.evidence(), b.evidence()],
    )?;
    if a.approval().operation_hash == b.approval().operation_hash || a.pin == b.pin {
        return Err("operations must be distinct");
    }
    dir.publish("roster.pin", hex::encode(placement.membership.hash()))?;
    dir.publish("fetch.peer", client.public().to_peer_id().to_string())?;
    for (name, target) in [("host1", &a), ("host2", &b)] {
        dir.publish(&format!("{name}.ticket"), &target.text)?;
        dir.publish(&format!("{name}.pin"), hex::encode(target.pin))?;
    }
    dir.publish("expires", expires.to_string())?;
    println!("LAB ISSUED expires_unix={expires}");
    if dir.input("host1.ready").await? != hex::encode(a.pin)
        || dir.input("host2.ready").await? != hex::encode(b.pin)
    {
        return Err("receiver readiness differs from pinned tickets");
    }
    let live = || {
        if !(now..expires).contains(&replica_lab::clock()?) {
            return Err("operation no longer live, preserve run and start afresh");
        }
        Ok(())
    };
    live()?;
    let one = a.store(&dir, "host1", record).await?;
    live()?;
    let two = b.store(&dir, "host2", record).await?;
    if one == two
        || !batch
            .verify_receipts(&[(p1, &one), (p2, &two)])?
            .is_complete()
        || batch.verify_receipts(&[(p1, &two), (p2, &one)]).is_ok()
    {
        return Err("two independent receipts required");
    }
    println!("LAB VERIFIED receipts=2/2");
    let op2 = hex::encode(b.approval().operation_hash);
    if dir.input("first.stopped").await? != hex::encode(a.approval().operation_hash)
        || dir.input("replay.ready").await? != format!("replay-{op2}")
    {
        return Err("first exit or second replay marker mismatch");
    }
    live()?;
    b.exchange(record, true).await?;
    if dir.input("fetch.ready").await? != format!("fetch-{op2}") {
        return Err("receiver did not attest replay rejection");
    }
    let fetched = b.fetch(&client, &placement.signer).await?;
    if &fetched != record
        || owner_data::open(&placement.dek, placement.context, &fetched)?.as_slice() != PLAIN
    {
        return Err("alternate fetch differs from original DHDR or plaintext");
    }
    println!("LAB VERIFIED alternate=2 ciphertext=exact plaintext=exact");
    dir.publish("complete", op2)
}

#[tokio::test]
#[ignore = "manual three-process DHRP laboratory, see DecentralHost-Handoff.md"]
async fn owner() -> Result<()> {
    common::limited(run()).await
}
