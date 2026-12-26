//! Owner-only entry point. User interaction and key derivation finish before dialing.
use crate::{
    demo_payload_auth::Operation,
    demo_payload_transport::{hex_field, parse_lan_ip, transfer_at, Approval},
    owner_key_registry::KeyCheckpoint,
    signed_owner_envelope::SignedOwnerEnvelope,
    tenant_identity::WorkloadId,
    tenant_identity_recovery::WorkloadAuthoritySigner,
};
use libp2p::{identity::Keypair, PeerId};
use std::{
    ffi::OsString,
    io::{self, BufRead, Read},
    path::PathBuf,
};

// The operator supplies independent pins; neither the host nor the
// ciphertext may select the local freshness journal or signed envelope.
struct Freshness {
    registry: PathBuf,
    journal: PathBuf,
    envelope: PathBuf,
    fingerprint: [u8; 16],
    workload: WorkloadId,
    epoch: u32,
    checkpoint_hash: [u8; 32],
}

impl Freshness {
    fn current(&self) -> Result<KeyCheckpoint, &'static str> {
        crate::owner_file_access::check_private_parent(&self.registry.join("registry-probe"))?;
        crate::owner_file_access::check_private_parent(&self.journal.join("freshness-probe"))?;
        let registry = std::fs::canonicalize(&self.registry)
            .map_err(|_| "cannot resolve registry directory")?;
        let journal = std::fs::canonicalize(&self.journal)
            .map_err(|_| "cannot resolve freshness directory")?;
        if registry.starts_with(&journal) || journal.starts_with(&registry) {
            return Err("freshness journal must be in a separate nonnested private directory");
        }
        let checkpoint = KeyCheckpoint::load_pinned(
            &registry,
            &self.fingerprint,
            self.workload,
            self.epoch,
            &self.checkpoint_hash,
        )?;
        let current = KeyCheckpoint::require_current(
            &journal,
            &self.fingerprint,
            self.workload,
            self.epoch,
            &self.checkpoint_hash,
        )?;
        if checkpoint != current {
            return Err("DHPF checkpoint differs from freshness journal");
        }
        Ok(checkpoint)
    }

    fn envelope(&self, checkpoint: &KeyCheckpoint) -> Result<SignedOwnerEnvelope, &'static str> {
        crate::owner_vault::load_pinned_envelope(&self.envelope, checkpoint.envelope_hash())
    }

    fn verify(
        &self,
        signer: &WorkloadAuthoritySigner,
    ) -> Result<SignedOwnerEnvelope, &'static str> {
        let checkpoint = self.current()?;
        let envelope = self.envelope(&checkpoint)?;
        let (workload, epoch, _, _) = envelope.verify(signer)?.context();
        if workload != self.workload || epoch != u64::from(self.epoch) {
            return Err("DHPF envelope scope mismatch");
        }
        Ok(envelope)
    }
}

fn check_record(
    record: &[u8],
    envelope: &SignedOwnerEnvelope,
    signer: &WorkloadAuthoritySigner,
) -> Result<(), &'static str> {
    crate::dhdr_format::validate_payload(record)?;
    let (workload, epoch, profile, manifest) = envelope.verify(signer)?.context();
    let profile = match profile {
        crate::privacy_profile::PrivacyProfile::Standard => 0,
        crate::privacy_profile::PrivacyProfile::Preferred => 1,
        crate::privacy_profile::PrivacyProfile::Confidential => 2,
    };
    if &record[6..38] != workload.as_bytes()
        || record[38..46] != epoch.to_be_bytes()
        || record[46] != profile
        || record[47..79] != manifest
        || &record[120..152] != blake3::hash(&envelope.to_bytes()).as_bytes()
    {
        return Err("DHPF record differs from current signed envelope context");
    }
    Ok(())
}

fn required_path(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<PathBuf, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new(flag)) {
        return Err("DHPF transfer requires --expect-checkpoint-hash, --registry, --freshness and --envelope");
    }
    args.next()
        .map(PathBuf::from)
        .ok_or("missing DHPF owner path")
}

pub(super) fn run(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    run_mode(args, false)
}
pub(super) fn run_replica(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    run_mode(args, true)
}
fn run_mode(mut args: impl Iterator<Item = OsString>, replica: bool) -> Result<(), &'static str> {
    let descriptor = PathBuf::from(args.next().ok_or("missing descriptor")?);
    let mut next = || {
        args.next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing DHPF owner argument")
    };
    let fingerprint = hex_field(&next()?)?;
    let port = next()?.parse().map_err(|_| "invalid DHPF port")?;
    let approval = Approval::parse(&mut args)?;
    let file = PathBuf::from(args.next().ok_or("missing private DHDR path")?);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-checkpoint-hash")) {
        return Err("DHPF transfer requires --expect-checkpoint-hash");
    }
    let checkpoint_hash = hex_field(
        &args
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing DHPF checkpoint hash")?,
    )?;
    let freshness = Freshness {
        registry: required_path(&mut args, "--registry")?,
        journal: required_path(&mut args, "--freshness")?,
        envelope: required_path(&mut args, "--envelope")?,
        fingerprint,
        workload: WorkloadId::from_bytes(approval.workload),
        epoch: approval.epoch,
        checkpoint_hash,
    };
    let receipt_dir = if replica {
        if approval.operation != Operation::Store {
            return Err("DHRP laboratory supports store only");
        }
        Some(required_path(&mut args, "--receipt-dir")?)
    } else {
        None
    };
    let host_ip = match args.next() {
        None => std::net::Ipv4Addr::LOCALHOST,
        Some(flag) if flag == "--lan-ip" => parse_lan_ip(
            &args
                .next()
                .and_then(|v| v.into_string().ok())
                .ok_or("missing DHPF LAN host IP")?,
        )?,
        _ => return Err("unexpected DHPF owner argument"),
    };
    if args.next().is_some() || port == 0 {
        return Err("invalid DHPF transfer arguments");
    }
    // Reject missing/stale local trust anchors before reading recovery input.
    let checkpoint = freshness.current()?;
    freshness.envelope(&checkpoint)?;
    let input = match approval.operation {
        Operation::Store => Some(crate::owner_data::read_private_bounded(
            &file,
            approval.len as usize,
        )?),
        Operation::Fetch => None,
    };
    let descriptor = crate::owner_vault::load_descriptor(&descriptor, &fingerprint)?;
    let (signer, replication_signer) = {
        let (phrase, passphrase) = crate::recovery_input()?;
        let signer = descriptor.derive_workload_authority(
            &phrase,
            &passphrase,
            WorkloadId::from_bytes(approval.workload),
            approval.epoch,
        )?;
        let replication = if replica {
            Some(descriptor.derive_replication_authority(
                &phrase,
                &passphrase,
                WorkloadId::from_bytes(approval.workload),
                1,
            )?)
        } else {
            None
        };
        (signer, replication)
    };
    let envelope = freshness.verify(&signer)?;
    if let Some(record) = input.as_ref() {
        check_record(record.as_slice(), &envelope, &signer)?;
    }
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
    if replica {
        let record = input.as_ref().ok_or("missing laboratory payload")?;
        return transfer_replica(
            &freshness,
            &signer,
            &replication_signer.ok_or("missing replication signer")?,
            approval,
            &key,
            host_ip,
            port,
            record.as_slice(),
            &receipt_dir.ok_or("missing receipt directory")?,
        );
    }
    println!("DHPF client PeerId {local}");
    println!(
        "DHPF workload authority {}",
        hex::encode(signer.public_key())
    );
    eprintln!("Start the one-shot host and enter its independently verified PeerId:");
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(128)
        .read_line(&mut line)
        .map_err(|_| "cannot read host pin")?;
    if line.len() >= 128 {
        return Err("host pin too long");
    }
    let host: PeerId = line
        .trim()
        .parse()
        .map_err(|_| "invalid trusted host PeerId")?;
    let scope = approval.scope(local, host);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start DHPF owner runtime")?;
    let response = runtime
        .block_on(transfer_at(
            &key,
            host_ip,
            port,
            scope,
            input.as_ref().map(|b| b.as_slice()),
            |challenge| {
                // A user may have waited at the host-pin prompt, or the
                // journal may have advanced during connection establishment.
                freshness.verify(&signer)?;
                Ok(signer.sign_demo_payload(challenge)?.to_bytes())
            },
        ))
        .map_err(|e| {
            eprintln!("DHPF transfer: {e}");
            "DHPF transfer failed"
        })?;
    if let Some(record) = response {
        let envelope = freshness.verify(&signer)?;
        check_record(&record, &envelope, &signer)?;
        crate::owner_file_access::publish_new_private(&file, &record)?;
    }
    println!("DHPF transfer complete");
    Ok(())
}

// Explicit initial multi-replica lab only. No membership transitions,
// background retries or production placement. One fresh sender per target.
#[derive(Clone, Copy)]
struct MultiTarget {
    peer: PeerId,
    ip: std::net::Ipv4Addr,
    port: u16,
}

fn multi_targets(
    mut args: impl Iterator<Item = OsString>,
) -> Result<Vec<MultiTarget>, &'static str> {
    let mut targets: Vec<MultiTarget> = Vec::new();
    let next = |args: &mut dyn Iterator<Item = OsString>| {
        args.next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing multi-replica target argument")
    };
    while let Some(flag) = args.next() {
        if flag != "--target" || targets.len() == 5 {
            return Err("expected two to five --target <peer> <IPv4> <port>");
        }
        let peer_text = next(&mut args)?;
        let peer: PeerId = peer_text.parse().map_err(|_| "invalid target PeerId")?;
        if peer.to_string() != peer_text {
            return Err("noncanonical target PeerId");
        }
        let address = next(&mut args)?;
        let ip = if address == "127.0.0.1" {
            std::net::Ipv4Addr::LOCALHOST
        } else {
            parse_lan_ip(&address)?
        };
        let port: u16 = next(&mut args)?
            .parse()
            .map_err(|_| "invalid target port")?;
        if port == 0
            || targets
                .iter()
                .any(|t| t.peer == peer || (t.ip == ip && t.port == port))
        {
            return Err("duplicate target PeerId or endpoint, or invalid port");
        }
        targets.push(MultiTarget { peer, ip, port });
    }
    if targets.len() < 2 {
        return Err("multi-replica requires two to five targets");
    }
    Ok(targets)
}

fn check_multi_destination(
    output: &std::path::Path,
    record: &std::path::Path,
    fresh: &Freshness,
) -> Result<(), &'static str> {
    use std::path::{Component, Path};
    let parent = |path: &Path| -> Result<PathBuf, &'static str> {
        crate::owner_file_access::check_private_parent(path)?;
        std::fs::canonicalize(path.parent().ok_or("missing multi-replica parent")?)
            .map_err(|_| "cannot resolve multi-replica parent")
    };
    let out_parent = parent(output)?;
    if out_parent != parent(record)?
        || !matches!(output.components().next_back(), Some(Component::Normal(_)))
    {
        return Err("multi-replica receipt directory must be a new private sibling of ciphertext");
    }
    let candidate = out_parent.join(output.file_name().ok_or("missing receipt directory name")?);
    match std::fs::symlink_metadata(&candidate) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err("multi-replica receipt directory must not exist"),
    }
    for path in [&fresh.registry, &fresh.journal] {
        let trust = std::fs::canonicalize(path).map_err(|_| "cannot resolve trust directory")?;
        if candidate.starts_with(&trust) || trust.starts_with(&candidate) {
            return Err("multi-replica receipt directory overlaps trust directory");
        }
    }
    Ok(())
}

struct MultiEvidence {
    text: String,
    pin: [u8; 32],
    operation: Vec<u8>,
    grant: Vec<u8>,
    receipt: [u8; crate::replica_receipt::LEN],
    peer: PeerId,
}

fn save_exact(path: &std::path::Path, bytes: &[u8]) -> Result<(), &'static str> {
    crate::owner_file_access::publish_new_private(path, bytes)?;
    let saved = crate::owner_data::read_private_bounded(path, bytes.len())?;
    if saved.as_slice() != bytes {
        return Err("multi-replica evidence readback mismatch");
    }
    Ok(())
}

// Single initial roster, manually approved independently of any network
// input. A complete run verifies every saved operation and signed receipt.
// On any failure stop, preserve the partial directory and reconcile;
// receipt absence does not prove that the remote journal is empty.
pub(super) fn run_multi(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    use crate::{
        replica_batch::{InitialBatch, TicketEvidence},
        replica_lab,
        replica_membership::{Context, Member, VerifiedMembership},
        replica_operation::Policy,
    };
    let descriptor = PathBuf::from(args.next().ok_or("missing multi-replica descriptor")?);
    let next = |args: &mut dyn Iterator<Item = OsString>| {
        args.next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing multi-replica argument")
    };
    let fingerprint = hex_field(&next(&mut args)?)?;
    let approved = Approval::parse(&mut args)?;
    if approved.operation != Operation::Store || approved.epoch != 1 {
        return Err("multi-replica laboratory requires initial key epoch and store");
    }
    let file = PathBuf::from(args.next().ok_or("missing private DHDR path")?);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-checkpoint-hash")) {
        return Err("multi-replica requires --expect-checkpoint-hash");
    }
    let checkpoint_hash = hex_field(&next(&mut args)?)?;
    let fresh = Freshness {
        registry: required_path(&mut args, "--registry")?,
        journal: required_path(&mut args, "--freshness")?,
        envelope: required_path(&mut args, "--envelope")?,
        fingerprint,
        workload: WorkloadId::from_bytes(approved.workload),
        epoch: approved.epoch,
        checkpoint_hash,
    };
    let output = required_path(&mut args, "--receipt-dir")?;
    let targets = multi_targets(args)?;
    let checkpoint = fresh.current()?;
    fresh.envelope(&checkpoint)?;
    check_multi_destination(&output, &file, &fresh)?;
    let record = crate::owner_data::read_private_bounded(&file, approved.len as usize)?;
    if record.len() != approved.len as usize || blake3::hash(&record).as_bytes() != &approved.hash {
        return Err("multi-replica payload differs from independently approved bytes");
    }
    crate::dhdr_format::validate_payload(&record)?;
    if record[46] != 0 {
        return Err("multi-replica laboratory supports Standard payloads only");
    }
    let owner = crate::owner_vault::load_descriptor(&descriptor, &fingerprint)?;
    // Explicitly restrict this to a fresh workload; current owner key
    // checkpoint does not itself establish that no prior roster exists.
    println!(
        "Initial multi-replica laboratory only. Use a NEW workload with no prior replica roster."
    );
    println!("Approved targets (compare independently):");
    for t in &targets {
        println!("{} {}:{}", t.peer, t.ip, t.port);
    }
    if replica_lab::line(
        "Type NEW to confirm initial workload and exact target list:",
        3,
    )? != "NEW"
    {
        return Err("initial multi-replica setup not confirmed");
    }
    let (signer, replication) = {
        let (phrase, passphrase) = crate::recovery_input()?;
        (
            owner.derive_workload_authority(&phrase, &passphrase, fresh.workload, fresh.epoch)?,
            owner.derive_replication_authority(&phrase, &passphrase, fresh.workload, 1)?,
        )
    };
    let envelope = fresh.verify(&signer)?;
    check_record(&record, &envelope, &signer)?;
    let context = Context {
        workload: approved.workload,
        key_epoch: approved.epoch,
        replica_epoch: 1,
    };
    let policy = Policy {
        profile: 0,
        manifest: record[47..79].try_into().unwrap(),
        envelope: record[120..152].try_into().unwrap(),
    };
    let members: Vec<_> = targets
        .iter()
        .map(|t| Member {
            peer: t.peer,
            store: true,
            catch_up: false,
        })
        .collect();
    let roster = replication.issue_replica_membership(&context, &members)?;
    let membership_hash = *blake3::hash(&roster).as_bytes();
    let authority = replication.public_key();
    let membership = VerifiedMembership::verify(&roster, context, &membership_hash, &authority)?;
    // This laboratory has no distributed registry of initial roster pins.
    // Retain this original pin independently; do not generate another
    // roster for this workload on an ambiguous or incomplete run.
    println!(
        "Common signed DHRM BLAKE3: {}",
        hex::encode(membership_hash)
    );
    if !replica_lab::line(
        "Retain the roster pin independently. Press Enter to create the new batch directory:",
        0,
    )?
    .is_empty()
    {
        return Err("expected empty confirmation");
    }
    fresh.verify(&signer)?;
    check_multi_destination(&output, &file, &fresh)?;
    crate::owner_file_access::init_private_directory(&output)?;
    save_exact(&output.join("membership.dhrm"), &roster)?;
    let mut completed: Vec<MultiEvidence> = Vec::with_capacity(targets.len());
    for (i, target) in targets.iter().enumerate() {
        let result = send_multi_target(
            &fresh,
            &signer,
            &replication,
            &membership,
            &roster,
            policy,
            &approved,
            &record,
            *target,
            &output.join(format!("replica-{:02}", i + 1)),
        );
        match result {
            Ok(evidence) => {
                completed.push(evidence);
                println!(
                    "Verified historical acknowledgements: {}/{}",
                    completed.len(),
                    targets.len()
                );
            }
            Err(error) => {
                eprintln!(
                    "Stopped after {}/{} verified acknowledgements: {error}",
                    completed.len(),
                    targets.len()
                );
                return Err("incomplete multi-replica batch; preserve all evidence and reconcile before retry");
            }
        }
    }
    let envelope = fresh.verify(&signer)?;
    check_record(&record, &envelope, &signer)?;
    let evidence: Vec<_> = completed
        .iter()
        .map(|e| TicketEvidence {
            text: &e.text,
            pin: &e.pin,
            operation: &e.operation,
            grant: &e.grant,
        })
        .collect();
    let batch =
        InitialBatch::verify_tickets(&membership, policy, &record, &approved.hash, &evidence)?;
    let receipts: Vec<_> = completed
        .iter()
        .map(|e| (e.peer, e.receipt.as_slice()))
        .collect();
    let report = batch.verify_receipts(&receipts)?;
    if !report.is_complete() {
        return Err("multi-replica acknowledgement set is incomplete");
    }
    println!(
        "DHRP multi-replica batch complete: {}/{} exact signed historical acknowledgements.",
        report.acknowledged.len(),
        targets.len()
    );
    println!("No proof of continued retention, quorum, execution or automatic failover.");
    Ok(())
}

fn send_multi_target(
    fresh: &Freshness,
    signer: &WorkloadAuthoritySigner,
    replication: &crate::tenant_identity_recovery::ReplicationAuthorizationSigner,
    membership: &crate::replica_membership::VerifiedMembership,
    roster: &[u8],
    policy: crate::replica_operation::Policy,
    approved: &Approval,
    record: &[u8],
    target: MultiTarget,
    output: &std::path::Path,
) -> Result<MultiEvidence, &'static str> {
    use crate::{
        demo_payload_transport::{bounded, dial_at, EXCHANGE},
        replica_grant::Permission,
        replica_lab::{self, MultiTicket, Ticket},
        replica_operation::{self, Head, Transfer},
        replica_session,
    };
    println!(
        "Next replica: {} at {}:{}",
        target.peer, target.ip, target.port
    );
    if !replica_lab::line(
        "Start the intended protected receiver. Press Enter when ready to issue the target ticket:",
        0,
    )?
    .is_empty()
    {
        return Err("expected empty confirmation");
    }
    let envelope = fresh.verify(signer)?;
    check_record(record, &envelope, signer)?;
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
    approved.scope(local, target.peer).check_payload(record)?;
    let genesis = Head::initial(membership, target.peer, policy)?;
    crate::owner_file_access::init_private_directory(output)?;
    let now = replica_lab::clock()?;
    let expires = now.checked_add(300).ok_or("multi-replica clock overflow")?;
    let grant = replication.issue_replica_grant(
        membership,
        &target.peer,
        Permission::Store,
        now,
        expires,
    )?;
    let input = Transfer {
        sender: &local,
        permission: Permission::Store,
        grant: &grant,
        record,
    };
    let op = replication.issue_replica_operation(&genesis, membership, &input, now, expires)?;
    let approval = replica_session::Approval {
        sender: local,
        receiver: target.peer,
        permission: Permission::Store,
        operation_hash: *blake3::hash(&op).as_bytes(),
        grant_hash: *blake3::hash(&grant).as_bytes(),
        record_hash: approved.hash,
        record_len: approved.len,
        sequence: 1,
    };
    let ticket = MultiTicket::new(Ticket {
        context: membership.context(),
        policy,
        authority: *membership.authority(),
        roster: roster.to_vec(),
        membership_hash: *membership.hash(),
        approval,
    })?;
    let text = ticket.text();
    let pin = *blake3::hash(text.as_bytes()).as_bytes();
    // Persist the exact approved operation and grant BEFORE network I/O.
    // These are ciphertext-scoped public authorizations, not private keys.
    save_exact(&output.join("approval.txt"), text.as_bytes())?;
    save_exact(&output.join("operation.dhop"), &op)?;
    save_exact(&output.join("grant.dhgt"), &grant)?;
    println!("PUBLIC DHRP MULTI LAB TICKET (not a recovery secret):\n{text}");
    println!("Ticket BLAKE3: {}", hex::encode(pin));
    println!("Operation expiry Unix seconds: {expires}");
    if !replica_lab::line(
        "Compare ticket and independent pin on receiver. After DHRP READY, press Enter here:",
        0,
    )?
    .is_empty()
    {
        return Err("expected empty confirmation");
    }
    fresh.verify(signer)?;
    replica_operation::verify(
        &genesis,
        membership,
        &input,
        &target.peer,
        replica_lab::clock()?,
        &op,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start multi-replica owner runtime")?;
    let operation = &op;
    let permission = &grant;
    let receipt = runtime
        .block_on(bounded(EXCHANGE, async {
            dial_at(&key, target.ip, target.port, target.peer)
                .await?
                .exchange_replica(|mut s, remote, local| async move {
                    replica_session::client(
                        &mut s, approval, remote, local, operation, permission, record,
                    )
                    .await
                })
                .await
        }))
        .map_err(|error| {
            eprintln!("DHRP multi laboratory: {error}");
            "multi-replica transfer failed; reconcile journal"
        })?;
    crate::replica_receipt::verify(&ticket.receipt_scope(), &receipt)?;
    // Preserve a valid historical acknowledgement even if freshness
    // changed during the exchange; do not claim current batch success.
    save_exact(&output.join("receipt.dhrc"), &receipt)?;
    fresh.verify(signer)?;
    println!(
        "Verified DHRC for {}: {}",
        target.peer,
        blake3::hash(&receipt).to_hex()
    );
    Ok(MultiEvidence {
        text,
        pin,
        operation: op,
        grant,
        receipt,
        peer: target.peer,
    })
}

// Read-only recovery from the original persistent laboratory replica.
// No new membership, grant, operation, or storage receipt is issued.
pub(super) fn run_fetch(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    run_fetch_mode(args, false)
}
pub(super) fn run_multi_fetch(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    run_fetch_mode(args, true)
}
enum FetchTicket {
    Single(crate::replica_lab::Ticket),
    Multi(crate::replica_lab::MultiTicket),
}
impl FetchTicket {
    fn fields(&self) -> &crate::replica_lab::Ticket {
        match self {
            Self::Single(t) => t,
            Self::Multi(t) => t.fields(),
        }
    }
    fn scope(
        &self,
        pin: &[u8; 32],
        client: PeerId,
    ) -> Result<crate::replica_fetch_auth::Scope, &'static str> {
        use crate::replica_fetch_auth::Scope;
        match self {
            Self::Single(t) => Scope::from_ticket(t, pin, client),
            Self::Multi(t) => Scope::from_multi_ticket(t, pin, client),
        }
    }
}
fn run_fetch_mode(
    mut args: impl Iterator<Item = OsString>,
    multi: bool,
) -> Result<(), &'static str> {
    use crate::{
        demo_payload_transport::{bounded, dial_at, EXCHANGE},
        replica_fetch_session, replica_lab,
    };
    let descriptor = PathBuf::from(args.next().ok_or("missing DHRF descriptor")?);
    let next = |args: &mut dyn Iterator<Item = OsString>| {
        args.next()
            .and_then(|v| v.into_string().ok())
            .ok_or("missing DHRF argument")
    };
    let fingerprint = hex_field(&next(&mut args)?)?;
    let port: u16 = next(&mut args)?.parse().map_err(|_| "invalid DHRF port")?;
    let ticket_path = PathBuf::from(args.next().ok_or("missing DHRF ticket")?);
    let pin = hex_field(&next(&mut args)?)?;
    let receipt_path = PathBuf::from(args.next().ok_or("missing DHRF receipt")?);
    let output = PathBuf::from(args.next().ok_or("missing new DHRF output directory")?);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-checkpoint-hash")) {
        return Err("DHRF requires --expect-checkpoint-hash");
    }
    let checkpoint_hash = hex_field(&next(&mut args)?)?;
    let registry = required_path(&mut args, "--registry")?;
    let journal = required_path(&mut args, "--freshness")?;
    let envelope_path = required_path(&mut args, "--envelope")?;
    let roster_pin = if multi {
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--expect-membership-hash")) {
            return Err("multi-fetch requires --expect-membership-hash");
        }
        Some(hex_field(&next(&mut args)?)?)
    } else {
        None
    };
    let host_ip = match args.next() {
        None => std::net::Ipv4Addr::LOCALHOST,
        Some(flag) if flag == "--lan-ip" => parse_lan_ip(&next(&mut args)?)?,
        _ => return Err("unexpected DHRF owner argument"),
    };
    if port == 0 || args.next().is_some() {
        return Err("invalid DHRF arguments");
    }
    let saved = match roster_pin {
        Some(hash) => FetchTicket::Multi(replica_lab::load_multi_saved(
            &ticket_path,
            &pin,
            &receipt_path,
            &hash,
        )?),
        None => FetchTicket::Single(replica_lab::load_saved(&ticket_path, &pin, &receipt_path)?),
    };
    let ticket = saved.fields();
    let fresh = Freshness {
        registry,
        journal,
        envelope: envelope_path,
        fingerprint,
        workload: WorkloadId::from_bytes(ticket.context.workload),
        epoch: ticket.context.key_epoch,
        checkpoint_hash,
    };
    // Verify the trust inputs and output location before recovery input.
    check_fetch_destination(&output, &ticket_path, &receipt_path, &descriptor, &fresh)?;
    let checkpoint = fresh.current()?;
    if checkpoint.envelope_hash() != &ticket.policy.envelope {
        return Err("DHRF ticket envelope is not current");
    }
    fresh.envelope(&checkpoint)?;
    let owner = crate::owner_vault::load_descriptor(&descriptor, &fingerprint)?;
    let (signer, replication) = {
        let (phrase, passphrase) = crate::recovery_input()?;
        let signer =
            owner.derive_workload_authority(&phrase, &passphrase, fresh.workload, fresh.epoch)?;
        let replication = owner.derive_replication_authority(
            &phrase,
            &passphrase,
            fresh.workload,
            ticket.context.replica_epoch,
        )?;
        (signer, replication)
    };
    check_fetch_ticket(&fresh, &signer, &ticket)?;
    if replication.public_key() != ticket.authority {
        return Err("DHRF recovery authority differs from pinned ticket");
    }
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
    let host = ticket.approval.receiver;
    let scope = saved.scope(&pin, local)?;
    println!(
        "Verified historical DHRC and current owner envelope. No proof of continued retention."
    );
    println!("DHRF owner client PeerId: {local}");
    println!("Approved replica PeerId: {host}");
    println!("Original DHRP ticket BLAKE3: {}", hex::encode(pin));
    println!(
        "Approved DHOP: {}",
        hex::encode(ticket.approval.operation_hash)
    );
    println!(
        "Approved DHDR: {} bytes, BLAKE3 {}",
        ticket.approval.record_len,
        hex::encode(ticket.approval.record_hash)
    );
    if !replica_lab::line("Independently compare the client PeerId and original ticket pin on the replica. After DHRF READY, press Enter here:",0)?.is_empty(){
        return Err("expected empty confirmation");
    }
    // Local output must be newly provisioned; never publish into a trust
    // directory or replace existing files. An error may leave an empty
    // new directory; preserve it and select a new path for another attempt.
    check_fetch_destination(&output, &ticket_path, &receipt_path, &descriptor, &fresh)?;
    check_fetch_ticket(&fresh, &signer, &ticket)?;
    crate::owner_file_access::init_private_directory(&output)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start DHRF owner runtime")?;
    let fresh_ref = &fresh;
    let signer_ref = &signer;
    let ticket_ref = ticket;
    let replication_ref = &replication;
    let bytes = runtime
        .block_on(bounded(EXCHANGE, async move {
            dial_at(&key, host_ip, port, host)
                .await?
                .exchange_replica_fetch(|mut stream, remote, local| async move {
                    replica_fetch_session::client(
                        &mut stream,
                        scope,
                        remote,
                        local,
                        |approved, challenge| {
                            check_fetch_ticket(fresh_ref, signer_ref, ticket_ref)?;
                            replication_ref.sign_replica_fetch(approved, challenge)
                        },
                    )
                    .await
                })
                .await
        }))
        .map_err(|error| {
            eprintln!("DHRF laboratory: {error}");
            "DHRF retrieval failed"
        })?;
    // The full response was checked by the client. Recheck independent
    // current trust inputs before local publication; AEAD is separate.
    let envelope = check_fetch_ticket(&fresh, &signer, &ticket)?;
    check_record(&bytes, &envelope, &signer)?;
    if bytes.len() != ticket.approval.record_len as usize
        || blake3::hash(&bytes).as_bytes() != &ticket.approval.record_hash
    {
        return Err("DHRF response differs from exact approved payload");
    }
    let file = output.join("returned.dhdr");
    crate::owner_file_access::publish_new_private(&file, &bytes)?;
    let saved = crate::owner_data::read_private_bounded(&file, bytes.len())?;
    if saved.as_slice() != bytes.as_slice() {
        return Err("DHRF published payload mismatch");
    }
    println!(
        "DHRF retrieval complete: {} bytes, BLAKE3 {}",
        bytes.len(),
        blake3::hash(&bytes).to_hex()
    );
    println!("Verified ciphertext saved in new private output directory as returned.dhdr. Authenticate/decrypt separately.");
    Ok(())
}

fn check_fetch_ticket(
    fresh: &Freshness,
    signer: &WorkloadAuthoritySigner,
    ticket: &crate::replica_lab::Ticket,
) -> Result<SignedOwnerEnvelope, &'static str> {
    let envelope = fresh.verify(signer)?;
    let (workload, epoch, profile, manifest) = envelope.verify(signer)?.context();
    if workload.as_bytes() != &ticket.context.workload
        || epoch != u64::from(ticket.context.key_epoch)
        || profile != crate::privacy_profile::PrivacyProfile::Standard
        || ticket.policy.profile != 0
        || manifest != ticket.policy.manifest
        || blake3::hash(&envelope.to_bytes()).as_bytes() != &ticket.policy.envelope
    {
        return Err("DHRF ticket differs from current signed owner envelope");
    }
    Ok(envelope)
}

/// New output directory must be a direct sibling of the existing receipts
/// directory, not inside it or either trust store. Same-account concurrent
/// filesystem mutations remain outside the laboratory threat model.
fn check_fetch_destination(
    output: &std::path::Path,
    ticket: &std::path::Path,
    receipt: &std::path::Path,
    descriptor: &std::path::Path,
    fresh: &Freshness,
) -> Result<(), &'static str> {
    use std::path::Path;
    let parent = |path: &Path| -> Result<PathBuf, &'static str> {
        crate::owner_file_access::check_private_parent(path)?;
        std::fs::canonicalize(path.parent().ok_or("missing DHRF parent")?)
            .map_err(|_| "cannot resolve DHRF parent")
    };
    let ticket_dir = parent(ticket)?;
    let receipt_dir = parent(receipt)?;
    let output_parent = parent(output)?;
    if ticket_dir != receipt_dir || ticket_dir.parent() != Some(output_parent.as_path()) {
        return Err("DHRF output must be a new private sibling of receipt directory");
    }
    let name = output.file_name().ok_or("invalid DHRF output name")?;
    if !matches!(
        output.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        return Err("invalid DHRF output name");
    }
    let candidate = output_parent.join(name);
    match std::fs::symlink_metadata(&candidate) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err("DHRF output directory must not exist"),
    }
    for path in [&fresh.registry, &fresh.journal] {
        let trust =
            std::fs::canonicalize(path).map_err(|_| "cannot resolve DHRF trust directory")?;
        if candidate.starts_with(&trust) || trust.starts_with(&candidate) {
            return Err("DHRF output overlaps trust directory");
        }
    }
    for file in [descriptor, fresh.envelope.as_path(), ticket, receipt] {
        let trust = std::fs::canonicalize(file).map_err(|_| "cannot resolve DHRF trust file")?;
        if trust.starts_with(&candidate) {
            return Err("DHRF output overlaps trust file");
        }
    }
    Ok(())
}

// The only enabled path is an explicit new single-replica Standard lab.
// Never use this command to reset or transition a production membership.
fn transfer_replica(
    fresh: &Freshness,
    signer: &WorkloadAuthoritySigner,
    replication: &crate::tenant_identity_recovery::ReplicationAuthorizationSigner,
    approved: Approval,
    key: &Keypair,
    ip: std::net::Ipv4Addr,
    port: u16,
    record: &[u8],
    output: &std::path::Path,
) -> Result<(), &'static str> {
    use crate::{
        replica_grant::Permission,
        replica_lab::{self, Ticket},
        replica_membership::{Context, Member, VerifiedMembership},
        replica_operation::{self, Head, Policy, Transfer},
        replica_session,
    };
    if approved.operation != Operation::Store || approved.epoch == 0 {
        return Err("invalid laboratory transfer");
    }
    let local = key.public().to_peer_id();
    let host: PeerId = replica_lab::line(
        "Enter the independently verified laboratory receiver PeerId:",
        127,
    )?
    .parse()
    .map_err(|_| "invalid laboratory receiver PeerId")?;
    let envelope = fresh.verify(signer)?;
    check_record(record, &envelope, signer)?;
    if record[46] != 0 {
        return Err("DHRP laboratory supports Standard payloads only");
    }
    let scope = approved.scope(local, host);
    scope.check_payload(record)?;
    crate::owner_file_access::init_private_directory(output)?;
    let context = Context {
        workload: scope.workload_id,
        key_epoch: scope.key_epoch,
        replica_epoch: 1,
    };
    let roster = replication.issue_replica_membership(
        &context,
        &[Member {
            peer: host,
            store: true,
            catch_up: false,
        }],
    )?;
    let membership_hash = *blake3::hash(&roster).as_bytes();
    let authority = replication.public_key();
    let membership = VerifiedMembership::verify(&roster, context, &membership_hash, &authority)?;
    let policy = Policy {
        profile: 0,
        manifest: record[47..79].try_into().unwrap(),
        envelope: record[120..152].try_into().unwrap(),
    };
    let genesis = Head::initial(&membership, host, policy)?;
    let now = replica_lab::clock()?;
    let expires = now.checked_add(300).ok_or("laboratory clock overflow")?;
    let grant =
        replication.issue_replica_grant(&membership, &host, Permission::Store, now, expires)?;
    let input = Transfer {
        sender: &local,
        permission: Permission::Store,
        grant: &grant,
        record,
    };
    let op = replication.issue_replica_operation(&genesis, &membership, &input, now, expires)?;
    let approval = replica_session::Approval {
        sender: local,
        receiver: host,
        permission: Permission::Store,
        operation_hash: *blake3::hash(&op).as_bytes(),
        grant_hash: *blake3::hash(&grant).as_bytes(),
        record_hash: scope.record_hash,
        record_len: scope.record_len,
        sequence: 1,
    };
    let ticket = Ticket {
        context,
        policy,
        authority,
        roster,
        membership_hash,
        approval,
    };
    ticket.verified()?;
    let text = ticket.text();
    let pin = blake3::hash(text.as_bytes());
    crate::owner_file_access::publish_new_private(&output.join("approval.txt"), text.as_bytes())?;
    println!("PUBLIC DHRP LAB TICKET (not a recovery secret):\n{text}");
    println!("Ticket BLAKE3: {}", pin.to_hex());
    println!("Operation expiry Unix seconds: {expires}");
    if !replica_lab::line("Paste the ticket and compare its hash on the receiver. After DHRP READY, press Enter here:",0)?.is_empty(){
        return Err("expected empty confirmation");
    }
    fresh.verify(signer)?;
    replica_operation::verify(
        &genesis,
        &membership,
        &input,
        &host,
        replica_lab::clock()?,
        &op,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start laboratory runtime")?;
    let receipt = runtime
        .block_on(crate::demo_payload_transport::bounded(
            crate::demo_payload_transport::EXCHANGE,
            async {
                crate::demo_payload_transport::dial_at(key, ip, port, host)
                    .await?
                    .exchange_replica(|mut stream, remote, local| async move {
                        replica_session::client(
                            &mut stream,
                            approval,
                            remote,
                            local,
                            &op,
                            &grant,
                            record,
                        )
                        .await
                    })
                    .await
            },
        ))
        .map_err(|error| {
            eprintln!("DHRP laboratory: {error}");
            "DHRP transfer failed; reconcile journal before retry"
        })?;
    crate::replica_receipt::verify(&ticket.receipt_scope(), &receipt)?;
    crate::owner_file_access::publish_new_private(&output.join("receipt.dhrc"), &receipt)?;
    println!("DHRP transfer complete; independently verified receipt saved.");
    println!("Receipt BLAKE3: {}", blake3::hash(&receipt).to_hex());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        owner_file_access::{init_private_directory, private_test_dir, publish_new_private},
        privacy_profile::PrivacyProfile,
        tenant_identity_recovery::TenantRecoveryBundleV2,
        tenant_recovery::{RecoveryPassphrase, RecoveryPhrase},
        workload_envelope::OwnerWrappedWorkloadKey,
        workload_keys::WorkloadKeyMaterial,
    };

    fn fixture() -> (
        crate::owner_file_access::PrivateTestDir,
        Freshness,
        WorkloadAuthoritySigner,
        Vec<u8>,
    ) {
        let dir = private_test_dir();
        let registry = dir.path().join("registry");
        let journal = dir.path().join("freshness");
        let path = dir.path().join("key.dhws");
        init_private_directory(&registry).unwrap();
        init_private_directory(&journal).unwrap();
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let owner = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        let workload = WorkloadId::from_bytes([7; 32]);
        let signer = owner
            .derive_workload_authority(&phrase, &passphrase, workload, 1)
            .unwrap();
        let key = WorkloadKeyMaterial::generate(workload).unwrap();
        let wrapped = OwnerWrappedWorkloadKey::seal(
            &key,
            owner.tenant_encryption_public_key(),
            PrivacyProfile::Standard,
            [8; 32],
        )
        .unwrap();
        let envelope = SignedOwnerEnvelope::sign(wrapped, &signer);
        publish_new_private(&path, &envelope.to_bytes()).unwrap();
        let hash = *blake3::hash(&envelope.to_bytes()).as_bytes();
        let fingerprint = *owner.fingerprint();
        let checkpoint = KeyCheckpoint::initial(fingerprint, workload, hash).unwrap();
        checkpoint.publish_initial(&registry).unwrap();
        checkpoint.enroll_freshness(&journal).unwrap();
        let context = crate::owner_data::DataContext {
            workload_id: workload,
            epoch: 1,
            profile: PrivacyProfile::Standard,
            manifest_hash: [8; 32],
            kind: crate::owner_data::DataKind::Payload,
            sequence: 0,
            record_id: [9; 32],
            envelope_hash: hash,
        };
        let record = crate::owner_data::seal(&key, context, b"test payload").unwrap();
        (
            dir,
            Freshness {
                registry,
                journal,
                envelope: path,
                fingerprint,
                workload,
                epoch: 1,
                checkpoint_hash: checkpoint.hash(),
            },
            signer,
            record,
        )
    }

    #[test]
    fn current_signed_envelope_binds_payload_context() {
        let (_dir, fresh, signer, record) = fixture();
        let envelope = fresh.verify(&signer).unwrap();
        check_record(&record, &envelope, &signer).unwrap();
        for offset in [6, 45, 46, 47, 120] {
            let mut changed = record.clone();
            changed[offset] ^= 1;
            assert!(check_record(&changed, &envelope, &signer).is_err());
        }
        // Public context checking does not substitute for AEAD verification.
        let mut changed = record;
        *changed.last_mut().unwrap() ^= 1;
        assert!(check_record(&changed, &envelope, &signer).is_ok());
    }

    #[test]
    fn stale_checkpoint_is_rejected_after_journal_advances() {
        let (_dir, fresh, signer, _) = fixture();
        let checkpoint = fresh.current().unwrap();
        assert!(fresh.verify(&signer).is_ok());
        let next = checkpoint.successor([5; 32]).unwrap();
        // Simulate a later committed epoch; no production activation API.
        let path = fresh.journal.join(format!(
            "{}-{}-00000002.dhkr",
            hex::encode(fresh.fingerprint),
            hex::encode(fresh.workload.as_bytes())
        ));
        publish_new_private(&path, &next.to_bytes()).unwrap();
        assert!(fresh.verify(&signer).is_err());
    }

    #[test]
    fn missing_wrong_or_aliased_local_trust_anchors_fail_closed() {
        let (dir, mut fresh, signer, _) = fixture();
        let hash = fresh.checkpoint_hash;
        fresh.checkpoint_hash = [0; 32];
        assert!(fresh.verify(&signer).is_err());
        fresh.checkpoint_hash = hash;
        let journal = fresh.journal.clone();
        fresh.journal = fresh.registry.clone();
        assert!(fresh.verify(&signer).is_err());
        fresh.journal = dir.path().join("missing");
        assert!(fresh.verify(&signer).is_err());
        fresh.journal = journal;
        let mut bytes = std::fs::read(&fresh.envelope).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&fresh.envelope, bytes).unwrap();
        assert!(fresh.verify(&signer).is_err());
    }

    #[test]
    fn fetch_checks_saved_receipt_ticket_and_current_envelope() {
        use crate::{
            replica_grant::Permission,
            replica_lab::{self, Ticket},
            replica_membership::{self, Context, Member},
            replica_operation::Policy,
            replica_receipt, replica_session,
        };
        let (dir, fresh, signer, record) = fixture();
        let authority = ed25519_dalek::SigningKey::generate(&mut rand_crypto::rng());
        let host = Keypair::generate_ed25519();
        let receiver = host.public().to_peer_id();
        let context = Context {
            workload: *fresh.workload.as_bytes(),
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = replica_membership::issue(
            &context,
            &[Member {
                peer: receiver,
                store: true,
                catch_up: false,
            }],
            &authority,
        )
        .unwrap();
        let ticket = Ticket {
            context,
            policy: Policy {
                profile: 0,
                manifest: [8; 32],
                envelope: *fresh.current().unwrap().envelope_hash(),
            },
            authority: authority.verifying_key().to_bytes(),
            membership_hash: *blake3::hash(&roster).as_bytes(),
            roster,
            approval: replica_session::Approval {
                sender: Keypair::generate_ed25519().public().to_peer_id(),
                receiver,
                permission: Permission::Store,
                operation_hash: [3; 32],
                grant_hash: [4; 32],
                record_hash: *blake3::hash(&record).as_bytes(),
                record_len: record.len() as u32,
                sequence: 1,
            },
        };
        let text = ticket.text();
        let pin = *blake3::hash(text.as_bytes()).as_bytes();
        let receipt = replica_receipt::issue(&ticket.receipt_scope(), &host).unwrap();
        let ticket_file = dir.path().join("approval.txt");
        let receipt_file = dir.path().join("receipt.dhrc");
        publish_new_private(&ticket_file, text.as_bytes()).unwrap();
        publish_new_private(&receipt_file, &receipt).unwrap();
        let loaded = replica_lab::load_saved(&ticket_file, &pin, &receipt_file).unwrap();
        check_fetch_ticket(&fresh, &signer, &loaded).unwrap();
        assert!(replica_lab::load_saved(&ticket_file, &[0; 32], &receipt_file).is_err());
        let mut wrong = ticket;
        wrong.policy.manifest = [9; 32];
        assert!(check_fetch_ticket(&fresh, &signer, &wrong).is_err());
        let mut bad = receipt;
        bad[replica_receipt::LEN - 1] ^= 1;
        std::fs::write(&receipt_file, bad).unwrap();
        assert!(replica_lab::load_saved(&ticket_file, &pin, &receipt_file).is_err());
        let checkpoint = fresh.current().unwrap();
        let next = checkpoint.successor([5; 32]).unwrap();
        let entry = fresh.journal.join(format!(
            "{}-{}-00000002.dhkr",
            hex::encode(fresh.fingerprint),
            hex::encode(fresh.workload.as_bytes())
        ));
        publish_new_private(&entry, &next.to_bytes()).unwrap();
        assert!(check_fetch_ticket(&fresh, &signer, &loaded).is_err());
    }

    #[test]
    fn fetch_destination_is_new_private_sibling_not_a_trust_directory() {
        let (dir, fresh, _, _) = fixture();
        let receipts = dir.path().join("receipts");
        init_private_directory(&receipts).unwrap();
        let ticket = receipts.join("approval.txt");
        let receipt = receipts.join("receipt.dhrc");
        let descriptor = dir.path().join("tenant.dhti");
        // This helper checks destination isolation, not these file formats.
        for file in [&ticket, &receipt, &descriptor] {
            publish_new_private(file, b"fixture").unwrap();
        }
        let out = dir.path().join("fetched");
        check_fetch_destination(&out, &ticket, &receipt, &descriptor, &fresh).unwrap();
        assert!(!out.exists());
        for invalid in [
            receipts.clone(),
            receipts.join("nested"),
            fresh.registry.clone(),
            fresh.journal.join("new"),
            descriptor.clone(),
        ] {
            assert!(
                check_fetch_destination(&invalid, &ticket, &receipt, &descriptor, &fresh).is_err()
            );
        }
        init_private_directory(&out).unwrap();
        assert!(check_fetch_destination(&out, &ticket, &receipt, &descriptor, &fresh).is_err());
        assert_eq!(std::fs::read(&receipt).unwrap(), b"fixture");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    }

    fn target_args(targets: &[(PeerId, &str, u16)]) -> Vec<OsString> {
        targets
            .iter()
            .flat_map(|(peer, ip, port)| {
                [
                    OsString::from("--target"),
                    OsString::from(peer.to_string()),
                    OsString::from(*ip),
                    OsString::from(port.to_string()),
                ]
            })
            .collect()
    }

    #[test]
    fn multi_target_arguments_require_distinct_pinned_peers_and_endpoints() {
        let a = Keypair::generate_ed25519().public().to_peer_id();
        let b = Keypair::generate_ed25519().public().to_peer_id();
        let targets = [(a, "192.168.1.10", 19091), (b, "192.168.1.11", 19091)];
        let valid = multi_targets(target_args(&targets).into_iter()).unwrap();
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].peer, a);
        assert!(multi_targets(target_args(&targets[..1]).into_iter()).is_err());
        for invalid in [
            [targets[0], (a, "192.168.1.11", 19091)],
            [targets[0], (b, "192.168.1.10", 19091)],
            [targets[0], (b, "8.8.8.8", 19091)],
            [targets[0], (b, "192.168.1.11", 0)],
        ] {
            assert!(multi_targets(target_args(&invalid).into_iter()).is_err());
        }
        let many: Vec<_> = (0..6)
            .map(|i| {
                (
                    Keypair::generate_ed25519().public().to_peer_id(),
                    "127.0.0.1",
                    19091 + i,
                )
            })
            .collect();
        assert!(multi_targets(target_args(&many).into_iter()).is_err());
        let local = [(a, "127.0.0.1", 19091), (b, "127.0.0.1", 19092)];
        assert!(multi_targets(target_args(&local).into_iter()).is_ok());
    }

    #[test]
    fn multi_output_is_new_private_sibling_and_evidence_never_overwrites() {
        let (dir, fresh, _, record) = fixture();
        let source = dir.path().join("app.dhdr");
        save_exact(&source, &record).unwrap();
        let output = dir.path().join("batch");
        check_multi_destination(&output, &source, &fresh).unwrap();
        assert!(!output.exists());
        assert!(check_multi_destination(&fresh.registry, &source, &fresh).is_err());
        assert!(check_multi_destination(&fresh.journal.join("new"), &source, &fresh).is_err());
        assert!(check_multi_destination(&source, &source, &fresh).is_err());
        init_private_directory(&output).unwrap();
        assert!(check_multi_destination(&output, &source, &fresh).is_err());
        let evidence = output.join("approval.txt");
        save_exact(&evidence, b"original").unwrap();
        assert!(save_exact(&evidence, b"changed").is_err());
        assert_eq!(std::fs::read(evidence).unwrap(), b"original");
    }

    #[test]
    fn multi_payload_approval_can_be_borrowed_for_each_target() {
        let (_dir, fresh, _, record) = fixture();
        let approved = Approval {
            operation: Operation::Store,
            workload: *fresh.workload.as_bytes(),
            epoch: fresh.epoch,
            hash: *blake3::hash(&record).as_bytes(),
            len: record.len() as u32,
        };
        let approved_ref = &approved;
        let mut peers = Vec::new();
        for _ in 0..5 {
            let client = Keypair::generate_ed25519().public().to_peer_id();
            let host = Keypair::generate_ed25519().public().to_peer_id();
            let scope = approved_ref.scope(client, host);
            scope.check_payload(&record).unwrap();
            assert_eq!(scope.client, client);
            assert_eq!(scope.host, host);
            assert_eq!(scope.record_hash, approved.hash);
            assert_eq!(scope.record_len, approved.len);
            assert!(!peers.contains(&host));
            peers.push(host);
        }
        assert_eq!(approved.hash, *blake3::hash(&record).as_bytes());
        assert_eq!(approved.len as usize, record.len());
    }
}
