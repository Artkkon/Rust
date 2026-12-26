//! Explicit single- and multi-replica laboratory ticket formats. The public ticket is manually
//! pinned by the operator on both machines, never accepted from the network.
use crate::demo_payload_transport::hex_field;
use crate::replica_grant::Permission;
use crate::replica_membership::{Context, VerifiedMembership};
use crate::replica_operation::{Head, Policy};
use crate::replica_receipt;
use crate::replica_session::Approval;
use libp2p::PeerId;
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_TICKET: usize = 4096;
const SINGLE_VERSION: &str = "DHRP-LAB-1";
const MULTI_VERSION: &str = "DHRP-MULTI-LAB-1";

pub(super) fn clock() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "invalid local Unix clock")
}

pub(super) fn line(prompt: &str, limit: usize) -> Result<String, &'static str> {
    eprintln!("{prompt}");
    io::stderr()
        .flush()
        .map_err(|_| "cannot flush laboratory prompt")?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .take((limit + 2) as u64)
        .read_line(&mut line)
        .map_err(|_| "cannot read laboratory input")?;
    if !line.ends_with('\n') {
        return Err("incomplete or overlong laboratory input");
    }
    line.pop();
    if line.ends_with('\r') {
        line.pop();
    }
    if line.len() > limit || !line.is_ascii() {
        return Err("invalid laboratory input");
    }
    Ok(line)
}

pub(super) struct Ticket {
    pub(super) context: Context,
    pub(super) policy: Policy,
    pub(super) authority: [u8; 32],
    pub(super) roster: Vec<u8>,
    pub(super) membership_hash: [u8; 32],
    pub(super) approval: Approval,
}

impl Ticket {
    pub(super) fn text(&self) -> String {
        self.encode(SINGLE_VERSION)
    }

    fn encode(&self, version: &str) -> String {
        let a = self.approval;
        format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            version,
            a.sender,
            a.receiver,
            hex::encode(self.context.workload),
            self.context.key_epoch,
            self.policy.profile,
            hex::encode(self.policy.manifest),
            hex::encode(self.policy.envelope),
            hex::encode(self.authority),
            hex::encode(&self.roster),
            hex::encode(self.membership_hash),
            hex::encode(a.operation_hash),
            hex::encode(a.grant_hash),
            hex::encode(a.record_hash),
            a.record_len
        )
    }

    pub(super) fn parse(text: &str, pin: &[u8; 32]) -> Result<Self, &'static str> {
        let ticket = Self::decode(text, pin, SINGLE_VERSION)?;
        ticket.verified()?;
        Ok(ticket)
    }

    // Private decoder: the selected format's additional membership
    // restrictions MUST be checked before the decoded ticket escapes.
    fn decode(text: &str, pin: &[u8; 32], version: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_TICKET
            || !text.is_ascii()
            || blake3::hash(text.as_bytes()).as_bytes() != pin
        {
            return Err("laboratory ticket does not match independently approved hash");
        }
        let fields: Vec<_> = text.split(' ').collect();
        if fields.len() != 15 || fields[0] != version {
            return Err("invalid laboratory ticket format");
        }
        let sender: PeerId = fields[1].parse().map_err(|_| "invalid laboratory sender")?;
        let receiver: PeerId = fields[2]
            .parse()
            .map_err(|_| "invalid laboratory receiver")?;
        let context = Context {
            workload: hex_field(fields[3])?,
            key_epoch: fields[4].parse().map_err(|_| "invalid key epoch")?,
            replica_epoch: 1,
        };
        let policy = Policy {
            profile: fields[5].parse().map_err(|_| "invalid privacy profile")?,
            manifest: hex_field(fields[6])?,
            envelope: hex_field(fields[7])?,
        };
        let authority = hex_field(fields[8])?;
        if fields[9].len() > 1024 {
            return Err("laboratory roster exceeds limit");
        }
        let roster = hex::decode(fields[9]).map_err(|_| "invalid laboratory roster")?;
        let membership_hash = hex_field(fields[10])?;
        let approval = Approval {
            sender,
            receiver,
            permission: Permission::Store,
            operation_hash: hex_field(fields[11])?,
            grant_hash: hex_field(fields[12])?,
            record_hash: hex_field(fields[13])?,
            record_len: fields[14]
                .parse()
                .map_err(|_| "invalid laboratory record length")?,
            sequence: 1,
        };
        let ticket = Self {
            context,
            policy,
            authority,
            roster,
            membership_hash,
            approval,
        };
        if ticket.encode(version) != text {
            return Err("noncanonical laboratory ticket");
        }
        Ok(ticket)
    }

    pub(super) fn verified(&self) -> Result<(VerifiedMembership, Head), &'static str> {
        if self.roster.get(46..48) != Some(&[0, 1][..]) {
            return Err("laboratory requires one Standard storage replica and initial sequence");
        }
        self.verify_initial()
    }

    fn verify_initial(&self) -> Result<(VerifiedMembership, Head), &'static str> {
        self.approval
            .validate()
            .map_err(|_| "invalid laboratory approval")?;
        if self.context.replica_epoch != 1
            || self.approval.sequence != 1
            || self.approval.permission != Permission::Store
            || self.policy.profile != 0
        {
            return Err("laboratory requires Standard Store and initial sequence");
        }
        let membership = VerifiedMembership::verify(
            &self.roster,
            self.context,
            &self.membership_hash,
            &self.authority,
        )?;
        membership.grant_scope(&self.approval.receiver, Permission::Store)?;
        let genesis = Head::initial(&membership, self.approval.receiver, self.policy)?;
        Ok((membership, genesis))
    }

    pub(super) fn receipt_scope(&self) -> replica_receipt::Scope {
        let a = self.approval;
        replica_receipt::Scope {
            workload: self.context.workload,
            key_epoch: self.context.key_epoch,
            replica_epoch: self.context.replica_epoch,
            membership: self.membership_hash,
            sequence: a.sequence,
            permission: a.permission,
            operation: a.operation_hash,
            grant: a.grant_hash,
            record: a.record_hash,
            record_len: a.record_len,
            replica: a.receiver,
        }
    }
}

/// Per-target approval under one common signed multi-member roster.
/// Distinct text domain from the original single-replica laboratory.
/// Neither the public ticket nor its roster alone authorizes live I/O.
/// Callers independently approve the exact ticket hash and verify DHOP/DHGT
/// and current context at their usual authorization boundaries.
pub(super) struct MultiTicket(Ticket);

impl MultiTicket {
    pub(super) fn new(fields: Ticket) -> Result<Self, &'static str> {
        let ticket = Self(fields);
        if ticket.0.roster.len() > 512 || ticket.text().len() > MAX_TICKET {
            return Err("multi-replica laboratory ticket exceeds limit");
        }
        ticket.verified()?;
        Ok(ticket)
    }

    pub(super) fn parse(text: &str, pin: &[u8; 32]) -> Result<Self, &'static str> {
        Self::new(Ticket::decode(text, pin, MULTI_VERSION)?)
    }

    pub(super) fn text(&self) -> String {
        self.0.encode(MULTI_VERSION)
    }

    // The returned fields are immutable. They are NOT a valid v1 ticket:
    // Ticket::verified still requires exactly one member.
    pub(super) fn fields(&self) -> &Ticket {
        &self.0
    }

    pub(super) fn verified(&self) -> Result<(VerifiedMembership, Head), &'static str> {
        let (membership, genesis) = self.0.verify_initial()?;
        if !(2..=5).contains(&membership.members().len())
            || membership.members().iter().any(|m| !m.store)
        {
            return Err("multi-replica laboratory requires two to five Store members");
        }
        Ok((membership, genesis))
    }

    pub(super) fn receipt_scope(&self) -> replica_receipt::Scope {
        self.0.receipt_scope()
    }
}

pub(super) fn prompt_ticket() -> Result<Ticket, &'static str> {
    let text = line(
        "Paste the public DHRP laboratory ticket from the owner console:",
        MAX_TICKET,
    )?;
    let pin = hex_field(&line(
        "Enter the independently compared ticket BLAKE3 hash (64 hex):",
        64,
    )?)?;
    Ticket::parse(&text, &pin)
}

pub(super) fn prompt_multi_ticket() -> Result<MultiTicket, &'static str> {
    let text = line(
        "Paste the public DHRP-MULTI-LAB-1 ticket for this replica:",
        MAX_TICKET,
    )?;
    let pin = hex_field(&line(
        "Enter the independently compared multi-replica ticket BLAKE3 hash (64 hex):",
        64,
    )?)?;
    MultiTicket::parse(&text, &pin)
}

fn read_saved(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read laboratory file")?;
    if bytes.len() > limit {
        return Err("laboratory file exceeds limit");
    }
    Ok(bytes)
}

/// Load a previously retained exact ticket and verify its original receipt.
/// The caller provides an independently retained ticket pin.
pub(super) fn load_saved(
    ticket: &Path,
    pin: &[u8; 32],
    receipt: &Path,
) -> Result<Ticket, &'static str> {
    let bytes = read_saved(ticket, MAX_TICKET)?;
    let ticket = Ticket::parse(
        std::str::from_utf8(&bytes).map_err(|_| "invalid ticket encoding")?,
        pin,
    )?;
    replica_receipt::verify(
        &ticket.receipt_scope(),
        &read_saved(receipt, replica_receipt::LEN)?,
    )?;
    Ok(ticket)
}

/// Independently retained per-target ticket AND original common roster pin
/// are required. The receipt is historical, not a live availability proof.
pub(super) fn load_multi_saved(
    ticket: &Path,
    pin: &[u8; 32],
    receipt: &Path,
    roster_pin: &[u8; 32],
) -> Result<MultiTicket, &'static str> {
    let bytes = read_saved(ticket, MAX_TICKET)?;
    let ticket = MultiTicket::parse(
        std::str::from_utf8(&bytes).map_err(|_| "invalid ticket encoding")?,
        pin,
    )?;
    if &ticket.fields().membership_hash != roster_pin {
        return Err("multi-fetch ticket differs from independent roster pin");
    }
    replica_receipt::verify(
        &ticket.receipt_scope(),
        &read_saved(receipt, replica_receipt::LEN)?,
    )?;
    Ok(ticket)
}

pub(super) fn verify_saved(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), &'static str> {
    let usage =
        "demo-dhrp-verify-receipt <private-ticket> <independent-ticket-hash> <private-receipt>";
    let ticket = args.next().ok_or(usage)?;
    let pin = hex_field(
        &args
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or(usage)?,
    )?;
    let receipt = args.next().ok_or(usage)?;
    if args.next().is_some() {
        return Err(usage);
    }
    load_saved(Path::new(&ticket), &pin, Path::new(&receipt))?;
    println!("DHRC signature and exact approved replica operation verified. No proof of continued retention.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica_membership::{self, Member};
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;

    fn fixture() -> Ticket {
        let sender = Keypair::generate_ed25519().public().to_peer_id();
        let receiver = Keypair::generate_ed25519().public().to_peer_id();
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let context = Context {
            workload: [7; 32],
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
            &key,
        )
        .unwrap();
        Ticket {
            context,
            policy: Policy {
                profile: 0,
                manifest: [2; 32],
                envelope: [3; 32],
            },
            authority: key.verifying_key().to_bytes(),
            membership_hash: *blake3::hash(&roster).as_bytes(),
            roster,
            approval: Approval {
                sender,
                receiver,
                permission: Permission::Store,
                operation_hash: [4; 32],
                grant_hash: [5; 32],
                record_hash: [6; 32],
                record_len: 255,
                sequence: 1,
            },
        }
    }

    #[test]
    fn public_ticket_exact_pin_and_canonical_context() {
        let t = fixture();
        let text = t.text();
        let hash = blake3::hash(text.as_bytes());
        let parsed = Ticket::parse(&text, hash.as_bytes()).unwrap();
        assert_eq!(parsed.text(), text);
        assert!(Ticket::parse(&text, &[0; 32]).is_err());
        let mut fields: Vec<_> = text.split(' ').map(str::to_owned).collect();
        for (i, replacement) in [(0, "DHRP-LAB-2"), (4, "01"), (5, "2"), (9, "00"), (14, "0")] {
            let original = std::mem::replace(&mut fields[i], replacement.to_owned());
            let wrong = fields.join(" ");
            assert!(Ticket::parse(&wrong, blake3::hash(wrong.as_bytes()).as_bytes()).is_err());
            fields[i] = original;
        }
    }

    #[test]
    fn ticket_cannot_replace_receiver_or_authority() {
        let mut t = fixture();
        t.approval.receiver = Keypair::generate_ed25519().public().to_peer_id();
        let text = t.text();
        assert!(Ticket::parse(&text, blake3::hash(text.as_bytes()).as_bytes()).is_err());
        let mut t = fixture();
        t.authority = SigningKey::generate(&mut rand_crypto::rng())
            .verifying_key()
            .to_bytes();
        let text = t.text();
        assert!(Ticket::parse(&text, blake3::hash(text.as_bytes()).as_bytes()).is_err());
    }

    fn multi_fixture(count: usize) -> (Ticket, SigningKey, Vec<Member>) {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let members: Vec<_> = (0..count)
            .map(|_| Member {
                peer: Keypair::generate_ed25519().public().to_peer_id(),
                store: true,
                catch_up: false,
            })
            .collect();
        let mut t = fixture();
        t.approval.receiver = members[0].peer;
        t.authority = key.verifying_key().to_bytes();
        t.roster = replica_membership::issue(&t.context, &members, &key).unwrap();
        t.membership_hash = *blake3::hash(&t.roster).as_bytes();
        (t, key, members)
    }

    #[test]
    fn multi_ticket_roundtrip_and_single_format_isolation() {
        for n in [2, 5] {
            let (t, _, _) = multi_fixture(n);
            let legacy = t.text();
            assert!(Ticket::parse(&legacy, blake3::hash(legacy.as_bytes()).as_bytes()).is_err());
            let multi = MultiTicket::new(t).unwrap();
            let text = multi.text();
            let pin = blake3::hash(text.as_bytes());
            assert!(text.starts_with("DHRP-MULTI-LAB-1 "));
            assert!(Ticket::parse(&text, pin.as_bytes()).is_err());
            assert!(
                MultiTicket::parse(&legacy, blake3::hash(legacy.as_bytes()).as_bytes()).is_err()
            );
            let parsed = MultiTicket::parse(&text, pin.as_bytes()).unwrap();
            assert_eq!(parsed.text(), text);
            assert_eq!(parsed.verified().unwrap().0.members().len(), n);
            assert!(parsed.fields().verified().is_err());
            assert_eq!(
                parsed.receipt_scope().replica,
                multi.fields().approval.receiver
            );
        }
        let old = fixture();
        assert!(MultiTicket::new(old).is_err());
    }

    #[test]
    fn multi_ticket_requires_exact_pin_canonical_text_and_roster_signature() {
        let (t, _, _) = multi_fixture(2);
        let text = MultiTicket::new(t).unwrap().text();
        assert!(MultiTicket::parse(&text, &[0; 32]).is_err());
        let fields: Vec<_> = text.split(' ').collect();
        for (i, replacement) in [(0, "DHRP-LAB-1"), (4, "01"), (5, "2"), (9, "00"), (14, "0")] {
            let mut changed = fields.clone();
            changed[i] = replacement;
            let changed = changed.join(" ");
            assert!(
                MultiTicket::parse(&changed, blake3::hash(changed.as_bytes()).as_bytes()).is_err()
            );
        }
        let (mut t, _, _) = multi_fixture(2);
        *t.roster.last_mut().unwrap() ^= 1;
        t.membership_hash = *blake3::hash(&t.roster).as_bytes();
        assert!(MultiTicket::new(t).is_err());
    }

    #[test]
    fn multi_ticket_rejects_outsider_missing_store_and_excess_members() {
        let (mut t, _, _) = multi_fixture(2);
        t.approval.receiver = Keypair::generate_ed25519().public().to_peer_id();
        assert!(MultiTicket::new(t).is_err());
        let (mut t, key, mut members) = multi_fixture(2);
        members[1].store = false;
        members[1].catch_up = true;
        t.roster = replica_membership::issue(&t.context, &members, &key).unwrap();
        t.membership_hash = *blake3::hash(&t.roster).as_bytes();
        assert!(MultiTicket::new(t).is_err());
        let (t, _, _) = multi_fixture(6);
        assert!(MultiTicket::new(t).is_err());
    }

    #[test]
    fn multi_ticket_pins_and_genesis_are_per_target() {
        let (t, key, members) = multi_fixture(2);
        let mut other = Ticket {
            context: t.context,
            policy: t.policy,
            authority: key.verifying_key().to_bytes(),
            roster: t.roster.clone(),
            membership_hash: t.membership_hash,
            approval: t.approval,
        };
        other.approval.receiver = members[1].peer;
        other.approval.operation_hash = [11; 32];
        other.approval.grant_hash = [12; 32];
        let a = MultiTicket::new(t).unwrap();
        let b = MultiTicket::new(other).unwrap();
        let a_text = a.text();
        let b_text = b.text();
        assert!(MultiTicket::parse(&b_text, blake3::hash(a_text.as_bytes()).as_bytes()).is_err());
        let (a_roster, a_head) = a.verified().unwrap();
        let (b_roster, b_head) = b.verified().unwrap();
        assert_eq!(a_roster.hash(), b_roster.hash());
        assert_ne!(a_head.hash(), b_head.hash());
        assert_ne!(a.receipt_scope().replica, b.receipt_scope().replica);
    }

    #[test]
    fn multi_saved_receipt_requires_both_independent_pins_and_exact_node() {
        let (mut t, key, mut members) = multi_fixture(2);
        let host = Keypair::generate_ed25519();
        members[0].peer = host.public().to_peer_id();
        t.approval.receiver = members[0].peer;
        t.roster = replica_membership::issue(&t.context, &members, &key).unwrap();
        t.membership_hash = *blake3::hash(&t.roster).as_bytes();
        let roster_pin = t.membership_hash;
        let ticket = MultiTicket::new(t).unwrap();
        let text = ticket.text();
        let pin = *blake3::hash(text.as_bytes()).as_bytes();
        let receipt = replica_receipt::issue(&ticket.receipt_scope(), &host).unwrap();
        let dir = crate::owner_file_access::private_test_dir();
        let tp = dir.path().join("approval.txt");
        let rp = dir.path().join("receipt.dhrc");
        crate::owner_file_access::publish_new_private(&tp, text.as_bytes()).unwrap();
        crate::owner_file_access::publish_new_private(&rp, &receipt).unwrap();
        assert!(load_multi_saved(&tp, &pin, &rp, &roster_pin).is_ok());
        assert!(load_multi_saved(&tp, &[0; 32], &rp, &roster_pin).is_err());
        assert!(load_multi_saved(&tp, &pin, &rp, &[0; 32]).is_err());
        assert!(load_saved(&tp, &pin, &rp).is_err());
        let mut bad = receipt;
        bad[replica_receipt::LEN - 1] ^= 1;
        std::fs::write(&rp, bad).unwrap();
        assert!(load_multi_saved(&tp, &pin, &rp, &roster_pin).is_err());
    }
}
