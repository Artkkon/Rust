//! Owner-local, prepare-transition-only authorization. Never accepted as DHMT,
//! a grant, a membership append, fencing evidence or execution permission.
use super::*;
use crate::replica_readiness::repair_candidate::{
    decode,
    reservation::staging::{self, fresh},
    Challenge, LEN,
};

const MAGIC: &[u8; 6] = b"DHPI\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/prepare-transition-only/v1\0";
const BODY: usize = 6 + 32 + 8 + 8 + 32 + 4 + 32 + 32 + 64 + 32 + 32 + 4 + 32;
const SIZE: usize = BODY + 128;

struct Evidence {
    preparation: PathBuf,
    preparation_pin: [u8; 32],
    ticket: [u8; staging::TICKET_LEN],
    ticket_pin: [u8; 32],
    receipt: [u8; staging::RECEIPT_LEN],
    consent: [u8; 64],
    challenge: [u8; fresh::Q_LEN],
    challenge_pin: [u8; 32],
    response: [u8; fresh::A_LEN],
}

struct CheckedEvidence {
    hash: [u8; 32],
    observed: u64,
    deadline: u64,
}

impl Evidence {
    fn parse(args: &mut impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        Ok(Self {
            preparation: field(args, "--preparation")?.into(),
            preparation_pin: digest(args, "--expect-preparation")?,
            ticket: decode(&field(args, "--ticket")?)?,
            ticket_pin: digest(args, "--expect-ticket")?,
            receipt: decode(&field(args, "--receipt")?)?,
            consent: decode(&field(args, "--candidate-signature")?)?,
            challenge: decode(&field(args, "--challenge")?)?,
            challenge_pin: digest(args, "--expect-challenge")?,
            response: decode(&field(args, "--response")?)?,
        })
    }

    fn check(
        &self,
        draft: &CheckedDraft,
        state: &State,
        device: [u8; 32],
        now: u64,
    ) -> Result<CheckedEvidence, &'static str> {
        let preparation = read_saved(&self.preparation, HEADER + MAX_DRAFT + SIGS)?;
        self.check_bytes(draft, state, device, &preparation, now)
    }

    fn check_bytes(
        &self,
        draft: &CheckedDraft,
        state: &State,
        device: [u8; 32],
        preparation: &[u8],
        now: u64,
    ) -> Result<CheckedEvidence, &'static str> {
        if blake3::hash(preparation).as_bytes() != &self.preparation_pin {
            return Err("historical preparation differs from independent pin");
        }
        // Historical DHPA is verified at the DHPR observation, never treated
        // as currently live. Conservatively require the exact same current
        // revocation epoch/head/device and freshly reconstructed draft.
        let observed = u64::from_be_bytes(self.receipt[38..46].try_into().unwrap());
        if observed > now {
            return Err("historical staging observation is in the future");
        }
        super::verify(draft, state, device, preparation, observed)?;
        let issued = u64::from_be_bytes(preparation[38..46].try_into().unwrap());
        let deadline = issued
            .checked_add(VALID_SECONDS)
            .ok_or("preparation deadline overflow")?;
        let ticket = staging::Ticket::parse(self.ticket, &self.ticket_pin, observed)?;
        let consent_challenge =
            Challenge::parse(self.ticket[6..6 + LEN].try_into().unwrap(), observed)?;
        consent_challenge.check_context(
            &consent_challenge.hash(),
            &self.preparation_pin,
            &draft.plan.candidate,
            issued,
            deadline,
            observed,
        )?;
        consent_challenge.verify(&self.consent, observed)?;
        if ticket.peer()? != draft.plan.candidate
            || ticket.record_hash() != &draft.plan.record
            || ticket.record_len() != draft.plan.record_len
        {
            return Err("staging ticket does not match the reviewed replacement and ciphertext");
        }
        staging::verify_receipt(&ticket, &self.receipt, observed)?;
        let (fresh_observed, fresh_deadline) = fresh::verify_bound(
            &ticket,
            &self.receipt,
            self.challenge,
            &self.challenge_pin,
            &self.response,
            now,
        )?;
        let mut hash = blake3::Hasher::new();
        hash.update(b"DecentralHost/ReplicaRepair/transition-evidence/v1\0");
        hash.update(&self.preparation_pin);
        hash.update(&self.ticket_pin);
        hash.update(blake3::hash(&self.receipt).as_bytes());
        hash.update(blake3::hash(&self.consent).as_bytes());
        hash.update(&self.challenge_pin);
        hash.update(blake3::hash(&self.response).as_bytes());
        Ok(CheckedEvidence {
            hash: *hash.finalize().as_bytes(),
            observed: fresh_observed,
            deadline: fresh_deadline,
        })
    }
}

pub(crate) struct TransitionIntent<'a> {
    draft: &'a CheckedDraft,
    state: &'a State,
    evidence: &'a CheckedEvidence,
    device: [u8; 32],
    id: [u8; 32],
    issued: u64,
}

impl<'a> TransitionIntent<'a> {
    fn new(
        draft: &'a CheckedDraft,
        state: &'a State,
        evidence: &'a CheckedEvidence,
        device: [u8; 32],
        id: [u8; 32],
        issued: u64,
        now: u64,
    ) -> Result<Self, &'static str> {
        state.require_active(&draft.owner, &device)?;
        if id == [0; 32]
            || issued == 0
            || issued < evidence.observed
            || issued > now
            || now >= evidence.deadline
            || &device == draft.plan.predecessor.authority()
        {
            return Err("expired or invalid transition intent");
        }
        Ok(Self {
            draft,
            state,
            evidence,
            device,
            id,
            issued,
        })
    }
    pub(crate) fn owner(&self) -> &Owner {
        &self.draft.owner
    }
    pub(crate) fn device(&self) -> &[u8; 32] {
        &self.device
    }
    fn body(&self, cert: &[u8; 64]) -> Vec<u8> {
        let mut body = Vec::with_capacity(BODY);
        body.extend(MAGIC);
        body.extend(self.id);
        body.extend(self.issued.to_be_bytes());
        body.extend(self.evidence.deadline.to_be_bytes());
        body.extend(self.owner().tenant_id().as_bytes());
        body.extend(self.state.epoch.to_be_bytes());
        body.extend(self.state.head);
        body.extend(self.device);
        body.extend(cert);
        body.extend(blake3::hash(self.draft.text.as_bytes()).as_bytes());
        body.extend(self.draft.plan.predecessor.hash());
        body.extend(self.draft.plan.next_epoch.to_be_bytes());
        body.extend(self.evidence.hash);
        body
    }
    pub(crate) fn message(&self, cert: &[u8; 64]) -> Vec<u8> {
        [DOMAIN, self.body(cert).as_slice()].concat()
    }
}

fn verify_intent(
    draft: &CheckedDraft,
    state: &State,
    evidence: &CheckedEvidence,
    device: [u8; 32],
    bytes: &[u8],
    now: u64,
) -> Result<[u8; 32], &'static str> {
    if bytes.len() != SIZE || !bytes.starts_with(MAGIC) {
        return Err("invalid transition intent framing");
    }
    let id = bytes[6..38].try_into().unwrap();
    let issued = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
    let intent = TransitionIntent::new(draft, state, evidence, device, id, issued, now)?;
    // certificate starts after magic, id, times, tenant, epoch, head, device
    let cert = bytes[154..218].try_into().unwrap();
    if bytes[..BODY] != intent.body(&cert) {
        return Err("transition intent differs from current verified context");
    }
    DeviceAuthorization::from_recovery_signature(device, cert)
        .verify_with_root_public_key(draft.owner.root_public_key())?;
    let message = intent.message(&cert);
    let key = VerifyingKey::from_bytes(&device).map_err(|_| "invalid transition device signer")?;
    key.verify_strict(
        &message,
        &Signature::from_bytes(bytes[BODY..BODY + 64].try_into().unwrap()),
    )
    .map_err(|_| "invalid transition device signature")?;
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    ReplicationAuthorizationSigner::verify_authorization(
        &WorkloadId::from_bytes(ctx.workload),
        ctx.replica_epoch,
        old.authority(),
        &message,
        &Signature::from_bytes(bytes[BODY + 64..].try_into().unwrap()),
    )?;
    Ok(id)
}

mod proposal;

pub(crate) fn run(args: impl Iterator<Item = OsString>, create: bool) -> Result<(), &'static str> {
    run_mode(args, create, false)
}

pub(crate) fn run_proposal(
    args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    run_mode(args, create, true)
}

// Read-only historical reconciliation. This command has no recovery prompt,
// no signing handle and no route to live verification or journal mutation.
pub(crate) fn audit_proposal(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(&mut args, "--proposal")?);
    let pin = digest(&mut args, "--expect-proposal")?;
    if args.next().is_some() {
        return Err("unexpected historical proposal arguments");
    }
    let draft = request.check()?;
    let state = request.current(&draft)?;
    let bytes = read_saved(&file, proposal::MAX_BYTES)?;
    let audit = proposal::audit(
        &draft,
        &state,
        request.device,
        &bytes,
        &pin,
        crate::replica_lab::clock()?,
    )?;
    println!(
        "Verified historical transition proposal for intent {}",
        hex::encode(audit.id)
    );
    println!(
        "Signed intent issue {}, original deadline {} (expired)",
        audit.intent_issued, audit.deadline
    );
    println!("Historical signatures and retained record only; no live authorization or trusted timestamp.");
    println!("No membership transition, grant, fencing, admission or activation.");
    Ok(())
}

/// Audit the retained DHPQ and exact DHVB/DHVV quorum together. This does
/// not read a live DHVA, request recovery, publish evidence or change state.
pub(crate) fn audit_proposal_quorum(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    use crate::replica_repair_vote as vote;
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(&mut args, "--proposal")?);
    let pin = digest(&mut args, "--expect-proposal")?;
    let ballot = decode::<{ vote::REQUEST_LEN }>(&field(&mut args, "--ballot")?)?;
    let ballot_pin = digest(&mut args, "--expect-ballot")?;
    let votes = vote::lab::parse_votes(args)?;
    let refs: Vec<_> = votes.iter().map(|v| v.as_slice()).collect();
    let draft = request.check()?;
    let state = request.current(&draft)?;
    let bytes = read_saved(&file, proposal::MAX_BYTES)?;
    let (audit, count) = proposal::audit_quorum(
        &draft,
        &state,
        request.device,
        &bytes,
        &pin,
        &ballot,
        &ballot_pin,
        &refs,
        crate::replica_lab::clock()?,
    )?;
    println!("Verified historical proposal-bound repair quorum: {count} of 5");
    println!("Proposal BLAKE3 {}", hex::encode(pin));
    println!("Ballot BLAKE3 {}", hex::encode(ballot_pin));
    println!("Historical intent {}", hex::encode(audit.id));
    println!("Historical signatures only; no live authorization, trusted timestamp or distributed current head.");
    println!("No membership transition, grant, fencing, admission or activation.");
    Ok(())
}

// Separate owner-confirmed ballot authorization; never renew the DHPQ.
// Only public DHVB/DHVA are emitted, not the private archive or intent.
pub(crate) fn authorize_ballot(
    mut args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    use crate::replica_repair_vote as vote;
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(&mut args, "--proposal")?);
    let pin = digest(&mut args, "--expect-proposal")?;
    let challenge = decode(&field(&mut args, "--challenge")?)?;
    let challenge_pin = digest(&mut args, "--expect-challenge")?;
    let response = decode(&field(&mut args, "--response")?)?;
    let device_file = PathBuf::from(field(&mut args, "--device-file")?);
    if args.next().is_some() {
        return Err("unexpected ballot authorization arguments");
    }
    let draft = request.check()?;
    {
        let state = request.current(&draft)?;
        let bytes = read_saved(&file, proposal::MAX_BYTES)?;
        proposal::ballot_inputs(
            &draft,
            &state,
            request.device,
            &bytes,
            &pin,
            challenge,
            challenge_pin,
            response,
            crate::replica_lab::clock()?,
        )?;
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("trusted terminal required for owner recovery");
    }
    eprintln!(
        "Authorize BALLOT ONLY {} -> {}, epoch {}, proposal {}",
        draft.plan.remove,
        draft.plan.candidate,
        draft.plan.next_epoch,
        hex::encode(pin)
    );
    let ctx = draft.plan.predecessor.context();
    let signer = {
        let (phrase, pass) = crate::recovery_input()?;
        draft.owner.derive_replication_authority(
            &phrase,
            &pass,
            WorkloadId::from_bytes(ctx.workload),
            ctx.replica_epoch,
        )?
    };
    let draft = request.check()?;
    let state = request.current(&draft)?;
    let bytes = read_saved(&file, proposal::MAX_BYTES)?;
    if &signer.public_key() != draft.plan.predecessor.authority() {
        return Err("ballot signer differs from predecessor");
    }
    let (mut ballot, checked) = proposal::ballot_inputs(
        &draft,
        &state,
        request.device,
        &bytes,
        &pin,
        challenge,
        challenge_pin,
        response,
        crate::replica_lab::clock()?,
    )?;
    let mut id = [0; 32];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| "ballot authorization entropy unavailable")?;
    let now = crate::replica_lab::clock()?;
    // Require fresh enrolled device custody too. This transient DHPI is
    // not published, does not consume another proposal slot and grants
    // no transition rights. Its hash commits to the fresh authorization.
    let intent = TransitionIntent::new(&draft, &state, &checked, request.device, id, now, now)?;
    let (cert, device_sig) = crate::owner_device::sign_transition_intent(&intent, &device_file)?;
    let mut signed = intent.body(&cert);
    signed.extend(device_sig);
    signed.extend(signer.sign_authorization(&intent.message(&cert)).to_bytes());
    ballot.extend(
        signer
            .sign_authorization(&vote::owner_message(&ballot))
            .to_bytes(),
    );
    let ballot_pin = *blake3::hash(&ballot).as_bytes();
    let latest = request.check()?;
    let (body, checked) = proposal::ballot_inputs(
        &latest,
        &state,
        request.device,
        &bytes,
        &pin,
        challenge,
        challenge_pin,
        response,
        crate::replica_lab::clock()?,
    )?;
    if ballot.get(..body.len()) != Some(body.as_slice()) {
        return Err("ballot differs from current reviewed context");
    }
    let now = crate::replica_lab::clock()?;
    verify_intent(&latest, &state, &checked, request.device, &signed, now)?;
    let scope = vote::Scope::verify(&latest.plan.predecessor, &ballot, &ballot_pin)?;
    let mut auth = vote::authorization_body(
        &ballot_pin,
        blake3::hash(&signed).as_bytes(),
        now,
        checked.deadline,
    )?;
    auth.extend(
        signer
            .sign_authorization(&vote::authorization_message(&auth))
            .to_bytes(),
    );
    scope.authorize(&auth, crate::replica_lab::clock()?)?;
    println!("Repair ballot DHVB: {}", hex::encode(&ballot));
    println!(
        "Retain independently: ballot BLAKE3 {}",
        hex::encode(ballot_pin)
    );
    println!("Live ballot authorization DHVA: {}", hex::encode(auth));
    println!("Original new challenge deadline: {}", checked.deadline);
    println!(
        "Ballot only. No vote, membership transition, grant, fencing, admission or activation."
    );
    Ok(())
}

fn run_mode(
    mut args: impl Iterator<Item = OsString>,
    create: bool,
    propose: bool,
) -> Result<(), &'static str> {
    let request = Request::parse(&mut args)?;
    let evidence = Evidence::parse(&mut args)?;
    let file = PathBuf::from(field(
        &mut args,
        if create {
            "--device-file"
        } else if propose {
            "--proposal"
        } else {
            "--intent"
        },
    )?);
    let pin = if create {
        None
    } else {
        Some(digest(
            &mut args,
            if propose {
                "--expect-proposal"
            } else {
                "--expect-intent"
            },
        )?)
    };
    if args.next().is_some() {
        return Err("unexpected transition intent arguments");
    }
    let draft = request.check()?;
    if create {
        // Do not hold the revocation lock over interactive input. Recheck
        // all evidence and current pins after recovery, before signing.
        {
            let state = request.current(&draft)?;
            if propose {
                state.require_unused_transition_proposal(draft.plan.predecessor.hash())?;
            }
            evidence.check(&draft, &state, request.device, crate::replica_lab::clock()?)?;
        }
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err("trusted terminal required for owner recovery");
        }
        eprintln!(
            "Authorize transition {} ONLY {} -> {}, epoch {}, draft {}",
            if propose { "PROPOSAL" } else { "PREPARATION" },
            draft.plan.remove,
            draft.plan.candidate,
            draft.plan.next_epoch,
            hex::encode(request.draft_pin)
        );
        let ctx = draft.plan.predecessor.context();
        // Both keys are recovered in the same trusted terminal operation.
        // Never start a second recovery prompt under the original deadline.
        let (signer, next_signer) = {
            let (phrase, pass) = crate::recovery_input()?;
            let old = draft.owner.derive_replication_authority(
                &phrase,
                &pass,
                WorkloadId::from_bytes(ctx.workload),
                ctx.replica_epoch,
            )?;
            let next = if propose {
                Some(draft.owner.derive_replication_authority(
                    &phrase,
                    &pass,
                    WorkloadId::from_bytes(ctx.workload),
                    draft.plan.next_epoch,
                )?)
            } else {
                None
            };
            (old, next)
        };
        let draft = request.check()?;
        let state = request.current(&draft)?;
        // Recheck the slot after recovery while holding the existing lock.
        // Exclusive publication remains the final no-overwrite boundary.
        if propose {
            state.require_unused_transition_proposal(draft.plan.predecessor.hash())?;
        }
        if &signer.public_key() != draft.plan.predecessor.authority() {
            return Err("recovered transition signer differs from predecessor");
        }
        let checked =
            evidence.check(&draft, &state, request.device, crate::replica_lab::clock()?)?;
        let mut id = [0; 32];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| "transition intent entropy unavailable")?;
        let now = crate::replica_lab::clock()?;
        let intent = TransitionIntent::new(&draft, &state, &checked, request.device, id, now, now)?;
        let (cert, device_sig) = crate::owner_device::sign_transition_intent(&intent, &file)?;
        let mut bytes = intent.body(&cert);
        bytes.extend(device_sig);
        bytes.extend(signer.sign_authorization(&intent.message(&cert)).to_bytes());
        let latest = request.check()?;
        let checked = evidence.check(
            &latest,
            &state,
            request.device,
            crate::replica_lab::clock()?,
        )?;
        verify_intent(
            &latest,
            &state,
            &checked,
            request.device,
            &bytes,
            crate::replica_lab::clock()?,
        )?;
        if let Some(next) = next_signer {
            let archive = proposal::archive(&evidence)?;
            let package = proposal::issue(
                &latest,
                &state,
                &checked,
                request.device,
                &bytes,
                &archive,
                &signer,
                &next,
                crate::replica_lab::clock()?,
            )?;
            // Recheck the independent context immediately before publication.
            let current = request.check()?;
            let checked = evidence.check(
                &current,
                &state,
                request.device,
                crate::replica_lab::clock()?,
            )?;
            proposal::verify(
                &current,
                &state,
                &checked,
                request.device,
                &archive,
                &package,
                crate::replica_lab::clock()?,
            )?;
            let predecessor = current.plan.predecessor.hash();
            let saved = state.publish_transition_proposal(predecessor, &package)?;
            println!("Saved transition-proposal-only record {}", saved.display());
            println!(
                "Retain independently: transition proposal BLAKE3 {}",
                blake3::hash(&package)
            );
            proposal::verify(
                &current,
                &state,
                &checked,
                request.device,
                &archive,
                &package,
                crate::replica_lab::clock()?,
            )?;
            println!("No membership transition, grant, fencing, admission or activation.");
            return Ok(());
        }
        let saved = state.publish_transition_intent(&id, &bytes)?;
        println!("Saved prepare-transition-only intent {}", saved.display());
        println!(
            "Retain independently: transition intent BLAKE3 {}",
            blake3::hash(&bytes)
        );
        // Publication can cross the freshness deadline. Preserve evidence,
        // but do not claim a live result when that happens.
        verify_intent(
            &latest,
            &state,
            &checked,
            request.device,
            &bytes,
            crate::replica_lab::clock()?,
        )?;
    } else {
        let state = request.current(&draft)?;
        let bytes = read_saved(&file, if propose { proposal::MAX_BYTES } else { SIZE })?;
        if blake3::hash(&bytes).as_bytes()
            != &pin.ok_or("missing independent intent or proposal pin")?
        {
            return Err("transition intent or proposal differs from independent pin");
        }
        let checked =
            evidence.check(&draft, &state, request.device, crate::replica_lab::clock()?)?;
        if propose {
            let archive = proposal::archive(&evidence)?;
            state.require_transition_proposal(draft.plan.predecessor.hash(), &bytes)?;
            let id = proposal::verify(
                &draft,
                &state,
                &checked,
                request.device,
                &archive,
                &bytes,
                crate::replica_lab::clock()?,
            )?;
            println!(
                "Verified transition-proposal-only record for intent {}",
                hex::encode(id)
            );
        } else {
            let id = verify_intent(
                &draft,
                &state,
                &checked,
                request.device,
                &bytes,
                crate::replica_lab::clock()?,
            )?;
            println!(
                "Verified prepare-transition-only intent {}",
                hex::encode(id)
            );
        }
    }
    println!("No membership transition, grant, fencing, admission or activation.");
    Ok(())
}

#[cfg(test)]
mod tests;
