//! Owner-local pre-DHMT proposal. The signed domain is deliberately NOT
//! DHRM or DHMT: no extractable membership or transition signature exists.
use super::*;

const MAGIC: &[u8; 6] = b"DHPQ\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/transition-proposal-only/v1\0";
const PREFIX: usize = 6 + SIZE + 32 + 32;
const MAX_ARCHIVE: usize = 4
    + HEADER
    + MAX_DRAFT
    + SIGS
    + 32
    + staging::TICKET_LEN
    + 32
    + staging::RECEIPT_LEN
    + 64
    + fresh::Q_LEN
    + 32
    + fresh::A_LEN;
pub(super) const MAX_BYTES: usize = PREFIX + MAX_ARCHIVE + 128;

// The archive preserves the exact historical and fresh wire evidence in the
// same exclusive record as the consumed DHPI and signed roster commitment.
// Live verification still requires independent pins and current owner state.
pub(super) fn archive(evidence: &Evidence) -> Result<Vec<u8>, &'static str> {
    let prep = read_saved(&evidence.preparation, HEADER + MAX_DRAFT + SIGS)?;
    if blake3::hash(&prep).as_bytes() != &evidence.preparation_pin {
        return Err("historical preparation differs from independent pin");
    }
    let mut bytes = Vec::new();
    bytes.extend((prep.len() as u32).to_be_bytes());
    bytes.extend(prep);
    bytes.extend(evidence.preparation_pin);
    bytes.extend(evidence.ticket);
    bytes.extend(evidence.ticket_pin);
    bytes.extend(evidence.receipt);
    bytes.extend(evidence.consent);
    bytes.extend(evidence.challenge);
    bytes.extend(evidence.challenge_pin);
    bytes.extend(evidence.response);
    Ok(bytes)
}

fn body(
    draft: &CheckedDraft,
    device: [u8; 32],
    intent: &[u8],
    next_key: &[u8; 32],
    archive: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    let key = VerifyingKey::from_bytes(next_key).map_err(|_| "invalid successor authority")?;
    if key.is_weak()
        || next_key == old.authority()
        || next_key == &device
        || next_key == draft.owner.root_public_key()
        || intent.len() != SIZE
        || ctx.replica_epoch.checked_add(1) != Some(draft.plan.next_epoch)
        || archive.len() > MAX_ARCHIVE
    {
        return Err("invalid proposal context or successor authority");
    }
    let next = crate::replica_membership::Context {
        replica_epoch: draft.plan.next_epoch,
        ..ctx
    };
    // Hash the canonical *unsigned* roster. Neither key signs the DHRM/DHMT
    // domains; the later fencing/commit gate must create those separately.
    let roster = crate::replica_membership::body(&next, &draft.plan.members)?;
    let mut bytes = Vec::with_capacity(PREFIX + archive.len());
    bytes.extend(MAGIC);
    bytes.extend(intent);
    bytes.extend(next_key);
    bytes.extend(blake3::hash(&roster).as_bytes());
    bytes.extend(archive);
    Ok(bytes)
}

pub(super) fn issue(
    draft: &CheckedDraft,
    state: &State,
    checked: &CheckedEvidence,
    device: [u8; 32],
    intent: &[u8],
    archive: &[u8],
    old: &ReplicationAuthorizationSigner,
    next: &ReplicationAuthorizationSigner,
    now: u64,
) -> Result<Vec<u8>, &'static str> {
    verify_intent(draft, state, checked, device, intent, now)?;
    let mut bytes = body(draft, device, intent, &next.public_key(), archive)?;
    let message = [DOMAIN, bytes.as_slice()].concat();
    bytes.extend(old.sign_authorization(&message).to_bytes());
    bytes.extend(next.sign_authorization(&message).to_bytes());
    verify(draft, state, checked, device, archive, &bytes, now)?;
    Ok(bytes)
}

pub(super) fn verify(
    draft: &CheckedDraft,
    state: &State,
    checked: &CheckedEvidence,
    device: [u8; 32],
    archive: &[u8],
    bytes: &[u8],
    now: u64,
) -> Result<[u8; 32], &'static str> {
    if archive.len() > MAX_ARCHIVE
        || bytes.len() != PREFIX + archive.len() + 128
        || bytes.len() > MAX_BYTES
        || !bytes.starts_with(MAGIC)
    {
        return Err("invalid transition proposal framing");
    }
    let intent = &bytes[6..6 + SIZE];
    let id = verify_intent(draft, state, checked, device, intent, now)?;
    let next_key = bytes[6 + SIZE..6 + SIZE + 32].try_into().unwrap();
    let end = bytes.len() - 128;
    if bytes[..end] != body(draft, device, intent, &next_key, archive)? {
        return Err("proposal differs from exact reviewed roster or archived evidence");
    }
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    let message = [DOMAIN, &bytes[..end]].concat();
    let workload = WorkloadId::from_bytes(ctx.workload);
    ReplicationAuthorizationSigner::verify_authorization(
        &workload,
        ctx.replica_epoch,
        old.authority(),
        &message,
        &Signature::from_bytes(bytes[end..end + 64].try_into().unwrap()),
    )?;
    ReplicationAuthorizationSigner::verify_authorization(
        &workload,
        draft.plan.next_epoch,
        &next_key,
        &message,
        &Signature::from_bytes(bytes[end + 64..].try_into().unwrap()),
    )?;
    Ok(id)
}

// A historical audit returns diagnostics, never a live CheckedEvidence or a
// capability usable by a transition, grant or signing path.
pub(super) struct HistoricalAudit {
    pub(super) id: [u8; 32],
    pub(super) intent_issued: u64,
    pub(super) deadline: u64,
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], &'static str> {
    let bytes = *rest;
    let value = bytes.get(..N).ok_or("truncated proposal archive")?;
    *rest = &bytes[N..];
    value
        .try_into()
        .map_err(|_| "invalid proposal archive field")
}

fn decode_archive(archive: &[u8]) -> Result<(&[u8], Evidence), &'static str> {
    if archive.len() > MAX_ARCHIVE {
        return Err("proposal archive exceeds limit");
    }
    let mut rest = archive;
    let len = u32::from_be_bytes(take::<4>(&mut rest)?) as usize;
    if !(HEADER + SIGS..=HEADER + MAX_DRAFT + SIGS).contains(&len) {
        return Err("invalid archived preparation length");
    }
    let prep = rest.get(..len).ok_or("truncated archived preparation")?;
    rest = &rest[len..];
    // The audit uses check_bytes exclusively: no external preparation path
    // is read, written or reconstructed from attacker-controlled metadata.
    let evidence = Evidence {
        preparation: PathBuf::new(),
        preparation_pin: take(&mut rest)?,
        ticket: take(&mut rest)?,
        ticket_pin: take(&mut rest)?,
        receipt: take(&mut rest)?,
        consent: take(&mut rest)?,
        challenge: take(&mut rest)?,
        challenge_pin: take(&mut rest)?,
        response: take(&mut rest)?,
    };
    if !rest.is_empty() {
        return Err("trailing proposal archive bytes");
    }
    Ok((prep, evidence))
}

/// Check retained evidence against independent current owner/draft pins and
/// the exact independently pinned proposal. Reconstruct the checks at the
/// signed DHPI issue time, not an externally supplied or renewed deadline.
/// This does not establish a trusted timestamp for DHPQ itself, nor current
/// candidate readiness, nor authority after a revocation/context change.
pub(super) fn audit(
    draft: &CheckedDraft,
    state: &State,
    device: [u8; 32],
    bytes: &[u8],
    pin: &[u8; 32],
    now: u64,
) -> Result<HistoricalAudit, &'static str> {
    if bytes.len() <= PREFIX + 128 || bytes.len() > MAX_BYTES || !bytes.starts_with(MAGIC) {
        return Err("invalid historical transition proposal framing");
    }
    if blake3::hash(bytes).as_bytes() != pin {
        return Err("transition proposal differs from independent pin");
    }
    let intent = &bytes[6..6 + SIZE];
    let issued = u64::from_be_bytes(intent[38..46].try_into().unwrap());
    if issued == 0 || issued > now {
        return Err("invalid historical intent issue time");
    }
    let archive = &bytes[PREFIX..bytes.len() - 128];
    let (prep, evidence) = decode_archive(archive)?;
    let checked = evidence.check_bytes(draft, state, device, prep, issued)?;
    if now < checked.deadline {
        return Err("proposal still live; use live verification");
    }
    let id = verify(draft, state, &checked, device, archive, bytes, issued)?;
    state.require_transition_proposal(draft.plan.predecessor.hash(), bytes)?;
    Ok(HistoricalAudit {
        id,
        intent_issued: issued,
        deadline: checked.deadline,
    })
}

// Require an independently pinned retained expired DHPQ and a NEW live
// DHRY/DHRZ for its exact archived ticket and receipt. The stable DHVB body
// is independent of the new freshness window and cannot change the roster.
pub(super) fn ballot_inputs(
    draft: &CheckedDraft,
    state: &State,
    device: [u8; 32],
    bytes: &[u8],
    pin: &[u8; 32],
    challenge: [u8; fresh::Q_LEN],
    challenge_pin: [u8; 32],
    response: [u8; fresh::A_LEN],
    now: u64,
) -> Result<(Vec<u8>, CheckedEvidence), &'static str> {
    let historical = audit(draft, state, device, bytes, pin, now)?;
    let (prep, mut evidence) = decode_archive(&bytes[PREFIX..bytes.len() - 128])?;
    if challenge_pin == evidence.challenge_pin
        || u64::from_be_bytes(challenge[134..142].try_into().unwrap()) < historical.deadline
    {
        return Err("ballot requires a new challenge after the archived deadline");
    }
    evidence.challenge = challenge;
    evidence.challenge_pin = challenge_pin;
    evidence.response = response;
    let checked = evidence.check_bytes(draft, state, device, prep, now)?;
    Ok((audited_ballot_body(draft, bytes, pin)?, checked))
}

// Private reconstruction helper: call only after audit has checked framing,
// both proposal signatures, exact roster, context and retained bytes.
fn audited_ballot_body(
    draft: &CheckedDraft,
    bytes: &[u8],
    pin: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let next = bytes[6 + SIZE..6 + SIZE + 32].try_into().unwrap();
    let roster = bytes[6 + SIZE + 32..PREFIX].try_into().unwrap();
    crate::replica_repair_vote::request_body(
        &draft.plan.predecessor,
        *pin,
        roster,
        draft.plan.remove,
        draft.plan.candidate,
        next,
    )
}

/// One historical diagnostic, not a certificate or a live capability.
/// Even a valid quorum on another owner-signed ballot is insufficient.
pub(super) fn audit_quorum(
    draft: &CheckedDraft,
    state: &State,
    device: [u8; 32],
    bytes: &[u8],
    pin: &[u8; 32],
    ballot: &[u8],
    ballot_pin: &[u8; 32],
    votes: &[&[u8]],
    now: u64,
) -> Result<(HistoricalAudit, usize), &'static str> {
    let historical = audit(draft, state, device, bytes, pin, now)?;
    let expected = audited_ballot_body(draft, bytes, pin)?;
    let scope =
        crate::replica_repair_vote::Scope::verify(&draft.plan.predecessor, ballot, ballot_pin)?;
    if ballot.get(..expected.len()) != Some(expected.as_slice()) {
        return Err("repair ballot differs from exact audited proposal");
    }
    let count = scope.verify_quorum(votes)?;
    Ok((historical, count))
}
