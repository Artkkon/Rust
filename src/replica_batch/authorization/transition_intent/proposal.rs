//! Owner-local pre-DHMT proposal. The signed domain is deliberately NOT
//! DHRM or DHMT: no extractable membership or transition signature exists.
use super::*;

const MAGIC: &[u8; 6] = b"DHPQ\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/transition-proposal-only/v1\0";
const PREFIX: usize = 6 + SIZE + 32 + 32;
const MAX_ARCHIVE: usize = 4 + HEADER + MAX_DRAFT + SIGS + 32
    + staging::TICKET_LEN + 32 + staging::RECEIPT_LEN + 64
    + fresh::Q_LEN + 32 + fresh::A_LEN;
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

fn body(draft: &CheckedDraft, device: [u8; 32], intent: &[u8],
    next_key: &[u8; 32], archive: &[u8]) -> Result<Vec<u8>, &'static str>
{
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    let key = VerifyingKey::from_bytes(next_key).map_err(|_| "invalid successor authority")?;
    if key.is_weak() || next_key == old.authority() || next_key == &device
        || next_key == draft.owner.root_public_key() || intent.len() != SIZE
        || ctx.replica_epoch.checked_add(1) != Some(draft.plan.next_epoch)
        || archive.len() > MAX_ARCHIVE
    {
        return Err("invalid proposal context or successor authority");
    }
    let next = crate::replica_membership::Context { replica_epoch: draft.plan.next_epoch, ..ctx };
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

pub(super) fn issue(draft: &CheckedDraft, state: &State, checked: &CheckedEvidence,
    device: [u8; 32], intent: &[u8], archive: &[u8], old: &ReplicationAuthorizationSigner,
    next: &ReplicationAuthorizationSigner, now: u64) -> Result<Vec<u8>, &'static str>
{
    verify_intent(draft, state, checked, device, intent, now)?;
    let mut bytes = body(draft, device, intent, &next.public_key(), archive)?;
    let message = [DOMAIN, bytes.as_slice()].concat();
    bytes.extend(old.sign_authorization(&message).to_bytes());
    bytes.extend(next.sign_authorization(&message).to_bytes());
    verify(draft, state, checked, device, archive, &bytes, now)?;
    Ok(bytes)
}

pub(super) fn verify(draft: &CheckedDraft, state: &State, checked: &CheckedEvidence,
    device: [u8; 32], archive: &[u8], bytes: &[u8], now: u64) -> Result<[u8; 32], &'static str>
{
    if archive.len() > MAX_ARCHIVE || bytes.len() != PREFIX + archive.len() + 128
        || bytes.len() > MAX_BYTES || !bytes.starts_with(MAGIC) {
        return Err("invalid transition proposal framing");
    }
    let intent = &bytes[6..6+SIZE];
    let id = verify_intent(draft, state, checked, device, intent, now)?;
    let next_key = bytes[6+SIZE..6+SIZE+32].try_into().unwrap();
    let end = bytes.len() - 128;
    if bytes[..end] != body(draft, device, intent, &next_key, archive)? {
        return Err("proposal differs from exact reviewed roster or archived evidence");
    }
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    let message = [DOMAIN, &bytes[..end]].concat();
    let workload = WorkloadId::from_bytes(ctx.workload);
    ReplicationAuthorizationSigner::verify_authorization(&workload, ctx.replica_epoch,
        old.authority(), &message, &Signature::from_bytes(bytes[end..end+64].try_into().unwrap()))?;
    ReplicationAuthorizationSigner::verify_authorization(&workload, draft.plan.next_epoch,
        &next_key, &message, &Signature::from_bytes(bytes[end+64..].try_into().unwrap()))?;
    Ok(id)
}
