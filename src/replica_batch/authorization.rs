//! Owner-only preparation approval. Device enrollment, current root-signed
//! revocation state and the predecessor's scoped replication authority are
//! all required. No node-side parser or conversion into a membership change.
use super::{
    read_saved,
    repair::{CheckedDraft, DraftInputs},
};
use crate::{
    repair_device_state::State,
    tenant_identity::{DeviceAuthorization, WorkloadId},
    tenant_identity_recovery::{ReplicationAuthorizationSigner, TenantRecoveryBundleV2 as Owner},
};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use std::{
    ffi::{OsStr, OsString},
    io::IsTerminal,
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 6] = b"DHPA\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/prepare-only/v1\0";
const HEADER: usize = 6 + 32 + 8 + 32 + 64 + 32 + 4 + 32 + 32 + 4;
const MAX_DRAFT: usize = 4096;
const SIGS: usize = 128;
const VALID_SECONDS: u64 = 300;
const USAGE:&str="supply the draft arguments, then --draft <private-file> --expect-draft <hash> --device-state <dir> --expect-auth-epoch <epoch> --expect-state <hash> --expect-device <public-key> and --device-file <custody-file> or --authorization <private-DHPA>";

pub(crate) struct Intent<'a> {
    draft: &'a CheckedDraft,
    state: &'a State,
    device: [u8; 32],
    id: [u8; 32],
    issued: u64,
}

impl<'a> Intent<'a> {
    fn new(
        draft: &'a CheckedDraft,
        state: &'a State,
        device: [u8; 32],
        id: [u8; 32],
        issued: u64,
        now: u64,
    ) -> Result<Self, &'static str> {
        state.require_active(&draft.owner, &device)?;
        if id == [0; 32]
            || issued == 0
            || now < issued
            || now
                >= issued
                    .checked_add(VALID_SECONDS)
                    .ok_or("invalid authorization deadline")?
        {
            return Err("expired or invalid repair authorization");
        }
        if &device == draft.plan.predecessor.authority() || draft.text.len() > MAX_DRAFT {
            return Err("invalid repair authority roles or draft length");
        }
        Ok(Self {
            draft,
            state,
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
        let text = self.draft.text.as_bytes();
        let mut bytes = Vec::with_capacity(HEADER + text.len());
        bytes.extend(MAGIC);
        bytes.extend(self.id);
        bytes.extend(self.issued.to_be_bytes());
        bytes.extend(self.device);
        bytes.extend(cert);
        bytes.extend(self.owner().tenant_id().as_bytes());
        bytes.extend(self.state.epoch.to_be_bytes());
        bytes.extend(self.state.head);
        bytes.extend(blake3::hash(text).as_bytes());
        bytes.extend((text.len() as u32).to_be_bytes());
        bytes.extend(text);
        bytes
    }

    pub(crate) fn message(&self, cert: &[u8; 64]) -> Vec<u8> {
        [DOMAIN, self.body(cert).as_slice()].concat()
    }
}

fn verify(
    draft: &CheckedDraft,
    state: &State,
    device: [u8; 32],
    bytes: &[u8],
    now: u64,
) -> Result<[u8; 32], &'static str> {
    if bytes.len() != HEADER + draft.text.len() + SIGS || !bytes.starts_with(MAGIC) {
        return Err("invalid repair authorization framing");
    }
    let id = bytes[6..38].try_into().unwrap();
    let issued = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
    let intent = Intent::new(draft, state, device, id, issued, now)?;
    let cert = bytes[78..142].try_into().unwrap();
    let end = bytes.len() - SIGS;
    if bytes[..end] != intent.body(&cert) {
        return Err("repair authorization differs from current trusted context");
    }
    DeviceAuthorization::from_recovery_signature(device, cert)
        .verify_with_root_public_key(draft.owner.root_public_key())?;
    let message = intent.message(&cert);
    let key = VerifyingKey::from_bytes(&device).map_err(|_| "invalid device signer")?;
    key.verify_strict(
        &message,
        &Signature::from_bytes(bytes[end..end + 64].try_into().unwrap()),
    )
    .map_err(|_| "invalid device repair signature")?;
    let old = &draft.plan.predecessor;
    let ctx = old.context();
    ReplicationAuthorizationSigner::verify_authorization(
        &WorkloadId::from_bytes(ctx.workload),
        ctx.replica_epoch,
        old.authority(),
        &message,
        &Signature::from_bytes(bytes[end + 64..].try_into().unwrap()),
    )?;
    Ok(id)
}

struct Request {
    inputs: DraftInputs,
    saved: PathBuf,
    draft_pin: [u8; 32],
    state: PathBuf,
    epoch: u32,
    state_pin: [u8; 32],
    device: [u8; 32],
}

impl Request {
    fn check(&self) -> Result<CheckedDraft, &'static str> {
        let draft = self.inputs.check()?;
        if blake3::hash(draft.text.as_bytes()).as_bytes() != &self.draft_pin
            || read_saved(&self.saved, MAX_DRAFT)? != draft.text.as_bytes()
        {
            return Err("repair draft file or independent draft hash differs");
        }
        Ok(draft)
    }

    fn current(&self, draft: &CheckedDraft) -> Result<State, &'static str> {
        self.inputs.check_state_location(&self.state)?;
        let state = State::load(&self.state, &draft.owner, self.epoch, &self.state_pin)?;
        state.require_active(&draft.owner, &self.device)?;
        Ok(state)
    }

    fn issue(
        &self,
        file: &Path,
        signer: &ReplicationAuthorizationSigner,
    ) -> Result<PathBuf, &'static str> {
        let draft = self.check()?;
        let state = self.current(&draft)?;
        if &signer.public_key() != draft.plan.predecessor.authority() {
            return Err("recovered signer differs from current roster authority");
        }
        let mut id = [0; 32];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| "repair authorization entropy unavailable")?;
        let now = crate::replica_lab::clock()?;
        let intent = Intent::new(&draft, &state, self.device, id, now, now)?;
        let (cert, device_sig) = crate::owner_device::sign_repair(&intent, file)?;
        let scoped_sig = signer.sign_authorization(&intent.message(&cert));
        let mut bytes = intent.body(&cert);
        bytes.extend(device_sig);
        bytes.extend(scoped_sig.to_bytes());
        // Custody access may block. Repeat the evidence check and strict public
        // verification before exclusive publication, still holding the device lock.
        verify(
            &self.check()?,
            &state,
            self.device,
            &bytes,
            crate::replica_lab::clock()?,
        )?;
        state.publish_authorization(&id, &bytes)
    }

    fn inspect(&self, file: &Path) -> Result<[u8; 32], &'static str> {
        let bytes = read_saved(file, HEADER + MAX_DRAFT + SIGS)?;
        let draft = self.check()?;
        let state = self.current(&draft)?;
        verify(
            &draft,
            &state,
            self.device,
            &bytes,
            crate::replica_lab::clock()?,
        )
    }

    fn parse(args: &mut impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let inputs = DraftInputs::parse(args)?;
        let saved = field(args, "--draft")?.into();
        let draft_pin = digest(args, "--expect-draft")?;
        let state = field(args, "--device-state")?.into();
        let epoch = field(args, "--expect-auth-epoch")?
            .to_str()
            .ok_or(USAGE)?
            .parse()
            .map_err(|_| USAGE)?;
        Ok(Self {
            inputs,
            saved,
            draft_pin,
            state,
            epoch,
            state_pin: digest(args, "--expect-state")?,
            device: digest(args, "--expect-device")?,
        })
    }
}

#[cfg(test)]
mod tests;

pub(crate) mod transition_intent;

fn field(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<OsString, &'static str> {
    if args.next().as_deref() != Some(OsStr::new(name)) {
        return Err(USAGE);
    }
    args.next().ok_or(USAGE)
}
fn digest(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<[u8; 32], &'static str> {
    crate::demo_payload_transport::hex_field(field(args, name)?.to_str().ok_or(USAGE)?)
}

pub(crate) fn run(
    mut args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(
        &mut args,
        if create {
            "--device-file"
        } else {
            "--authorization"
        },
    )?);
    if args.next().is_some() {
        return Err(USAGE);
    }
    if create {
        let draft = request.check()?;
        drop(request.current(&draft)?);
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return Err("trusted terminal required for owner recovery");
        }
        eprintln!(
            "Prepare storage-only replacement {} -> {} for workload {}, draft {}",
            draft.plan.remove,
            draft.plan.candidate,
            hex::encode(draft.plan.predecessor.context().workload),
            hex::encode(request.draft_pin)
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
        let path = request.issue(&file, &signer)?;
        println!("Saved preparation authorization {}", path.display());
    } else {
        let id = request.inspect(&file)?;
        println!(
            "Verified preparation authorization {}. No transition applied.",
            hex::encode(id)
        );
    }
    Ok(())
}

/// Issue or verify a pre-transfer challenge only after revalidating DHPA
/// against the current owner pins. No change to either journal.
pub(crate) fn candidate(
    mut args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    use crate::replica_readiness::repair_candidate::{decode, Challenge, LEN};
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(&mut args, "--authorization")?);
    let response = if create {
        None
    } else {
        Some((
            decode::<LEN>(&field(&mut args, "--challenge")?)?,
            digest(&mut args, "--expect-challenge")?,
            decode::<64>(&field(&mut args, "--candidate-signature")?)?,
        ))
    };
    let mut capacity = None;
    let mut reservation = None;
    while let Some(flag) = args.next() {
        if create {
            return Err("unexpected candidate challenge arguments");
        }
        match flag.to_str() {
            Some("--capacity-proof") if capacity.is_none() => {
                capacity = Some(decode::<
                    { crate::replica_readiness::repair_candidate::CAPACITY_LEN },
                >(
                    &args.next().ok_or("missing capacity proof")?
                )?);
            }
            Some("--reservation-proof") if reservation.is_none() => {
                reservation = Some(decode::<
                    { crate::replica_readiness::repair_candidate::reservation::PROOF_LEN },
                >(
                    &args.next().ok_or("missing reservation proof")?
                )?);
            }
            _ => return Err("unexpected or duplicate candidate proof argument"),
        }
    }
    let bytes = read_saved(&file, HEADER + MAX_DRAFT + SIGS)?;
    let draft = request.check()?;
    let state = request.current(&draft)?;
    let now = crate::replica_lab::clock()?;
    verify(&draft, &state, request.device, &bytes, now)?;
    // Framing and time were verified above; use exact signed DHPA bytes.
    let issued = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
    let deadline = issued
        .checked_add(VALID_SECONDS)
        .ok_or("authorization deadline overflow")?;
    let authorization = *blake3::hash(&bytes).as_bytes();
    if let Some((encoded, pin, signature)) = response {
        let challenge = Challenge::parse(encoded, now)?;
        challenge.check_context(
            &pin,
            &authorization,
            &draft.plan.candidate,
            issued,
            deadline,
            now,
        )?;
        challenge.verify(&signature, now)?;
        if let Some(proof) = capacity {
            crate::replica_readiness::repair_candidate::verify_capacity(
                &challenge,
                draft.plan.record_len,
                &proof,
                now,
            )?;
        }
        if let Some(proof) = reservation {
            crate::replica_readiness::repair_candidate::reservation::verify(
                &challenge,
                draft.plan.record_len,
                &proof,
                now,
            )?;
        }
        if capacity.is_some() {
            println!("Candidate capacity claim verified for {} ciphertext bytes. Capacity claim alone does not establish a reservation.", draft.plan.record_len);
        }
        if reservation.is_some() {
            println!("Candidate reservation claim verified for {} ciphertext bytes. No storage or activation authority.", draft.plan.record_len);
        }
        println!("Candidate consent verified. No storage, admission or membership change.");
    } else {
        let challenge = Challenge::new(authorization, draft.plan.candidate, now, deadline)?;
        println!("Candidate challenge: {}", hex::encode(challenge.bytes()));
        println!(
            "Retain independently: challenge BLAKE3 {}",
            hex::encode(challenge.hash())
        );
        println!("Required ciphertext bytes: {}", draft.plan.record_len);
    }
    Ok(())
}

/// Manual ciphertext handoff: only the owner reconstructs current DHPA and
/// independently communicates the resulting ticket pin. No tenant secrets or
/// private DHPA are disclosed to the candidate.
pub(crate) fn transfer(
    mut args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    use crate::replica_readiness::repair_candidate::{
        decode, reservation, reservation::staging, Challenge, LEN,
    };
    let request = Request::parse(&mut args)?;
    let file = PathBuf::from(field(&mut args, "--authorization")?);
    let encoded = decode::<LEN>(&field(&mut args, "--challenge")?)?;
    let pin = digest(&mut args, "--expect-challenge")?;
    let consent = decode::<64>(&field(&mut args, "--candidate-signature")?)?;
    let reserve = decode::<{ reservation::PROOF_LEN }>(&field(&mut args, "--reservation-proof")?)?;
    let response = if create {
        None
    } else {
        Some((
            digest(&mut args, "--expect-ticket")?,
            decode::<{ staging::RECEIPT_LEN }>(&field(&mut args, "--staging-receipt")?)?,
        ))
    };
    if args.next().is_some() {
        return Err("unexpected repair staging arguments");
    }

    let bytes = read_saved(&file, HEADER + MAX_DRAFT + SIGS)?;
    let draft = request.check()?;
    let state = request.current(&draft)?;
    let now = crate::replica_lab::clock()?;
    verify(&draft, &state, request.device, &bytes, now)?;
    let issued = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
    let deadline = issued
        .checked_add(VALID_SECONDS)
        .ok_or("authorization deadline overflow")?;
    let authorization = *blake3::hash(&bytes).as_bytes();
    let challenge = Challenge::parse(encoded, now)?;
    challenge.check_context(
        &pin,
        &authorization,
        &draft.plan.candidate,
        issued,
        deadline,
        now,
    )?;
    challenge.verify(&consent, now)?;
    let ticket = staging::Ticket::new(
        &challenge,
        &reserve,
        draft.plan.record,
        draft.plan.record_len,
        now,
    )?;
    if let Some((ticket_pin, receipt)) = response {
        if ticket.hash() != ticket_pin {
            return Err("staging ticket differs from independently retained pin");
        }
        staging::verify_receipt(&ticket, &receipt, crate::replica_lab::clock()?)?;
        println!("Candidate staging receipt verified. No membership transition applied.");
    } else {
        // Recheck the deadline before returning a ticket.
        staging::Ticket::parse(
            *ticket.bytes(),
            &ticket.hash(),
            crate::replica_lab::clock()?,
        )?;
        println!("Repair staging ticket: {}", hex::encode(ticket.bytes()));
        println!(
            "Retain independently: staging ticket BLAKE3 {}",
            hex::encode(ticket.hash())
        );
        println!("Retained source PeerId: {}", draft.plan.source);
        println!(
            "Retained source original ticket BLAKE3: {}",
            hex::encode(draft.plan.ticket_hash)
        );
        println!(
            "Retain independently: network handoff BLAKE3 {}",
            hex::encode(ticket.network_pin(&draft.plan.source, &draft.plan.ticket_hash)?)
        );
    }
    Ok(())
}
