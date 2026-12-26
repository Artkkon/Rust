//! Tenant-root signed revocations used by the owner-local repair diagnostic.
//! The caller supplies the current head independently. Reading or verifying an
//! authorization never creates a lock marker or advances this journal.
use crate::{
    owner_file_access::{check_private_parent, init_private_directory, publish_new_private},
    process_lock::ProcessLock,
    tenant_identity_recovery::TenantRecoveryBundleV2 as Owner,
    tenant_recovery::{RecoveryPassphrase, RecoveryPhrase},
};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    io::IsTerminal,
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 6] = b"DHRV\0\x01";
const DOMAIN: &[u8] = b"DecentralHost/Owner/RepairDeviceRevocation/v1\0";
const BODY: usize = 6 + 32 + 16 + 4 + 32 + 32;
const LIMIT: u32 = 1024;
const LOCK: &str = "repair-device-state.lock";

pub(crate) struct Event {
    epoch: u32,
    previous: [u8; 32],
    value: [u8; 32], // random genesis identifier, or the permanently revoked public key
}

impl Event {
    fn body(&self, owner: &Owner) -> Result<Vec<u8>, &'static str> {
        if !(1..=LIMIT).contains(&self.epoch)
            || (self.epoch == 1) != (self.previous == [0; 32])
            || self.value == [0; 32]
        {
            return Err("invalid device revocation chain");
        }
        if self.epoch > 1 {
            check_device(owner, &self.value)?;
        }
        let mut b = MAGIC.to_vec();
        b.extend(owner.tenant_id().as_bytes());
        b.extend(owner.fingerprint());
        b.extend(self.epoch.to_be_bytes());
        b.extend(self.previous);
        b.extend(self.value);
        Ok(b)
    }

    pub(crate) fn message(&self, owner: &Owner) -> Result<Vec<u8>, &'static str> {
        Ok([DOMAIN, self.body(owner)?.as_slice()].concat())
    }

    fn publish(
        &self,
        root: &Path,
        owner: &Owner,
        phrase: &RecoveryPhrase,
        pass: &RecoveryPassphrase,
    ) -> Result<[u8; 32], &'static str> {
        let mut bytes = self.body(owner)?;
        bytes.extend(owner.sign_repair_device_event(phrase, pass, self)?);
        let path = event_path(root, self.epoch);
        publish_new_private(&path, &bytes)?;
        if crate::owner_data::read_private_bounded(&path, BODY + 64)?.as_slice() != bytes {
            return Err("published revocation event differs; reconcile owner state");
        }
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

pub(crate) fn check_device(owner: &Owner, public: &[u8; 32]) -> Result<(), &'static str> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| "invalid device key")?;
    if key.is_weak() || public == owner.root_public_key() {
        return Err("invalid or weak device identity");
    }
    Ok(())
}

fn event_path(root: &Path, epoch: u32) -> PathBuf {
    root.join("events").join(format!("{epoch:08x}.dhrv"))
}

pub(crate) struct State {
    _lock: ProcessLock,
    root: PathBuf,
    tenant_fingerprint: [u8; 16],
    pub(crate) epoch: u32,
    pub(crate) head: [u8; 32],
    revoked: BTreeSet<[u8; 32]>,
}

impl State {
    pub(crate) fn load(
        root: &Path,
        owner: &Owner,
        epoch: u32,
        pin: &[u8; 32],
    ) -> Result<Self, &'static str> {
        owner.verify_integrity()?;
        if !(1..=LIMIT).contains(&epoch) {
            return Err("invalid expected authorization epoch");
        }
        let lock = ProcessLock::acquire_existing(&root.join(LOCK))
            .map_err(|_| "repair device state missing, unsafe or busy")?;
        let events = root.join("events");
        let _dir = check_private_parent(&events.join("probe"))?;
        // Read every canonical name from 1 through the pinned epoch. Count all
        // entries too: a newer event, gap, orphan or unknown file fails closed.
        let mut count = 0;
        for item in std::fs::read_dir(&events).map_err(|_| "cannot enumerate revocations")? {
            item.map_err(|_| "cannot inspect revocation entry")?;
            count += 1;
            if count > epoch {
                return Err("authorization epoch superseded or unexpected event");
            }
        }
        if count != epoch {
            return Err("incomplete authorization history");
        }
        let verifier =
            VerifyingKey::from_bytes(owner.root_public_key()).map_err(|_| "invalid tenant root")?;
        let mut head = [0; 32];
        let mut revoked = BTreeSet::new();
        for index in 1..=epoch {
            let bytes =
                crate::owner_data::read_private_bounded(&event_path(root, index), BODY + 64)?;
            if bytes.len() != BODY + 64 {
                return Err("invalid revocation event size");
            }
            let value = bytes[BODY - 32..BODY].try_into().unwrap();
            let event = Event {
                epoch: index,
                previous: head,
                value,
            };
            if bytes[..BODY] != event.body(owner)? || (index > 1 && !revoked.insert(value)) {
                return Err("device state fork, duplicate or wrong tenant");
            }
            let signature = Signature::from_bytes(bytes[BODY..].try_into().unwrap());
            verifier
                .verify_strict(&event.message(owner)?, &signature)
                .map_err(|_| "invalid revocation signature")?;
            head = *blake3::hash(&bytes).as_bytes();
        }
        if &head != pin {
            return Err("device state differs from current independent pin");
        }
        Ok(Self {
            _lock: lock,
            root: root.to_owned(),
            tenant_fingerprint: *owner.fingerprint(),
            epoch,
            head,
            revoked,
        })
    }

    pub(crate) fn require_active(
        &self,
        owner: &Owner,
        device: &[u8; 32],
    ) -> Result<(), &'static str> {
        if owner.fingerprint() != &self.tenant_fingerprint {
            return Err("repair device state belongs to another tenant");
        }
        check_device(owner, device)?;
        if self.revoked.contains(device) {
            return Err("device was revoked");
        }
        Ok(())
    }

    pub(crate) fn publish_authorization(
        &self,
        id: &[u8; 32],
        bytes: &[u8],
    ) -> Result<PathBuf, &'static str> {
        let path = self
            .root
            .join("issued")
            .join(format!("{}.dhpa", hex::encode(id)));
        publish_new_private(&path, bytes)?;
        if crate::owner_data::read_private_bounded(&path, bytes.len())?.as_slice() != bytes {
            return Err("published authorization differs; reconcile retained evidence");
        }
        Ok(path)
    }

    pub(crate) fn publish_transition_intent(
        &self,
        id: &[u8; 32],
        bytes: &[u8],
    ) -> Result<PathBuf, &'static str> {
        let path = self
            .root
            .join("issued")
            .join(format!("{}.dhpi", hex::encode(id)));
        publish_new_private(&path, bytes)?;
        if crate::owner_data::read_private_bounded(&path, bytes.len())?.as_slice() != bytes {
            return Err("published transition intent differs; reconcile retained evidence");
        }
        Ok(path)
    }

    // A single canonical decision per predecessor in this private state.
    // The existing ProcessLock is held across exclusive publication. A
    // different intent ID cannot create a competing decision here.
    fn proposal_path(&self, predecessor: &[u8; 32]) -> PathBuf {
        self.root
            .join("issued")
            .join(format!("replacement-{}.dhpq", hex::encode(predecessor)))
    }

    // Early diagnostic only, under the owner state lock. Do not remove any
    // existing entry (including a link or unexpected object); publication
    // still uses the atomic no-replacement primitive as the final guard.
    pub(crate) fn require_unused_transition_proposal(
        &self,
        predecessor: &[u8; 32],
    ) -> Result<(), &'static str> {
        let path = self.proposal_path(predecessor);
        let _parent = check_private_parent(&path)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Err("transition proposal already retained for predecessor; preserve evidence"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("cannot inspect predecessor proposal slot; preserve evidence"),
        }
    }

    pub(crate) fn publish_transition_proposal(
        &self,
        predecessor: &[u8; 32],
        bytes: &[u8],
    ) -> Result<PathBuf, &'static str> {
        let path = self.proposal_path(predecessor);
        publish_new_private(&path, bytes)?;
        self.require_transition_proposal(predecessor, bytes)?;
        Ok(path)
    }

    pub(crate) fn require_transition_proposal(
        &self,
        predecessor: &[u8; 32],
        bytes: &[u8],
    ) -> Result<(), &'static str> {
        if crate::owner_data::read_private_bounded(&self.proposal_path(predecessor), bytes.len())?
            .as_slice()
            != bytes
        {
            return Err("proposal differs from retained predecessor decision; preserve evidence");
        }
        Ok(())
    }

    pub(crate) fn revoke(
        self,
        owner: &Owner,
        device: [u8; 32],
        phrase: &RecoveryPhrase,
        pass: &RecoveryPassphrase,
    ) -> Result<[u8; 32], &'static str> {
        self.require_active(owner, &device)?;
        Event {
            epoch: self
                .epoch
                .checked_add(1)
                .ok_or("authorization epoch exhausted")?,
            previous: self.head,
            value: device,
        }
        .publish(&self.root, owner, phrase, pass)
    }
}

pub(crate) fn initialize(
    root: &Path,
    owner: &Owner,
    phrase: &RecoveryPhrase,
    pass: &RecoveryPassphrase,
) -> Result<[u8; 32], &'static str> {
    owner.verify_recovery(phrase, pass)?;
    let mut nonce = [0; 32];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "device state entropy unavailable")?;
    init_private_directory(root)?;
    let _lock = ProcessLock::acquire(&root.join(LOCK))
        .map_err(|_| "cannot initialize device state lock")?;
    init_private_directory(&root.join("events"))?;
    init_private_directory(&root.join("issued"))?;
    Event {
        epoch: 1,
        previous: [0; 32],
        value: nonce,
    }
    .publish(root, owner, phrase, pass)
}

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    const USAGE:&str="demo-dhrp-repair-device-state init|revoke <descriptor> <fingerprint> <private-state-dir> [<current-epoch> <current-state-hash> <device-to-revoke>]";
    let mode = args.next().ok_or(USAGE)?;
    let descriptor = PathBuf::from(args.next().ok_or(USAGE)?);
    let fp =
        crate::demo_payload_transport::hex_field(args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?)?;
    let root = PathBuf::from(args.next().ok_or(USAGE)?);
    let owner = crate::owner_vault::load_descriptor(&descriptor, &fp)?;
    let prior = if mode == "revoke" {
        let epoch = args
            .next()
            .ok_or(USAGE)?
            .to_str()
            .ok_or(USAGE)?
            .parse()
            .map_err(|_| USAGE)?;
        let hash = crate::demo_payload_transport::hex_field(
            args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?,
        )?;
        let device = crate::demo_payload_transport::hex_field(
            args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?,
        )?;
        Some((epoch, hash, device))
    } else if mode == "init" {
        None
    } else {
        return Err(USAGE);
    };
    if args.next().is_some() {
        return Err(USAGE);
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("trusted terminal required for owner recovery");
    }
    let (phrase, pass) = crate::recovery_input()?;
    let (epoch, pin) = match prior {
        Some((epoch, hash, device)) => {
            let state = State::load(&root, &owner, epoch, &hash)?;
            (epoch + 1, state.revoke(&owner, device, &phrase, &pass)?)
        }
        None => (1, initialize(&root, &owner, &phrase, &pass)?),
    };
    println!(
        "Retain independently: authorization epoch {epoch}, state BLAKE3 {}",
        hex::encode(pin)
    );
    Ok(())
}
