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
        let registry = std::fs::canonicalize(&self.registry).map_err(|_| "cannot resolve registry directory")?;
        let journal = std::fs::canonicalize(&self.journal).map_err(|_| "cannot resolve freshness directory")?;
        if registry.starts_with(&journal) || journal.starts_with(&registry) {
            return Err("freshness journal must be in a separate nonnested private directory");
        }
        let checkpoint = KeyCheckpoint::load_pinned(
            &registry, &self.fingerprint, self.workload, self.epoch, &self.checkpoint_hash,
        )?;
        let current = KeyCheckpoint::require_current(
            &journal, &self.fingerprint, self.workload, self.epoch, &self.checkpoint_hash,
        )?;
        if checkpoint != current {
            return Err("DHPF checkpoint differs from freshness journal");
        }
        Ok(checkpoint)
    }

    fn envelope(&self, checkpoint: &KeyCheckpoint) -> Result<SignedOwnerEnvelope, &'static str> {
        crate::owner_vault::load_pinned_envelope(&self.envelope, checkpoint.envelope_hash())
    }

    fn verify(&self, signer: &WorkloadAuthoritySigner) -> Result<SignedOwnerEnvelope, &'static str> {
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
    record: &[u8], envelope: &SignedOwnerEnvelope, signer: &WorkloadAuthoritySigner,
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

fn required_path(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<PathBuf, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new(flag)) {
        return Err("DHPF transfer requires --expect-checkpoint-hash, --registry, --freshness and --envelope");
    }
    args.next().map(PathBuf::from).ok_or("missing DHPF owner path")
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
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
    let checkpoint_hash = hex_field(&args.next().and_then(|v| v.into_string().ok())
        .ok_or("missing DHPF checkpoint hash")?)?;
    let freshness = Freshness {
        registry: required_path(&mut args, "--registry")?,
        journal: required_path(&mut args, "--freshness")?,
        envelope: required_path(&mut args, "--envelope")?,
        fingerprint,
        workload: WorkloadId::from_bytes(approval.workload),
        epoch: approval.epoch,
        checkpoint_hash,
    };
    let host_ip = match args.next() {
        None => std::net::Ipv4Addr::LOCALHOST,
        Some(flag) if flag == "--lan-ip" => parse_lan_ip(
            &args.next().and_then(|v| v.into_string().ok()).ok_or("missing DHPF LAN host IP")?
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
    let signer = {
        let (phrase, passphrase) = crate::recovery_input()?;
        descriptor.derive_workload_authority(
            &phrase,
            &passphrase,
            WorkloadId::from_bytes(approval.workload),
            approval.epoch,
        )?
    };
    let envelope = freshness.verify(&signer)?;
    if let Some(record) = input.as_ref() {
        check_record(record.as_slice(), &envelope, &signer)?;
    }
    let key = Keypair::generate_ed25519();
    let local = key.public().to_peer_id();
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

    fn fixture() -> (crate::owner_file_access::PrivateTestDir, Freshness, WorkloadAuthoritySigner, Vec<u8>) {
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
        let signer = owner.derive_workload_authority(&phrase, &passphrase, workload, 1).unwrap();
        let key = WorkloadKeyMaterial::generate(workload).unwrap();
        let wrapped = OwnerWrappedWorkloadKey::seal(
            &key, owner.tenant_encryption_public_key(), PrivacyProfile::Standard, [8; 32],
        ).unwrap();
        let envelope = SignedOwnerEnvelope::sign(wrapped, &signer);
        publish_new_private(&path, &envelope.to_bytes()).unwrap();
        let hash = *blake3::hash(&envelope.to_bytes()).as_bytes();
        let fingerprint = *owner.fingerprint();
        let checkpoint = KeyCheckpoint::initial(fingerprint, workload, hash).unwrap();
        checkpoint.publish_initial(&registry).unwrap();
        checkpoint.enroll_freshness(&journal).unwrap();
        let context = crate::owner_data::DataContext {
            workload_id: workload, epoch: 1, profile: PrivacyProfile::Standard,
            manifest_hash: [8; 32], kind: crate::owner_data::DataKind::Payload,
            sequence: 0, record_id: [9; 32], envelope_hash: hash,
        };
        let record = crate::owner_data::seal(&key, context, b"test payload").unwrap();
        (dir, Freshness { registry, journal, envelope: path, fingerprint, workload,
            epoch: 1, checkpoint_hash: checkpoint.hash() }, signer, record)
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
        let path = fresh.journal.join(format!("{}-{}-00000002.dhkr",
            hex::encode(fresh.fingerprint), hex::encode(fresh.workload.as_bytes())));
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
}
