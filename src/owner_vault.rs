//! Owner-only persistence of HPKE-wrapped workload keys.
//!
//! This is an immutable envelope-file primitive, not a complete owner vault.
//! Use an owner-controlled directory. The file contains public workload metadata
//! and ciphertext, never the seed, root key, or plaintext DEK. A scoped owner
//! signature authenticates the envelope. Verification also requires an
//! independently trusted exact-record hash and epoch. Maintaining that trust
//! anchor, a full OS vault and durable rotation are separate stages.

use crate::owner_key_registry::KeyCheckpoint;
use crate::owner_rotation::{PreparedRotation, PACKAGE_LEN};
use crate::privacy_profile::PrivacyProfile;
use crate::signed_owner_envelope::{
    record_hash, verify_record_hash, SignedOwnerEnvelope, FILE_LEN,
};
use crate::tenant_identity::WorkloadId;
use crate::tenant_identity_recovery::{TenantRecoveryBundleV2, BUNDLE_LEN};
use crate::tenant_recovery::{RecoveryPassphrase, RecoveryPhrase};
use crate::workload_envelope::OwnerWrappedWorkloadKey;
use crate::workload_keys::WorkloadKeyMaterial;
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;

const USAGE: &str = "usage: dh-owner create-workload-key <descriptor> <envelope> --expect-fingerprint <32 hex> --workload-id <64 hex> --profile <standard|preferred|confidential> --manifest-hash <64 hex>\n       dh-owner verify-workload-key <descriptor> <envelope> --expect-fingerprint <32 hex> --workload-id <64 hex> --profile <standard|preferred|confidential> --manifest-hash <64 hex> --epoch <1..2147483647> --expect-envelope-hash <64 hex>\n       dh-owner register-workload-key <same verify arguments, epoch 1> --registry <private-directory> --freshness <separate-private-directory>\n       dh-owner verify-registered-key <same verify arguments, replace --expect-envelope-hash with --expect-checkpoint-hash <64 hex>> --registry <private-directory> --freshness <separate-private-directory>\n       dh-owner prepare-key-rotation or verify-prepared-rotation <same verify-registered-key arguments> --prepared <package-path>\n       dh-owner stage-rotation-data <same verify-prepared-rotation arguments> --data-kind <payload|state> --sequence <u64> --record-id <64 hex> --expect-source-hash <64 hex> --expect-prepared-hash <64 hex> --source <private-record> --output <new-private-record>\n       dh-owner sign-rotation-inventory or verify-rotation-inventory <same verify-prepared-rotation arguments> --expect-prepared-hash <64 hex> --expect-inventory-hash <64 hex> --inventory <private-json> --source-dir <private-dir> --staged-dir <private-dir> --report <private-report>\n       dh-owner select-key-rotation or verify-rotation-decision <same verify-rotation-inventory arguments> --expect-report-hash <64 hex>\n       dh-owner request-replica-readiness <same verify-rotation-decision arguments> --replica-key <64 hex> --membership <private-roster> --expect-membership-hash <64 hex> --writer-epoch <u64> --request <new-private-file>\n       dh-owner replica-readiness-status [--json] <same verify-rotation-decision arguments> --membership <private-roster> --expect-membership-hash <64 hex> --outstanding <private-request-list> --expect-outstanding-hash <64 hex> --receipt-dir <private-directory>\n       dh-owner collect-replica-readiness or verify-readiness-aggregate <same verify-rotation-decision arguments> --membership <private-roster> --expect-membership-hash <64 hex> --outstanding <private-request-list> --expect-outstanding-hash <64 hex> --receipt-dir <private-directory> --aggregate <private-file>";

#[derive(Clone, Copy)]
struct KeyContext {
    workload_id: WorkloadId,
    profile: PrivacyProfile,
    manifest_hash: [u8; 32],
}

fn read_bounded(path: &Path, exact_len: usize, private: bool) -> Result<Vec<u8>, &'static str> {
    let file = crate::owner_file_access::open_regular(path, private)?;
    let mut bytes = Vec::with_capacity(exact_len + 1);
    file.take((exact_len + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read owner file")?;
    if bytes.len() != exact_len {
        return Err("invalid owner file length");
    }
    Ok(bytes)
}

pub(super) fn load_descriptor(
    path: &Path,
    expected: &[u8; 16],
) -> Result<TenantRecoveryBundleV2, &'static str> {
    let descriptor = TenantRecoveryBundleV2::from_bytes(&read_bounded(path, BUNDLE_LEN, false)?)?;
    if descriptor.fingerprint() != expected {
        return Err("descriptor does not match the expected fingerprint");
    }
    Ok(descriptor)
}

fn save_new_envelope(path: &Path, envelope: &SignedOwnerEnvelope) -> Result<(), &'static str> {
    crate::owner_file_access::publish_new_private(path, &envelope.to_bytes())
}

pub(super) fn load_pinned_envelope(
    path: &Path,
    expected_hash: &[u8; 32],
) -> Result<SignedOwnerEnvelope, &'static str> {
    let bytes = read_bounded(path, FILE_LEN, true)?;
    // Compare the exact bytes that will be parsed, not a second file read.
    verify_record_hash(&bytes, expected_hash)?;
    SignedOwnerEnvelope::from_bytes(&bytes)
}

// Structural parsing without a trust anchor is only used by negative tests.
#[cfg(test)]
fn load_envelope(path: &Path) -> Result<SignedOwnerEnvelope, &'static str> {
    SignedOwnerEnvelope::from_bytes(&read_bounded(path, FILE_LEN, true)?)
}

fn create_envelope(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    context: KeyContext,
) -> Result<SignedOwnerEnvelope, &'static str> {
    let authority =
        descriptor.derive_workload_authority(phrase, passphrase, context.workload_id, 1)?;
    descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        let key = WorkloadKeyMaterial::generate(context.workload_id)?;
        let envelope = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            context.profile,
            context.manifest_hash,
        )?;
        let opened = envelope.open(
            owner,
            context.workload_id,
            1,
            context.profile,
            context.manifest_hash,
        )?;
        if opened.as_bytes() != key.as_bytes() {
            return Err("workload key envelope self-check failed");
        }
        Ok(SignedOwnerEnvelope::sign(envelope, &authority))
    })?
}

fn verify_envelope(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    envelope: &SignedOwnerEnvelope,
    context: KeyContext,
    epoch: u64,
) -> Result<(), &'static str> {
    let authority_epoch = checked_authority_epoch(epoch)?;
    let authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        authority_epoch,
    )?;
    // Authenticate before invoking HPKE decapsulation.
    let envelope = envelope.verify(&authority)?;
    descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        // Do not return or display decrypted key material.
        envelope
            .open(
                owner,
                context.workload_id,
                epoch,
                context.profile,
                context.manifest_hash,
            )
            .map(drop)
    })?
}

fn checked_authority_epoch(epoch: u64) -> Result<u32, &'static str> {
    if !(1..(1u64 << 31)).contains(&epoch) {
        return Err("signed key epoch must be an integer from 1 through 2147483647");
    }
    Ok(epoch as u32)
}

fn option(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<String, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new(name)) {
        return Err(USAGE);
    }
    args.next()
        .and_then(|value| value.into_string().ok())
        .ok_or(USAGE)
}

fn hex_field<const N: usize>(value: &str) -> Result<[u8; N], &'static str> {
    let mut result = [0; N];
    hex::decode_to_slice(value, &mut result).map_err(|_| "invalid hex field or length")?;
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Create,
    Verify,
    Register,
    VerifyRegistered,
    SealPayload,
    OpenPayload,
    PrepareRotation,
    VerifyPreparedRotation,
    StageRotationData,
    SignRotationInventory,
    VerifyRotationInventory,
    SelectRotation,
    VerifyRotationDecision,
    RequestReplicaReadiness,
    ReplicaReadinessStatus,
    ReplicaReadinessJson,
    CollectReplicaReadiness,
    VerifyReadinessAggregate,
}

pub(super) fn run(args: impl Iterator<Item = OsString>, create: bool) -> Result<(), &'static str> {
    run_mode(args, if create { Mode::Create } else { Mode::Verify })
}

pub(super) fn run_registered(
    args: impl Iterator<Item = OsString>,
    register: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if register {
            Mode::Register
        } else {
            Mode::VerifyRegistered
        },
    )
}

const PAYLOAD_USAGE: &str = "seal-owner-payload or open-owner-payload <verify-registered-key arguments> --record-id <64 hex> [--expect-record-hash <64 hex> (required for open only)] --source <private-file> --output <new-private-file>";

struct PayloadArgs {
    record_id: [u8; 32],
    expected_record_hash: Option<[u8; 32]>,
    source: OsString,
    output: OsString,
}

pub(super) fn run_payload(
    args: impl Iterator<Item = OsString>,
    seal: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if seal {
            Mode::SealPayload
        } else {
            Mode::OpenPayload
        },
    )
}

pub(super) fn run_rotation(
    args: impl Iterator<Item = OsString>,
    prepare: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if prepare {
            Mode::PrepareRotation
        } else {
            Mode::VerifyPreparedRotation
        },
    )
}

fn prepare_rotation(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    current: &KeyCheckpoint,
    current_envelope: &SignedOwnerEnvelope,
    context: KeyContext,
) -> Result<PreparedRotation, &'static str> {
    let epoch = u64::from(current.epoch());
    let next_epoch = checked_authority_epoch(epoch + 1)?;
    let old_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        current.epoch(),
    )?;
    let next_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        next_epoch,
    )?;
    verify_record_hash(&current_envelope.to_bytes(), current.envelope_hash())?;
    let old_envelope = current_envelope.verify(&old_authority)?;
    let next = descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        let mut key = old_envelope.open(
            owner,
            context.workload_id,
            epoch,
            context.profile,
            context.manifest_hash,
        )?;
        let old_key = key.rotate()?;
        if old_key.as_bytes() == key.as_bytes() {
            return Err("rotation generated the same DEK");
        }
        let wrapped = OwnerWrappedWorkloadKey::seal(
            &key,
            &owner.public_key_bytes(),
            context.profile,
            context.manifest_hash,
        )?;
        let opened = wrapped.open(
            owner,
            context.workload_id,
            u64::from(next_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        if opened.as_bytes() != key.as_bytes() {
            return Err("prepared key envelope self-check failed");
        }
        Ok(SignedOwnerEnvelope::sign(wrapped, &next_authority))
    })??;
    PreparedRotation::create(current, &next, &old_authority)
}

fn verify_prepared_rotation(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    current: &KeyCheckpoint,
    current_envelope: &SignedOwnerEnvelope,
    package: &PreparedRotation,
    context: KeyContext,
) -> Result<(), &'static str> {
    let epoch = u64::from(current.epoch());
    let next_epoch = checked_authority_epoch(epoch + 1)?;
    let old_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        current.epoch(),
    )?;
    let next_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        next_epoch,
    )?;
    verify_record_hash(&current_envelope.to_bytes(), current.envelope_hash())?;
    let old = current_envelope.verify(&old_authority)?;
    let next = package.verify(current, &old_authority)?;
    let next = next.verify(&next_authority)?;
    descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        let old_key = old.open(
            owner,
            context.workload_id,
            epoch,
            context.profile,
            context.manifest_hash,
        )?;
        let next_key = next.open(
            owner,
            context.workload_id,
            u64::from(next_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        if old_key.as_bytes() == next_key.as_bytes() {
            return Err("prepared rotation reuses the current DEK");
        }
        Ok(())
    })?
}

pub(super) fn run_stage_data(args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    run_mode(args, Mode::StageRotationData)
}

struct StageArgs {
    kind: crate::owner_data::DataKind,
    sequence: u64,
    record_id: [u8; 32],
    source_hash: [u8; 32],
    package_hash: [u8; 32],
    source: OsString,
    output: OsString,
}

fn path_option(
    args: &mut impl Iterator<Item = OsString>,
    name: &str,
) -> Result<OsString, &'static str> {
    if args.next().as_deref() != Some(std::ffi::OsStr::new(name)) {
        return Err(USAGE);
    }
    args.next().ok_or(USAGE)
}

fn stage_rotation_data(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    checkpoint: &KeyCheckpoint,
    current: &SignedOwnerEnvelope,
    package: &PreparedRotation,
    context: KeyContext,
    args: StageArgs,
) -> Result<(), &'static str> {
    use crate::owner_data::{DataContext, MAX_RECORD};
    if blake3::hash(package.as_bytes()).as_bytes() != &args.package_hash {
        return Err("prepared rotation does not match trusted package hash");
    }
    let old_epoch = checkpoint.epoch();
    let next_epoch = checked_authority_epoch(u64::from(old_epoch) + 1)?;
    let old_authority =
        descriptor.derive_workload_authority(phrase, passphrase, context.workload_id, old_epoch)?;
    let next_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        next_epoch,
    )?;
    verify_record_hash(&current.to_bytes(), checkpoint.envelope_hash())?;
    let old = current.verify(&old_authority)?;
    let next_signed = package.verify(checkpoint, &old_authority)?;
    let next_hash = record_hash(&next_signed.to_bytes())?;
    let next = next_signed.verify(&next_authority)?;
    let mut source = Vec::new();
    crate::owner_file_access::open_regular(Path::new(&args.source), true)?
        .take((MAX_RECORD + 1) as u64)
        .read_to_end(&mut source)
        .map_err(|_| "cannot read source owner data")?;
    let data_context = DataContext {
        workload_id: context.workload_id,
        epoch: u64::from(old_epoch),
        profile: context.profile,
        manifest_hash: context.manifest_hash,
        kind: args.kind,
        sequence: args.sequence,
        record_id: args.record_id,
        envelope_hash: *checkpoint.envelope_hash(),
    };
    let output = descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        let old_key = old.open(
            owner,
            context.workload_id,
            u64::from(old_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        let next_key = next.open(
            owner,
            context.workload_id,
            u64::from(next_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        crate::owner_data::stage(
            &old_key,
            &next_key,
            data_context,
            next_hash,
            &args.source_hash,
            &source,
        )
    })??;
    crate::owner_file_access::publish_new_private(Path::new(&args.output), &output)?;
    println!("Owner data record staged; no activation occurred.");
    println!(
        "Staged record BLAKE3 hash: {}",
        blake3::hash(&output).to_hex()
    );
    Ok(())
}

pub(super) fn run_inventory(
    args: impl Iterator<Item = OsString>,
    sign: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if sign {
            Mode::SignRotationInventory
        } else {
            Mode::VerifyRotationInventory
        },
    )
}

pub(super) fn run_decision(
    args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if create {
            Mode::SelectRotation
        } else {
            Mode::VerifyRotationDecision
        },
    )
}

pub(super) fn run_readiness_request(
    args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    run_mode(args, Mode::RequestReplicaReadiness)
}

pub(super) fn run_readiness_aggregate(
    args: impl Iterator<Item = OsString>,
    create: bool,
) -> Result<(), &'static str> {
    run_mode(
        args,
        if create {
            Mode::CollectReplicaReadiness
        } else {
            Mode::VerifyReadinessAggregate
        },
    )
}

pub(super) fn run_readiness_status(
    args: impl Iterator<Item = OsString>,
) -> Result<(), &'static str> {
    run_mode(args, Mode::ReplicaReadinessStatus)
}

pub(super) fn readiness_json(
    args: impl Iterator<Item = OsString>,
) -> Result<crate::owner_readiness_quorum::Summary, &'static str> {
    execute_mode(args, Mode::ReplicaReadinessJson)?.ok_or("missing readiness result")
}

struct AggregateArgs {
    roster: OsString,
    membership: [u8; 32],
    requests: OsString,
    requests_hash: [u8; 32],
    directory: OsString,
    action: crate::owner_readiness_quorum::Action,
}

struct ReadinessArgs {
    roster: OsString,
    replica: [u8; 32],
    membership: [u8; 32],
    writer_epoch: u64,
    output: OsString,
}

struct DecisionArgs {
    registry: OsString,
    freshness: OsString,
    report_hash: [u8; 32],
    create: bool,
    readiness: Option<ReadinessArgs>,
    aggregate: Option<AggregateArgs>,
}

struct InventoryArgs {
    package_hash: [u8; 32],
    source_hash: [u8; 32],
    inventory: OsString,
    source_dir: OsString,
    staged_dir: OsString,
    report: OsString,
}

fn rotation_inventory(
    descriptor: &TenantRecoveryBundleV2,
    phrase: &RecoveryPhrase,
    passphrase: &RecoveryPassphrase,
    checkpoint: &KeyCheckpoint,
    current: &SignedOwnerEnvelope,
    package: &PreparedRotation,
    context: KeyContext,
    args: InventoryArgs,
    sign: bool,
    decision: Option<DecisionArgs>,
) -> Result<Option<crate::owner_readiness_quorum::Summary>, &'static str> {
    use crate::owner_rotation_inventory as inventory;
    if blake3::hash(package.as_bytes()).as_bytes() != &args.package_hash {
        return Err("prepared rotation does not match trusted package hash");
    }
    let old_epoch = checkpoint.epoch();
    let next_epoch = checked_authority_epoch(u64::from(old_epoch) + 1)?;
    let old_authority =
        descriptor.derive_workload_authority(phrase, passphrase, context.workload_id, old_epoch)?;
    let next_authority = descriptor.derive_workload_authority(
        phrase,
        passphrase,
        context.workload_id,
        next_epoch,
    )?;
    verify_record_hash(&current.to_bytes(), checkpoint.envelope_hash())?;
    let old = current.verify(&old_authority)?;
    let next_signed = package.verify(checkpoint, &old_authority)?;
    let next_hash = record_hash(&next_signed.to_bytes())?;
    let next = next_signed.verify(&next_authority)?;
    let source_inventory =
        inventory::read_limited(Path::new(&args.inventory), inventory::MAX_INVENTORY)?;
    let base = crate::owner_data::DataContext {
        workload_id: context.workload_id,
        epoch: u64::from(old_epoch),
        profile: context.profile,
        manifest_hash: context.manifest_hash,
        kind: crate::owner_data::DataKind::Payload,
        sequence: 0,
        record_id: [0; 32],
        envelope_hash: *checkpoint.envelope_hash(),
    };
    let pins = inventory::InventoryPins {
        checkpoint: checkpoint.hash(),
        package: args.package_hash,
        source_inventory: args.source_hash,
        next_envelope: next_hash,
    };
    let report = descriptor.with_owner_encryption_key(phrase, passphrase, |owner| {
        let old_key = old.open(
            owner,
            context.workload_id,
            u64::from(old_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        let next_key = next.open(
            owner,
            context.workload_id,
            u64::from(next_epoch),
            context.profile,
            context.manifest_hash,
        )?;
        inventory::collect(
            &old_key,
            &next_key,
            base,
            &pins,
            &source_inventory,
            Path::new(&args.source_dir),
            Path::new(&args.staged_dir),
        )
    })??;
    if sign {
        let signed = inventory::sign(report, &old_authority);
        crate::owner_file_access::publish_new_private(Path::new(&args.report), &signed)?;
        println!("Rotation inventory signed. No activation occurred.");
        println!(
            "DHRI v1 report BLAKE3 hash: {}",
            blake3::hash(&signed).to_hex()
        );
    } else {
        let signed = inventory::read_limited(Path::new(&args.report), inventory::MAX_REPORT)?;
        inventory::verify(&signed, &report, &old_authority)?;
        if let Some(decision) = decision {
            if blake3::hash(&signed).as_bytes() != &decision.report_hash {
                return Err("rotation inventory report does not match independently trusted hash");
            }
            let successor = checkpoint.successor(next_hash)?;
            let bytes = crate::owner_rotation_decision::select(
                checkpoint,
                &successor,
                &args.package_hash,
                &args.source_hash,
                &decision.report_hash,
                &old_authority,
                &next_authority,
            )?;
            // Recheck freshness immediately before persisting the selection.
            KeyCheckpoint::require_current(
                Path::new(&decision.freshness),
                descriptor.fingerprint(),
                context.workload_id,
                checkpoint.epoch(),
                &checkpoint.hash(),
            )?;
            crate::owner_rotation_decision::persist(
                Path::new(&decision.registry),
                checkpoint,
                &bytes,
                &old_authority,
                &next_authority,
                decision.create,
            )?;
            if !matches!(
                decision.aggregate.as_ref().map(|a| &a.action),
                Some(crate::owner_readiness_quorum::Action::Json)
            ) {
                println!("Owner-local rotation decision {}. No activation or replica commitment occurred.",
                    if decision.create { "selected" } else { "verified" });
                println!(
                    "DHRD v1 decision BLAKE3 hash: {}",
                    blake3::hash(&bytes).to_hex()
                );
            }
            if let Some(request) = decision.readiness {
                let roster = crate::owner_readiness_quorum::Roster::load(
                    Path::new(&request.roster),
                    &request.membership,
                )?;
                roster.check_member(
                    context.workload_id.as_bytes(),
                    request.writer_epoch,
                    &request.replica,
                )?;
                let request_bytes = crate::replica_readiness::Request::from_verified_report(
                    &report,
                    *blake3::hash(&bytes).as_bytes(),
                    request.membership,
                    request.writer_epoch,
                    request.replica,
                )?;
                crate::owner_file_access::publish_new_private(
                    Path::new(&request.output),
                    request_bytes.bytes(),
                )?;
                crate::replica_readiness::Request::load(
                    Path::new(&request.output),
                    &request_bytes.hash(),
                )?;
                println!(
                    "DHRQ v1 request BLAKE3 hash: {}",
                    hex::encode(request_bytes.hash())
                );
                println!("Transfer request and independently trusted hash to the intended replica. No key release.");
            }
            if let Some(aggregate) = decision.aggregate {
                return crate::owner_readiness_quorum::run(
                    Path::new(&aggregate.roster),
                    &aggregate.membership,
                    Path::new(&aggregate.requests),
                    &aggregate.requests_hash,
                    Path::new(&aggregate.directory),
                    &report,
                    blake3::hash(&bytes).as_bytes(),
                    aggregate.action,
                );
            }
        } else {
            println!(
                "Rotation inventory verified against pinned source list. No activation occurred."
            );
        }
    }
    Ok(None)
}

fn run_mode(args: impl Iterator<Item = OsString>, mode: Mode) -> Result<(), &'static str> {
    execute_mode(args, mode).map(|_| ())
}

fn execute_mode(
    mut args: impl Iterator<Item = OsString>,
    mode: Mode,
) -> Result<Option<crate::owner_readiness_quorum::Summary>, &'static str> {
    let create = mode == Mode::Create;
    let payload_mode = matches!(mode, Mode::SealPayload | Mode::OpenPayload);
    let decision_mode = matches!(
        mode,
        Mode::SelectRotation
            | Mode::VerifyRotationDecision
            | Mode::RequestReplicaReadiness
            | Mode::ReplicaReadinessStatus
            | Mode::ReplicaReadinessJson
            | Mode::CollectReplicaReadiness
            | Mode::VerifyReadinessAggregate
    );
    let inventory_mode = decision_mode
        || matches!(
            mode,
            Mode::SignRotationInventory | Mode::VerifyRotationInventory
        );
    let rotation = inventory_mode
        || matches!(
            mode,
            Mode::PrepareRotation | Mode::VerifyPreparedRotation | Mode::StageRotationData
        );
    let descriptor_path = args.next().ok_or(USAGE)?;
    let envelope_path = args.next().ok_or(USAGE)?;
    let fingerprint = hex_field::<16>(&option(&mut args, "--expect-fingerprint")?)?;
    let workload_id =
        WorkloadId::from_bytes(hex_field::<32>(&option(&mut args, "--workload-id")?)?);
    let profile = match option(&mut args, "--profile")?.as_str() {
        "standard" => PrivacyProfile::Standard,
        "preferred" => PrivacyProfile::Preferred,
        "confidential" => PrivacyProfile::Confidential,
        _ => return Err("invalid workload privacy profile"),
    };
    let manifest_hash = hex_field::<32>(&option(&mut args, "--manifest-hash")?)?;
    let epoch = if create {
        1
    } else {
        option(&mut args, "--epoch")?
            .parse::<u64>()
            .ok()
            .filter(|epoch| *epoch > 0)
            .ok_or("key epoch must be a positive integer")?
    };
    checked_authority_epoch(epoch)?;
    if mode == Mode::Register && epoch != 1 {
        return Err("only initial key registration is enabled; rotation is not committed");
    }
    let expected_hash = if create {
        None
    } else {
        let flag = if mode == Mode::VerifyRegistered || rotation || payload_mode {
            "--expect-checkpoint-hash"
        } else {
            "--expect-envelope-hash"
        };
        Some(hex_field::<32>(&option(&mut args, flag)?)?)
    };
    let registry_path =
        if matches!(mode, Mode::Register | Mode::VerifyRegistered) || rotation || payload_mode {
            if args.next().as_deref() != Some(std::ffi::OsStr::new("--registry")) {
                return Err(USAGE);
            }
            Some(args.next().ok_or(USAGE)?)
        } else {
            None
        };
    let freshness_path = if registry_path.is_some() {
        Some(path_option(&mut args, "--freshness")?)
    } else {
        None
    };
    let payload_args = if payload_mode {
        let record_id =
            hex_field::<32>(&option(&mut args, "--record-id").map_err(|_| PAYLOAD_USAGE)?)?;
        if record_id == [0; 32] {
            return Err("payload record ID must be nonzero");
        }
        let expected_record_hash = if mode == Mode::OpenPayload {
            Some(hex_field::<32>(
                &option(&mut args, "--expect-record-hash").map_err(|_| PAYLOAD_USAGE)?,
            )?)
        } else {
            None
        };
        Some(PayloadArgs {
            record_id,
            expected_record_hash,
            source: path_option(&mut args, "--source").map_err(|_| PAYLOAD_USAGE)?,
            output: path_option(&mut args, "--output").map_err(|_| PAYLOAD_USAGE)?,
        })
    } else {
        None
    };
    let prepared_path = if rotation {
        checked_authority_epoch(epoch + 1)?;
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--prepared")) {
            return Err(USAGE);
        }
        Some(args.next().ok_or(USAGE)?)
    } else {
        None
    };
    let stage_args = if mode == Mode::StageRotationData {
        let kind = match option(&mut args, "--data-kind")?.as_str() {
            "payload" => crate::owner_data::DataKind::Payload,
            "state" => crate::owner_data::DataKind::State,
            _ => return Err("invalid data kind"),
        };
        let sequence = option(&mut args, "--sequence")?
            .parse::<u64>()
            .map_err(|_| "invalid data sequence")?;
        Some(StageArgs {
            kind,
            sequence,
            record_id: hex_field::<32>(&option(&mut args, "--record-id")?)?,
            source_hash: hex_field::<32>(&option(&mut args, "--expect-source-hash")?)?,
            package_hash: hex_field::<32>(&option(&mut args, "--expect-prepared-hash")?)?,
            source: path_option(&mut args, "--source")?,
            output: path_option(&mut args, "--output")?,
        })
    } else {
        None
    };
    let inventory_args = if inventory_mode {
        Some(InventoryArgs {
            package_hash: hex_field::<32>(&option(&mut args, "--expect-prepared-hash")?)?,
            source_hash: hex_field::<32>(&option(&mut args, "--expect-inventory-hash")?)?,
            inventory: path_option(&mut args, "--inventory")?,
            source_dir: path_option(&mut args, "--source-dir")?,
            staged_dir: path_option(&mut args, "--staged-dir")?,
            report: path_option(&mut args, "--report")?,
        })
    } else {
        None
    };
    let decision_args = if decision_mode {
        Some(DecisionArgs {
            registry: registry_path.clone().ok_or(USAGE)?,
            freshness: freshness_path.clone().ok_or(USAGE)?,
            report_hash: hex_field::<32>(&option(&mut args, "--expect-report-hash")?)?,
            create: mode == Mode::SelectRotation,
            readiness: if mode == Mode::RequestReplicaReadiness {
                Some(ReadinessArgs {
                    replica: hex_field::<32>(&option(&mut args, "--replica-key")?)?,
                    roster: path_option(&mut args, "--membership")?,
                    membership: hex_field::<32>(&option(&mut args, "--expect-membership-hash")?)?,
                    writer_epoch: option(&mut args, "--writer-epoch")?
                        .parse::<u64>()
                        .map_err(|_| "invalid writer epoch")?,
                    output: path_option(&mut args, "--request")?,
                })
            } else {
                None
            },
            aggregate: if matches!(
                mode,
                Mode::ReplicaReadinessStatus
                    | Mode::ReplicaReadinessJson
                    | Mode::CollectReplicaReadiness
                    | Mode::VerifyReadinessAggregate
            ) {
                Some(AggregateArgs {
                    roster: path_option(&mut args, "--membership")?,
                    membership: hex_field::<32>(&option(&mut args, "--expect-membership-hash")?)?,
                    requests: path_option(&mut args, "--outstanding")?,
                    requests_hash: hex_field::<32>(&option(
                        &mut args,
                        "--expect-outstanding-hash",
                    )?)?,
                    directory: path_option(&mut args, "--receipt-dir")?,
                    action: {
                        use crate::owner_readiness_quorum::Action;
                        match mode {
                            Mode::ReplicaReadinessStatus => Action::Status,
                            Mode::ReplicaReadinessJson => Action::Json,
                            Mode::CollectReplicaReadiness => {
                                Action::Collect(path_option(&mut args, "--aggregate")?.into())
                            }
                            Mode::VerifyReadinessAggregate => {
                                Action::Verify(path_option(&mut args, "--aggregate")?.into())
                            }
                            _ => return Err(USAGE),
                        }
                    },
                })
            } else {
                None
            },
        })
    } else {
        None
    };
    if args.next().is_some() {
        return Err(USAGE);
    }
    if let (Some(registry), Some(freshness)) = (&registry_path, &freshness_path) {
        let registry = Path::new(registry);
        let freshness = Path::new(freshness);
        crate::owner_file_access::check_private_parent(&registry.join("registry-probe"))?;
        crate::owner_file_access::check_private_parent(&freshness.join("freshness-probe"))?;
        let registry =
            std::fs::canonicalize(registry).map_err(|_| "cannot resolve registry directory")?;
        let freshness =
            std::fs::canonicalize(freshness).map_err(|_| "cannot resolve freshness directory")?;
        if registry == freshness
            || registry.starts_with(&freshness)
            || freshness.starts_with(&registry)
        {
            return Err("freshness journal must be in a separate nonnested private directory");
        }
    }
    let context = KeyContext {
        workload_id,
        profile,
        manifest_hash,
    };
    let descriptor = load_descriptor(Path::new(&descriptor_path), &fingerprint)?;
    let path = Path::new(&envelope_path);
    let _parent = crate::owner_file_access::check_private_parent(path)?;
    if rotation {
        let checkpoint = KeyCheckpoint::load_pinned(
            Path::new(registry_path.as_ref().ok_or(USAGE)?),
            &fingerprint,
            workload_id,
            checked_authority_epoch(epoch)?,
            &expected_hash.ok_or(USAGE)?,
        )?;
        KeyCheckpoint::require_current(
            Path::new(freshness_path.as_ref().ok_or(USAGE)?),
            &fingerprint,
            workload_id,
            checked_authority_epoch(epoch)?,
            &checkpoint.hash(),
        )?;
        let current = load_pinned_envelope(path, checkpoint.envelope_hash())?;
        let prepared = Path::new(prepared_path.as_ref().ok_or(USAGE)?);
        let _prepared_parent = crate::owner_file_access::check_private_parent(prepared)?;
        let (phrase, passphrase) = super::recovery_input()?;
        if mode == Mode::PrepareRotation {
            let package = prepare_rotation(
                &descriptor,
                &phrase,
                &passphrase,
                &checkpoint,
                &current,
                context,
            )?;
            verify_prepared_rotation(
                &descriptor,
                &phrase,
                &passphrase,
                &checkpoint,
                &current,
                &package,
                context,
            )?;
            drop(phrase);
            drop(passphrase);
            crate::owner_file_access::publish_new_private(prepared, package.as_bytes())?;
            println!("Rotation package prepared. Current key remains active; no execution key was released.");
            println!(
                "DHRT v1 package BLAKE3 hash: {}",
                blake3::hash(package.as_bytes()).to_hex()
            );
        } else {
            let package = PreparedRotation::from_bytes(read_bounded(prepared, PACKAGE_LEN, true)?)?;
            if let Some(inventory) = inventory_args {
                return rotation_inventory(
                    &descriptor,
                    &phrase,
                    &passphrase,
                    &checkpoint,
                    &current,
                    &package,
                    context,
                    inventory,
                    mode == Mode::SignRotationInventory,
                    decision_args,
                );
            }
            if let Some(stage) = stage_args {
                return stage_rotation_data(
                    &descriptor,
                    &phrase,
                    &passphrase,
                    &checkpoint,
                    &current,
                    &package,
                    context,
                    stage,
                )
                .map(|_| None);
            }
            verify_prepared_rotation(
                &descriptor,
                &phrase,
                &passphrase,
                &checkpoint,
                &current,
                &package,
                context,
            )?;
            println!(
                "Prepared rotation verified. No activation or execution key release occurred."
            );
        }
        return Ok(None);
    }
    if create {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Err("workload key envelope destination already exists"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("cannot inspect envelope destination"),
        }
        let (phrase, passphrase) = super::recovery_input()?;
        let envelope = create_envelope(&descriptor, &phrase, &passphrase, context)?;
        drop(phrase);
        drop(passphrase);
        let hash = record_hash(&envelope.to_bytes())?;
        save_new_envelope(path, &envelope)?;
        println!("Workload key envelope created (epoch 1). No execution key was released.");
        println!("DHWS v1 envelope BLAKE3 hash: {}", hex::encode(hash));
        println!("Keep the workload context, epoch and hash in an independently trusted record.");
    } else {
        let expected_hash = expected_hash.ok_or("verification requires a trusted hash")?;
        let envelope_hash = if mode == Mode::VerifyRegistered || payload_mode {
            let registry = Path::new(registry_path.as_ref().ok_or(USAGE)?);
            let checkpoint = KeyCheckpoint::load_pinned(
                registry,
                &fingerprint,
                workload_id,
                checked_authority_epoch(epoch)?,
                &expected_hash,
            )?;
            KeyCheckpoint::require_current(
                Path::new(freshness_path.as_ref().ok_or(USAGE)?),
                &fingerprint,
                workload_id,
                checked_authority_epoch(epoch)?,
                &checkpoint.hash(),
            )?;
            *checkpoint.envelope_hash()
        } else {
            expected_hash
        };
        let envelope = load_pinned_envelope(path, &envelope_hash)?;
        let (phrase, passphrase) = super::recovery_input()?;
        if let Some(payload) = payload_args {
            let authority = descriptor.derive_workload_authority(
                &phrase,
                &passphrase,
                workload_id,
                checked_authority_epoch(epoch)?,
            )?;
            let envelope = envelope.verify(&authority)?;
            let data_context = crate::owner_data::DataContext {
                workload_id,
                epoch,
                profile,
                manifest_hash,
                kind: crate::owner_data::DataKind::Payload,
                sequence: 0,
                record_id: payload.record_id,
                envelope_hash,
            };
            let hash = descriptor.with_owner_encryption_key(&phrase, &passphrase, |owner| {
                let key = envelope.open(owner, workload_id, epoch, profile, manifest_hash)?;
                crate::owner_data::transform_payload_file(
                    &key,
                    data_context,
                    Path::new(&payload.source),
                    Path::new(&payload.output),
                    payload.expected_record_hash.as_ref(),
                )
            })??;
            drop(phrase);
            drop(passphrase);
            if mode == Mode::SealPayload {
                println!("Owner payload encrypted locally. No deployment or key release.");
                println!("DHDR v1 record BLAKE3 hash: {}", hex::encode(hash));
                println!(
                    "Keep the exact record hash and context in an independently trusted record."
                );
            } else {
                println!("Pinned owner payload decrypted to a new private file. No deployment.");
            }
            return Ok(None);
        }
        verify_envelope(&descriptor, &phrase, &passphrase, &envelope, context, epoch)?;
        drop(phrase);
        drop(passphrase);
        if mode == Mode::Register {
            let registry = Path::new(registry_path.as_ref().ok_or(USAGE)?);
            let checkpoint = KeyCheckpoint::initial(fingerprint, workload_id, envelope_hash)?;
            checkpoint.ensure_initial(registry)?;
            checkpoint.enroll_freshness(Path::new(freshness_path.as_ref().ok_or(USAGE)?))?;
            println!("Initial owner key checkpoint registered in registry and freshness journal. No execution key was released.");
            println!(
                "DHKR v1 checkpoint BLAKE3 hash: {}",
                hex::encode(checkpoint.hash())
            );
            println!(
                "Keep this current checkpoint hash and epoch in an independent trusted record."
            );
        } else {
            if mode == Mode::Verify {
                println!("Pinned historical envelope verified; current freshness was NOT checked. No execution key was released.");
            } else {
                println!("Current registered workload key envelope verified against independent pin and local freshness journal. No execution key was released.");
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_status_accepts_no_output_and_keeps_freshness_checks() {
        let dir = crate::owner_file_access::private_test_dir();
        let fingerprint = "11".repeat(16);
        let pin = "22".repeat(32);
        let args = [
            "descriptor",
            "envelope",
            "--expect-fingerprint",
            &fingerprint,
            "--workload-id",
            &pin,
            "--profile",
            "standard",
            "--manifest-hash",
            &pin,
            "--epoch",
            "1",
            "--expect-checkpoint-hash",
            &pin,
        ];
        let mut args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
        // Deliberately alias the two private roots. Valid syntax must reach
        // this check, before opening the descriptor or prompting the owner.
        for flag in ["--registry", "--freshness"] {
            args.push(flag.into());
            args.push(dir.path().into());
        }
        args.extend(
            [
                "--prepared",
                "package",
                "--expect-prepared-hash",
                &pin,
                "--expect-inventory-hash",
                &pin,
                "--inventory",
                "list",
                "--source-dir",
                "source",
                "--staged-dir",
                "staged",
                "--report",
                "report",
                "--expect-report-hash",
                &pin,
                "--membership",
                "roster",
                "--expect-membership-hash",
                &pin,
                "--outstanding",
                "requests",
                "--expect-outstanding-hash",
                &pin,
                "--receipt-dir",
                "receipts",
            ]
            .into_iter()
            .map(OsString::from),
        );
        let separate = "freshness journal must be in a separate nonnested private directory";
        assert_eq!(
            run_readiness_status(args.clone().into_iter()),
            Err(separate)
        );
        assert_eq!(readiness_json(args.clone().into_iter()), Err(separate));
        for create in [true, false] {
            assert_eq!(
                run_readiness_aggregate(args.clone().into_iter(), create),
                Err(USAGE)
            );
        }
        args.extend(["--aggregate".into(), "output.dhrg".into()]);
        assert_eq!(run_readiness_status(args.clone().into_iter()), Err(USAGE));
        assert_eq!(readiness_json(args.clone().into_iter()), Err(USAGE));
        for create in [true, false] {
            assert_eq!(
                run_readiness_aggregate(args.clone().into_iter(), create),
                Err(separate)
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    fn context() -> KeyContext {
        KeyContext {
            workload_id: crate::tenant_identity::WorkloadIdentity::generate()
                .unwrap()
                .workload_id(),
            profile: PrivacyProfile::Confidential,
            manifest_hash: [0x93; 32],
        }
    }

    fn identity() -> (TenantRecoveryBundleV2, RecoveryPhrase, RecoveryPassphrase) {
        let phrase = RecoveryPhrase::generate().unwrap();
        let passphrase = RecoveryPassphrase::empty();
        let descriptor = TenantRecoveryBundleV2::create(&phrase, &passphrase, 0).unwrap();
        (descriptor, phrase, passphrase)
    }

    #[test]
    fn prepared_rotation_preserves_current_checkpoint_and_envelope() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("current.dhwe");
        let prepared = dir.path().join("next.dhrt");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let current = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let checkpoint = KeyCheckpoint::initial(
            *descriptor.fingerprint(),
            context.workload_id,
            record_hash(&current.to_bytes()).unwrap(),
        )
        .unwrap();
        save_new_envelope(&path, &current).unwrap();
        checkpoint.publish_initial(dir.path()).unwrap();
        let package = prepare_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &checkpoint,
            &current,
            context,
        )
        .unwrap();
        verify_prepared_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &checkpoint,
            &current,
            &package,
            context,
        )
        .unwrap();
        crate::owner_file_access::publish_new_private(&prepared, package.as_bytes()).unwrap();
        let loaded =
            PreparedRotation::from_bytes(read_bounded(&prepared, PACKAGE_LEN, true).unwrap())
                .unwrap();
        verify_prepared_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &checkpoint,
            &current,
            &loaded,
            context,
        )
        .unwrap();
        assert!(
            crate::owner_file_access::publish_new_private(&prepared, package.as_bytes()).is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), current.to_bytes());
        assert!(KeyCheckpoint::load_pinned(
            dir.path(),
            descriptor.fingerprint(),
            context.workload_id,
            1,
            &checkpoint.hash()
        )
        .is_ok());
        assert_eq!(dir.path().read_dir().unwrap().count(), 3);
    }

    #[test]
    fn prepared_rotation_rejects_tampering_and_wrong_checkpoint() {
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let current = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let checkpoint = KeyCheckpoint::initial(
            *descriptor.fingerprint(),
            context.workload_id,
            record_hash(&current.to_bytes()).unwrap(),
        )
        .unwrap();
        let package = prepare_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &checkpoint,
            &current,
            context,
        )
        .unwrap();
        let other = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let other_checkpoint = KeyCheckpoint::initial(
            *descriptor.fingerprint(),
            context.workload_id,
            record_hash(&other.to_bytes()).unwrap(),
        )
        .unwrap();
        assert!(verify_prepared_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &other_checkpoint,
            &other,
            &package,
            context
        )
        .is_err());
        for offset in [6, 100, PACKAGE_LEN - 65, PACKAGE_LEN - 1] {
            let mut bytes = package.as_bytes().to_vec();
            bytes[offset] ^= 1;
            let changed = PreparedRotation::from_bytes(bytes).unwrap();
            assert!(verify_prepared_rotation(
                &descriptor,
                &phrase,
                &passphrase,
                &checkpoint,
                &current,
                &changed,
                context
            )
            .is_err());
        }
        assert!(
            PreparedRotation::from_bytes(package.as_bytes()[..PACKAGE_LEN - 1].to_vec()).is_err()
        );
        let wrong = KeyContext {
            manifest_hash: [0; 32],
            ..context
        };
        assert!(verify_prepared_rotation(
            &descriptor,
            &phrase,
            &passphrase,
            &checkpoint,
            &current,
            &package,
            wrong
        )
        .is_err());
    }

    #[test]
    fn persists_and_recovers_envelope_without_overwriting() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("workload.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let envelope = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        save_new_envelope(&path, &envelope).unwrap();
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(saved, envelope.to_bytes());
        let reopened = load_envelope(&path).unwrap();
        verify_envelope(&descriptor, &phrase, &passphrase, &reopened, context, 1).unwrap();
        let other = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        assert!(save_new_envelope(&path, &other).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn trusted_pin_rejects_another_valid_record_at_same_epoch_and_modified_bytes() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("workload.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let first = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let second = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let first_hash = record_hash(&first.to_bytes()).unwrap();
        let second_hash = record_hash(&second.to_bytes()).unwrap();
        assert_ne!(first_hash, second_hash);
        save_new_envelope(&path, &first).unwrap();
        let loaded = load_pinned_envelope(&path, &first_hash).unwrap();
        verify_envelope(&descriptor, &phrase, &passphrase, &loaded, context, 1).unwrap();

        // Both independently created envelopes have valid owner signatures,
        // identical workload context and the same epoch.
        verify_envelope(&descriptor, &phrase, &passphrase, &second, context, 1).unwrap();
        std::fs::write(&path, second.to_bytes()).unwrap();
        assert!(load_pinned_envelope(&path, &first_hash).is_err());
        assert!(load_pinned_envelope(&path, &second_hash).is_ok());

        let mut modified = second.to_bytes();
        modified[FILE_LEN - 1] ^= 1;
        std::fs::write(&path, &modified).unwrap();
        assert!(load_pinned_envelope(&path, &second_hash).is_err());
        // A matching hash is not a substitute for the signature check.
        let loaded = load_pinned_envelope(&path, &record_hash(&modified).unwrap()).unwrap();
        assert!(verify_envelope(&descriptor, &phrase, &passphrase, &loaded, context, 1).is_err());
    }

    #[test]
    fn trusted_epoch_and_hash_reject_old_valid_envelope_after_key_rotation() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("workload.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let first = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let first_authority = descriptor
            .derive_workload_authority(&phrase, &passphrase, context.workload_id, 1)
            .unwrap();
        let next_authority = descriptor
            .derive_workload_authority(&phrase, &passphrase, context.workload_id, 2)
            .unwrap();
        // Exercise the existing in-memory rotation primitive only. This
        // does not change application data, replica state or active keys.
        let next = descriptor
            .with_owner_encryption_key(&phrase, &passphrase, |owner| {
                let mut key = first.verify(&first_authority)?.open(
                    owner,
                    context.workload_id,
                    1,
                    context.profile,
                    context.manifest_hash,
                )?;
                let old = key.rotate()?;
                assert_eq!(old.key_epoch(), 1);
                let wrapped = OwnerWrappedWorkloadKey::seal(
                    &key,
                    &owner.public_key_bytes(),
                    context.profile,
                    context.manifest_hash,
                )?;
                Ok::<_, &'static str>(SignedOwnerEnvelope::sign(wrapped, &next_authority))
            })
            .unwrap()
            .unwrap();
        let latest_hash = record_hash(&next.to_bytes()).unwrap();
        save_new_envelope(&path, &next).unwrap();
        let loaded = load_pinned_envelope(&path, &latest_hash).unwrap();
        verify_envelope(&descriptor, &phrase, &passphrase, &loaded, context, 2).unwrap();

        std::fs::write(&path, first.to_bytes()).unwrap();
        assert!(load_pinned_envelope(&path, &latest_hash).is_err());
        let stale_hash = record_hash(&first.to_bytes()).unwrap();
        let stale = load_pinned_envelope(&path, &stale_hash).unwrap();
        assert!(verify_envelope(&descriptor, &phrase, &passphrase, &stale, context, 2).is_err());
        // Rolling back BOTH trusted epoch and hash defeats this local check.
        // An independent freshness authority is still required.
        assert!(verify_envelope(&descriptor, &phrase, &passphrase, &stale, context, 1).is_ok());
    }

    #[test]
    fn rejects_wrong_recovery_context_and_corruption() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("workload.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let envelope = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let wrong = RecoveryPassphrase::new("wrong passphrase".to_owned());
        assert!(create_envelope(&descriptor, &phrase, &wrong, context).is_err());
        assert!(verify_envelope(&descriptor, &phrase, &wrong, &envelope, context, 1).is_err());
        assert!(verify_envelope(&descriptor, &phrase, &passphrase, &envelope, context, 2).is_err());
        for changed in [
            KeyContext {
                workload_id: WorkloadId::from_bytes([0x19; 32]),
                ..context
            },
            KeyContext {
                profile: PrivacyProfile::Standard,
                ..context
            },
            KeyContext {
                manifest_hash: [0x94; 32],
                ..context
            },
        ] {
            assert!(
                verify_envelope(&descriptor, &phrase, &passphrase, &envelope, changed, 1).is_err()
            );
        }
        let mut bytes = envelope.to_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        save_new_envelope(&path, &envelope).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let corrupted = load_envelope(&path).unwrap();
        assert!(
            verify_envelope(&descriptor, &phrase, &passphrase, &corrupted, context, 1).is_err()
        );
        bytes.push(0);
        std::fs::write(&path, &bytes).unwrap();
        assert!(load_envelope(&path).is_err());
        std::fs::write(&path, &bytes[..FILE_LEN - 1]).unwrap();
        assert!(load_envelope(&path).is_err());
    }

    #[test]
    fn rejects_untrusted_descriptor_fingerprint() {
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("tenant.dhti");
        let (descriptor, _, _) = identity();
        std::fs::write(&path, descriptor.to_bytes()).unwrap();
        assert!(load_descriptor(&path, descriptor.fingerprint()).is_ok());
        let mut wrong = *descriptor.fingerprint();
        wrong[0] ^= 1;
        assert!(load_descriptor(&path, &wrong).is_err());
    }

    #[test]
    fn signed_epoch_is_limited_to_the_approved_derivation_range() {
        assert_eq!(checked_authority_epoch(1), Ok(1));
        assert_eq!(checked_authority_epoch(2147483647), Ok(2147483647));
        assert!(checked_authority_epoch(0).is_err());
        assert!(checked_authority_epoch(2147483648).is_err());
        assert!(checked_authority_epoch(u64::MAX).is_err());
    }

    #[test]
    fn malformed_cli_arguments_fail_before_recovery_input() {
        let args = [
            "missing.dhti",
            "missing.dhwe",
            "--expect-fingerprint",
            "not-hex",
        ]
        .into_iter()
        .map(OsString::from);
        assert_eq!(run(args, true), Err("invalid hex field or length"));
        let args = ["missing.dhti", "missing.dhwe"]
            .into_iter()
            .map(OsString::from);
        assert!(run(args, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_input_and_preserves_existing_symlink_destination() {
        let dir = crate::owner_file_access::private_test_dir();
        let original = dir.path().join("original.dhwe");
        let link = dir.path().join("link.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let envelope = create_envelope(&descriptor, &phrase, &passphrase, context()).unwrap();
        save_new_envelope(&original, &envelope).unwrap();
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(load_envelope(&link).is_err());
        assert!(save_new_envelope(&link, &envelope).is_err());
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&original).unwrap(), envelope.to_bytes());
    }

    #[test]
    fn concurrent_publishers_cannot_overwrite_envelopes() {
        use std::sync::{Arc, Barrier};
        let dir = crate::owner_file_access::private_test_dir();
        let path = dir.path().join("workload.dhwe");
        let (descriptor, phrase, passphrase) = identity();
        let context = context();
        let first = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let second = create_envelope(&descriptor, &phrase, &passphrase, context).unwrap();
        let expected = [first.to_bytes(), second.to_bytes()];
        let barrier = Arc::new(Barrier::new(3));
        let jobs = [first, second].map(|envelope| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                save_new_envelope(&path, &envelope)
            })
        });
        barrier.wait();
        let results = jobs.map(|job| job.join().unwrap());
        assert_ne!(results[0].is_ok(), results[1].is_ok());
        let winner = if results[0].is_ok() { 0 } else { 1 };
        assert_eq!(std::fs::read(&path).unwrap(), expected[winner]);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}
