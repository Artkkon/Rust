//! Owner-local readiness aggregation. The independently pinned roster
//! and outstanding-request list are inputs, not a consensus authority.
use crate::replica_readiness::{self as readiness, Request};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) enum Action {
    Status,
    Json,
    Collect(PathBuf),
    Verify(PathBuf),
}

const MAX_MEMBERS: usize = 1024;
const MAX_INPUT: usize = 256 * 1024;
const MAGIC: &[u8; 6] = b"DHRG\x00\x01";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RosterInput {
    version: u32,
    workload_id: String,
    membership_epoch: u64,
    writer_epoch: u64,
    required: usize,
    members: Vec<String>,
}

pub(super) struct Roster {
    hash: [u8; 32],
    workload: [u8; 32],
    writer_epoch: u64,
    required: usize,
    members: BTreeSet<[u8; 32]>,
}

fn hex32(value: &str) -> Result<[u8; 32], &'static str> {
    let mut result = [0; 32];
    hex::decode_to_slice(value, &mut result).map_err(|_| "invalid readiness hex field")?;
    if result == [0; 32] {
        return Err("zero readiness field");
    }
    Ok(result)
}

fn pinned(bytes: &[u8], pin: &[u8; 32]) -> Result<(), &'static str> {
    if bytes.len() > MAX_INPUT || blake3::hash(bytes).as_bytes() != pin {
        return Err("readiness metadata does not match independently trusted hash");
    }
    Ok(())
}

impl Roster {
    fn parse(bytes: &[u8], pin: &[u8; 32]) -> Result<Self, &'static str> {
        pinned(bytes, pin)?;
        let input: RosterInput =
            serde_json::from_slice(bytes).map_err(|_| "invalid readiness roster")?;
        let n = input.members.len();
        if input.version != 1
            || input.membership_epoch == 0
            || input.writer_epoch == 0
            || n == 0
            || n > MAX_MEMBERS
            || input.required <= n / 2
            || input.required > n
        {
            return Err("invalid roster epochs, size or readiness threshold");
        }
        let mut members = BTreeSet::new();
        for entry in input.members {
            let key = hex32(&entry)?;
            let public = VerifyingKey::from_bytes(&key).map_err(|_| "invalid member key")?;
            if public.is_weak() || !members.insert(key) {
                return Err("weak or duplicate member key");
            }
        }
        Ok(Self {
            hash: *pin,
            workload: hex32(&input.workload_id)?,
            writer_epoch: input.writer_epoch,
            required: input.required,
            members,
        })
    }

    pub(super) fn load(path: &Path, pin: &[u8; 32]) -> Result<Self, &'static str> {
        Self::parse(&readiness::read(path, MAX_INPUT)?, pin)
    }

    pub(super) fn check_member(
        &self,
        workload: &[u8; 32],
        writer_epoch: u64,
        key: &[u8; 32],
    ) -> Result<(), &'static str> {
        if workload != &self.workload
            || writer_epoch != self.writer_epoch
            || !self.members.contains(key)
        {
            return Err("replica is not in the pinned workload roster at this writer epoch");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutstandingInput {
    version: u32,
    membership_hash: String,
    decision_hash: String,
    requests: Vec<RequestInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestInput {
    replica_key: String,
    request_hash: String,
}

struct Outstanding {
    hash: [u8; 32],
    requests: BTreeMap<[u8; 32], [u8; 32]>,
}

impl Outstanding {
    fn parse(
        bytes: &[u8],
        pin: &[u8; 32],
        roster: &Roster,
        decision: &[u8; 32],
    ) -> Result<Self, &'static str> {
        pinned(bytes, pin)?;
        let input: OutstandingInput =
            serde_json::from_slice(bytes).map_err(|_| "invalid outstanding request list")?;
        if input.version != 1
            || hex32(&input.membership_hash)? != roster.hash
            || hex32(&input.decision_hash)? != *decision
            || input.requests.len() != roster.members.len()
        {
            return Err("outstanding request list does not match the roster and decision");
        }
        let mut requests = BTreeMap::new();
        let mut hashes = BTreeSet::new();
        for entry in input.requests {
            let key = hex32(&entry.replica_key)?;
            let hash = hex32(&entry.request_hash)?;
            if !roster.members.contains(&key)
                || !hashes.insert(hash)
                || requests.insert(key, hash).is_some()
            {
                return Err("duplicate or nonmember outstanding request");
            }
        }
        Ok(Self {
            hash: *pin,
            requests,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Summary {
    verified: usize,
    total: usize,
    required: usize,
}

impl Summary {
    pub(super) fn json(&self) -> (serde_json::Value, u8) {
        let missing = self.required.saturating_sub(self.verified);
        let (status, code) = if missing == 0 {
            ("ready", 0)
        } else {
            ("insufficient", 1)
        };
        (
            serde_json::json!({
                "version": 1, "status": status, "verified": self.verified,
                "total": self.total, "required": self.required, "missing": missing
            }),
            code,
        )
    }
}

fn readiness_summary(roster: &Roster, verified: usize) -> String {
    format!(
        "Replica readiness: {verified}/{} verified, {} required, {} more needed.",
        roster.members.len(),
        roster.required,
        roster.required.saturating_sub(verified)
    )
}

/// All requests are checked against the exact report and independently
/// pinned outstanding list, including requests without receipts. Missing
/// receipts may reduce readiness; malformed receipts always reject.
fn verified_receipts(
    roster: &Roster,
    outstanding: &Outstanding,
    report: &[u8],
    decision: &[u8; 32],
    directory: &Path,
) -> Result<Vec<Vec<u8>>, &'static str> {
    if report.get(6..38) != Some(roster.workload.as_slice()) {
        return Err("readiness roster belongs to another workload");
    }
    let _guard =
        crate::owner_file_access::check_private_parent(&directory.join("readiness-probe"))?;
    let mut receipts = Vec::new();
    for (key, pin) in &outstanding.requests {
        let name = hex::encode(key);
        let request = Request::load(&directory.join(format!("{name}.dhrq")), pin)?;
        request.check_report(report, *decision, roster.hash, roster.writer_epoch, *key)?;
        let path = directory.join(format!("{name}.dhra"));
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("cannot inspect readiness receipt"),
            Ok(_) => (),
        }
        let receipt = readiness::read(&path, readiness::RECEIPT_LEN)?;
        request.verify(&receipt)?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

fn require_threshold(
    roster: &Roster,
    count: usize,
    diagnostics: &mut dyn std::io::Write,
) -> Result<(), &'static str> {
    // Only missing receipts may produce a shortfall. Never summarize a partial scan.
    if count < roster.required {
        let _ = writeln!(diagnostics, "{}", readiness_summary(roster, count));
        return Err("insufficient distinct replica readiness receipts");
    }
    Ok(())
}

fn encode(
    roster: &Roster,
    outstanding: &Outstanding,
    decision: &[u8; 32],
    receipts: Vec<Vec<u8>>,
) -> Vec<u8> {
    let count = receipts.len();
    let mut result = MAGIC.to_vec();
    result.extend_from_slice(&roster.hash);
    result.extend_from_slice(&outstanding.hash);
    result.extend_from_slice(decision);
    result.extend_from_slice(&(roster.required as u32).to_be_bytes());
    result.extend_from_slice(&(count as u32).to_be_bytes());
    for receipt in receipts {
        result.extend_from_slice(&receipt);
    }
    result
}

pub(super) fn run(
    roster_path: &Path,
    roster_pin: &[u8; 32],
    requests_path: &Path,
    requests_pin: &[u8; 32],
    directory: &Path,
    report: &[u8],
    decision: &[u8; 32],
    action: Action,
) -> Result<Option<Summary>, &'static str> {
    let roster = Roster::load(roster_path, roster_pin)?;
    let outstanding = Outstanding::parse(
        &readiness::read(requests_path, MAX_INPUT)?,
        requests_pin,
        &roster,
        decision,
    )?;
    let receipts = verified_receipts(&roster, &outstanding, report, decision, directory)?;
    let count = receipts.len();
    let (output, create) = match &action {
        Action::Json => {
            return Ok(Some(Summary {
                verified: count,
                total: roster.members.len(),
                required: roster.required,
            }))
        }
        Action::Status => {
            require_threshold(&roster, count, &mut std::io::stderr())?;
            println!(
                "{} No aggregate checked or written. No consensus or activation.",
                readiness_summary(&roster, count)
            );
            return Ok(None);
        }
        Action::Collect(path) => (path.as_path(), true),
        Action::Verify(path) => (path.as_path(), false),
    };
    require_threshold(&roster, count, &mut std::io::stderr())?;
    let result = encode(&roster, &outstanding, decision, receipts);
    if create {
        match std::fs::symlink_metadata(output) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                crate::owner_file_access::publish_new_private(output, &result)?
            }
            Ok(_) => (),
            Err(_) => return Err("cannot inspect readiness aggregate"),
        }
    }
    if readiness::read(output, result.len())? != result {
        return Err("readiness aggregate differs from verified receipts");
    }
    println!(
        "{} No consensus or activation.",
        readiness_summary(&roster, count)
    );
    println!(
        "DHRG v1 aggregate BLAKE3 hash: {}",
        blake3::hash(&result).to_hex()
    );
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn pin(bytes: &[u8]) -> [u8; 32] {
        *blake3::hash(bytes).as_bytes()
    }

    #[test]
    fn threshold_counts_distinct_current_members_and_rejects_replayed_receipts() {
        let dir = crate::owner_file_access::private_test_dir();
        let keys: Vec<_> = (0..5)
            .map(|_| SigningKey::generate(&mut rand_crypto::rng()))
            .collect();
        let public: Vec<_> = keys
            .iter()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .collect();
        let roster_bytes = serde_json::to_vec(&serde_json::json!({
            "version":1,"workload_id":hex::encode([1;32]),"membership_epoch":2,
            "writer_epoch":7,"required":4,"members":public
        }))
        .unwrap();
        let roster = Roster::parse(&roster_bytes, &pin(&roster_bytes)).unwrap();
        let decision = [3; 32];
        let data = vec![17; 216];
        let mut report = vec![0; 348];
        report[..6].copy_from_slice(b"DHRI\x00\x01");
        report[6..38].fill(1);
        report[38..46].copy_from_slice(&1u64.to_be_bytes());
        report[239..243].copy_from_slice(&1u32.to_be_bytes());
        report[243..275].fill(2);
        report[316..348].copy_from_slice(&pin(&data));
        crate::owner_file_access::publish_new_private(
            &dir.path().join(format!("{}.dhdr", hex::encode([2u8; 32]))),
            &data,
        )
        .unwrap();
        let mut entries = Vec::new();
        let mut receipt_paths = Vec::new();
        let mut receipts = Vec::new();
        for key in &keys {
            let public = key.verifying_key().to_bytes();
            let name = hex::encode(public);
            let request =
                Request::from_verified_report(&report, decision, roster.hash, 7, public).unwrap();
            crate::owner_file_access::publish_new_private(
                &dir.path().join(format!("{name}.dhrq")),
                request.bytes(),
            )
            .unwrap();
            entries.push(
                serde_json::json!({"replica_key":name,"request_hash":hex::encode(request.hash())}),
            );
            receipt_paths.push(dir.path().join(format!("{name}.dhra")));
            receipts.push(request.attest(key, dir.path()).unwrap());
        }
        let list = |entries: &[serde_json::Value]| {
            serde_json::to_vec(&serde_json::json!({
                "version":1,"membership_hash":hex::encode(roster.hash),
                "decision_hash":hex::encode(decision),"requests":entries
            }))
            .unwrap()
        };
        let bytes = list(&entries);
        let outstanding = Outstanding::parse(&bytes, &pin(&bytes), &roster, &decision).unwrap();
        let scan = |log: &mut Vec<u8>| -> Result<_, &'static str> {
            let verified =
                verified_receipts(&roster, &outstanding, &report, &decision, dir.path())?;
            require_threshold(&roster, verified.len(), log)?;
            Ok(verified)
        };
        let mut log = Vec::new();
        assert_eq!(
            scan(&mut log).unwrap_err(),
            "insufficient distinct replica readiness receipts"
        );
        assert_eq!(
            log,
            b"Replica readiness: 0/5 verified, 4 required, 4 more needed.\n"
        );
        log.clear();
        for i in 0..3 {
            crate::owner_file_access::publish_new_private(&receipt_paths[i], &receipts[i]).unwrap();
        }
        assert_eq!(
            scan(&mut log).unwrap_err(),
            "insufficient distinct replica readiness receipts"
        );
        assert_eq!(
            log,
            b"Replica readiness: 3/5 verified, 4 required, 1 more needed.\n"
        );
        log.clear();

        let roster_path = dir.path().join("roster.json");
        let list_path = dir.path().join("requests.json");
        let output = dir.path().join("aggregate.dhrg");
        crate::owner_file_access::publish_new_private(&roster_path, &roster_bytes).unwrap();
        crate::owner_file_access::publish_new_private(&list_path, &bytes).unwrap();
        let check = |action| {
            run(
                &roster_path,
                &roster.hash,
                &list_path,
                &outstanding.hash,
                dir.path(),
                &report,
                &decision,
                action,
            )
        };
        let aggregate = |create| {
            check(if create {
                Action::Collect(output.clone())
            } else {
                Action::Verify(output.clone())
            })
        };
        let files = || {
            std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    (
                        path.file_name().unwrap().to_owned(),
                        std::fs::read(path).unwrap(),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let status = || {
            let before = files();
            let result = check(Action::Status);
            assert_eq!(files(), before, "status changed private files");
            result
        };
        let json_status = |expected: serde_json::Value, code: u8| {
            let before = files();
            let result = check(Action::Json).map(|s| s.expect("JSON summary"));
            let mut out = Vec::new();
            assert_eq!(
                crate::write_readiness_json(&mut out, result),
                std::process::ExitCode::from(code)
            );
            assert_eq!(out.last(), Some(&b'\n'));
            assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
                expected
            );
            assert_eq!(files(), before, "JSON status changed private files");
        };
        json_status(
            serde_json::json!({"version":1,"status":"insufficient",
            "verified":3,"total":5,"required":4,"missing":1}),
            1,
        );
        assert_eq!(
            status().unwrap_err(),
            "insufficient distinct replica readiness receipts"
        );
        assert_eq!(
            aggregate(true).unwrap_err(),
            "insufficient distinct replica readiness receipts"
        );
        assert_eq!(
            aggregate(false).unwrap_err(),
            "insufficient distinct replica readiness receipts"
        );
        assert!(!output.try_exists().unwrap());

        let mut bad = receipts[2].clone();
        *bad.last_mut().unwrap() ^= 1;
        std::fs::write(&receipt_paths[2], &bad).unwrap();
        assert_eq!(scan(&mut log).unwrap_err(), "invalid readiness signature");
        assert!(log.is_empty());
        std::fs::write(&receipt_paths[2], &receipts[2]).unwrap();
        crate::owner_file_access::publish_new_private(&receipt_paths[3], &receipts[3]).unwrap();
        status().unwrap();
        json_status(
            serde_json::json!({"version":1,"status":"ready",
            "verified":4,"total":5,"required":4,"missing":0}),
            0,
        );
        assert!(!output.try_exists().unwrap());
        let verified = scan(&mut log).unwrap();
        let count = verified.len();
        let expected = encode(&roster, &outstanding, &decision, verified);
        assert_eq!(count, 4);
        assert_eq!(
            readiness_summary(&roster, count),
            "Replica readiness: 4/5 verified, 4 required, 0 more needed."
        );
        aggregate(true).unwrap();
        aggregate(false).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), expected);

        let mut corrupt = receipts[4].clone();
        *corrupt.last_mut().unwrap() ^= 1;
        crate::owner_file_access::publish_new_private(&receipt_paths[4], &corrupt).unwrap();
        assert_eq!(scan(&mut log).unwrap_err(), "invalid readiness signature");
        assert!(log.is_empty());
        assert_eq!(status().unwrap_err(), "invalid readiness signature");
        json_status(serde_json::json!({"version":1,"status":"error"}), 2);
        assert_eq!(aggregate(true).unwrap_err(), "invalid readiness signature");
        assert_eq!(std::fs::read(&output).unwrap(), expected);
        std::fs::write(&receipt_paths[4], &receipts[4]).unwrap();
        // A fifth receipt changes the aggregate. Status must ignore the old file.
        status().unwrap();
        json_status(
            serde_json::json!({"version":1,"status":"ready",
            "verified":5,"total":5,"required":4,"missing":0}),
            0,
        );
        assert_eq!(
            aggregate(false).unwrap_err(),
            "readiness aggregate differs from verified receipts"
        );
        let count = scan(&mut log).unwrap().len();
        assert_eq!(count, 5);
        assert_eq!(
            readiness_summary(&roster, count),
            "Replica readiness: 5/5 verified, 4 required, 0 more needed."
        );
        std::fs::write(&receipt_paths[3], &receipts[0]).unwrap();
        assert_eq!(
            scan(&mut log).unwrap_err(),
            "receipt does not match pinned readiness request and replica"
        );
        assert!(log.is_empty());
        let mut duplicate = entries.clone();
        duplicate[4] = duplicate[0].clone();
        let bytes = list(&duplicate);
        assert!(Outstanding::parse(&bytes, &pin(&bytes), &roster, &decision).is_err());
        assert!(verified_receipts(&roster, &outstanding, &report, &[9; 32], dir.path()).is_err());
        assert!(roster
            .check_member(&[1; 32], 8, &keys[0].verifying_key().to_bytes())
            .is_err());
        assert!(roster
            .check_member(
                &[1; 32],
                7,
                &SigningKey::generate(&mut rand_crypto::rng())
                    .verifying_key()
                    .to_bytes()
            )
            .is_err());
    }

    #[test]
    fn roster_rejects_low_threshold_duplicate_keys_and_untrusted_pin() {
        let key = hex::encode(
            SigningKey::generate(&mut rand_crypto::rng())
                .verifying_key()
                .to_bytes(),
        );
        let build = |required: usize, members: Vec<String>| {
            serde_json::to_vec(&serde_json::json!({
                "version":1,"workload_id":hex::encode([1;32]),"membership_epoch":1,
                "writer_epoch":1,"required":required,"members":members
            }))
            .unwrap()
        };
        let valid = build(1, vec![key.clone()]);
        assert!(Roster::parse(&valid, &pin(&valid)).is_ok());
        assert!(Roster::parse(&valid, &[0; 32]).is_err());
        for invalid in [
            build(0, vec![key.clone()]),
            build(2, vec![key.clone(), key]),
        ] {
            assert!(Roster::parse(&invalid, &pin(&invalid)).is_err());
        }
    }
}
