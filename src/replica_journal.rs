//! Experimental local immutable payload commit journal. One private file
//! contains the signed operation, grant and exact ciphertext. Not consensus,
//! remote receipt, mutable-state replication or a production storage engine.
use crate::dhdr_format::MAX_RECORD;
use crate::owner_file_access::{init_private_directory, open_regular, publish_new_private};
use crate::process_lock::ProcessLock;
use crate::replica_fetch_auth::Authorized;
use crate::replica_grant::MAX_GRANT;
use crate::replica_membership::VerifiedMembership;
use crate::replica_operation::{self, Head, Transfer, MAX_BYTES};
use libp2p::PeerId;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 6] = b"DHCJ\x00\x01";
const MARKER: &str = "replica-journal.marker";
const LOCK: &str = "replica-journal.lock";
const HEADER: usize = 6 + 12;
const MAX_ENTRY: usize = HEADER + MAX_BYTES + MAX_GRANT + MAX_RECORD;
const MAX_ENTRIES: u64 = 16;
const MAX_TOTAL: u64 = 4 * MAX_ENTRY as u64;

fn marker(genesis: &Head) -> Result<Vec<u8>, &'static str> {
    if genesis.sequence() != 0 {
        return Err("journal requires original genesis");
    }
    let mut bytes = b"DecentralHost/ReplicaJournal/v1\0".to_vec();
    bytes.extend_from_slice(genesis.hash());
    Ok(bytes)
}

/// Explicit initialization only, never adopt an existing directory.
pub(super) fn init(root: &Path, genesis: &Head) -> Result<(), &'static str> {
    let bytes = marker(genesis)?;
    init_private_directory(root)?;
    publish_new_private(&root.join(MARKER), &bytes)?;
    let _lock = ProcessLock::acquire(&root.join(LOCK))
        .map_err(|_| "cannot initialize replica journal lock")?;
    Ok(())
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    open_regular(path, true)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read replica journal file")?;
    if bytes.len() > limit {
        return Err("replica journal file exceeds limit");
    }
    Ok(bytes)
}

fn lock(root: &Path, genesis: &Head) -> Result<ProcessLock, &'static str> {
    let expected = marker(genesis)?;
    if read(&root.join(MARKER), expected.len())? != expected {
        return Err("replica journal genesis mismatch");
    }
    // Never recreate a lost lock marker as part of reopening a journal.
    std::fs::symlink_metadata(root.join(LOCK)).map_err(|_| "missing replica journal lock")?;
    let lock = ProcessLock::acquire_existing(&root.join(LOCK))
        .map_err(|_| "replica journal locked or unsafe")?;
    if read(&root.join(MARKER), expected.len())? != expected {
        return Err("replica journal genesis mismatch");
    }
    Ok(lock)
}

fn encode(operation: &[u8], grant: &[u8], record: &[u8]) -> Result<Vec<u8>, &'static str> {
    if operation.is_empty()
        || operation.len() > MAX_BYTES
        || grant.is_empty()
        || grant.len() > MAX_GRANT
        || record.is_empty()
        || record.len() > MAX_RECORD
    {
        return Err("invalid journal entry lengths");
    }
    let mut bytes = Vec::with_capacity(HEADER + operation.len() + grant.len() + record.len());
    bytes.extend_from_slice(MAGIC);
    for len in [operation.len(), grant.len(), record.len()] {
        bytes.extend_from_slice(&(len as u32).to_be_bytes());
    }
    for field in [operation, grant, record] {
        bytes.extend_from_slice(field);
    }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<(&[u8], &[u8], &[u8]), &'static str> {
    if bytes.len() < HEADER || bytes.len() > MAX_ENTRY || !bytes.starts_with(MAGIC) {
        return Err("invalid replica journal entry");
    }
    let a = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    let b = u32::from_be_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let c = u32::from_be_bytes(bytes[14..18].try_into().unwrap()) as usize;
    if a == 0
        || a > MAX_BYTES
        || b == 0
        || b > MAX_GRANT
        || c == 0
        || c > MAX_RECORD
        || bytes.len() != HEADER + a + b + c
    {
        return Err("invalid replica journal entry lengths");
    }
    Ok((
        &bytes[HEADER..HEADER + a],
        &bytes[HEADER + a..HEADER + a + b],
        &bytes[HEADER + a + b..],
    ))
}

fn path(root: &Path, sequence: u64) -> PathBuf {
    root.join(format!("{sequence:016x}.dhcj"))
}

struct CommittedPayload {
    bytes: Vec<u8>,
    sender: PeerId,
    permission: crate::replica_grant::Permission,
    grant_hash: [u8; 32],
}

struct Loaded {
    head: Head,
    total: u64,
    payload: Option<CommittedPayload>,
}

/// The lock is held for enumeration, replay, and any subsequent publication.
fn load_locked(
    root: &Path,
    genesis: &Head,
    membership: &VerifiedMembership,
    expected: &[u8; 32],
    capture_payload: bool,
) -> Result<Loaded, &'static str> {
    genesis.check_genesis(membership)?;
    let mut positions = Vec::new();
    for (index, entry) in std::fs::read_dir(root)
        .map_err(|_| "cannot enumerate replica journal")?
        .enumerate()
    {
        if index >= MAX_ENTRIES as usize + 2 {
            return Err("replica journal entry limit");
        }
        let name = entry
            .map_err(|_| "cannot inspect replica journal")?
            .file_name();
        let name = name.to_str().ok_or("invalid replica journal filename")?;
        if name == MARKER || name == LOCK {
            continue;
        }
        let digits = name
            .strip_suffix(".dhcj")
            .ok_or("unexpected replica journal entry")?;
        let pos =
            u64::from_str_radix(digits, 16).map_err(|_| "invalid replica journal sequence")?;
        if !(1..=MAX_ENTRIES).contains(&pos) || digits != format!("{pos:016x}") {
            return Err("noncanonical replica journal sequence");
        }
        positions.push(pos);
    }
    positions.sort_unstable();
    let mut head = genesis.clone();
    let mut total = 0u64;
    let mut payload = None;
    for pos in positions {
        if head.sequence().checked_add(1) != Some(pos) {
            return Err("replica journal gap");
        }
        let bytes = read(&path(root, pos), MAX_ENTRY)?;
        total = total
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= MAX_TOTAL)
            .ok_or("replica journal quota exceeded")?;
        let (op, grant, record) = decode(&bytes)?;
        let (next, sender, permission) =
            replica_operation::verify_history(&head, membership, op, grant, record)?;
        head = next;
        if capture_payload && head.hash() == expected {
            payload = Some(CommittedPayload {
                bytes: record.to_vec(),
                sender,
                permission,
                grant_hash: *blake3::hash(grant).as_bytes(),
            });
        }
    }
    if head.hash() != expected {
        return Err("replica journal differs from trusted current pin");
    }
    Ok(Loaded {
        head,
        total,
        payload,
    })
}

pub(super) fn load(
    root: &Path,
    genesis: &Head,
    membership: &VerifiedMembership,
    expected: &[u8; 32],
) -> Result<Head, &'static str> {
    let _lock = lock(root, genesis)?;
    Ok(load_locked(root, genesis, membership, expected, false)?.head)
}

/// Export only the exact current immutable DHDR verified during locked replay.
/// Output must be a new private sibling of the journal, never a journal entry.
/// Historical verification is not authorization for a remote fetch.
pub(super) fn export_latest(
    root: &Path,
    genesis: &Head,
    membership: &VerifiedMembership,
    expected: &[u8; 32],
    sequence: u64,
    record_hash: &[u8; 32],
    record_len: u32,
    output: &Path,
) -> Result<(), &'static str> {
    if sequence == 0
        || sequence > MAX_ENTRIES
        || !(crate::dhdr_format::HEADER_LEN + 16..=MAX_RECORD).contains(&(record_len as usize))
        || *record_hash == [0; 32]
    {
        return Err("invalid replica export approval");
    }
    // A strict sibling-only destination also excludes accidental writes
    // into the journal. Both private paths are checked by the existing
    // no-follow/no-clobber file layer. Privileged and same-account
    // concurrent filesystem mutation are outside the laboratory model.
    let _parent = crate::owner_file_access::check_private_parent(output)?;
    let canonical_root =
        std::fs::canonicalize(root).map_err(|_| "cannot resolve replica journal")?;
    let output_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("replica export requires explicit private parent")?;
    let canonical_parent =
        std::fs::canonicalize(output_parent).map_err(|_| "cannot resolve export parent")?;
    if canonical_root.parent() != Some(canonical_parent.as_path()) {
        return Err("replica export must be a sibling of the journal");
    }
    let _lock = lock(root, genesis)?;
    let loaded = load_locked(root, genesis, membership, expected, true)?;
    let record = loaded
        .payload
        .ok_or("no verified payload at approved head")?
        .bytes;
    if loaded.head.sequence() != sequence
        || record.len() != record_len as usize
        || blake3::hash(&record).as_bytes() != record_hash
    {
        return Err("replica export differs from independent approval");
    }
    publish_new_private(output, &record)?;
    if read(output, record.len())? != record {
        return Err("published replica export mismatch");
    }
    Ok(())
}

/// Laboratory network repair source snapshot. The caller must first check
/// the exact owner-pinned handoff and original multi-ticket, protected local
/// identity and intended recipient. This does not grant remote fetch access.
#[cfg(any(windows, target_os = "linux"))]
pub(super) fn repair_snapshot(
    root: &Path,
    ticket: &crate::replica_lab::MultiTicket,
) -> Result<Vec<u8>, &'static str> {
    let a = ticket.fields().approval;
    let (membership, genesis) = ticket.verified()?;
    let _lock = lock(root, &genesis)?;
    let loaded = load_locked(root, &genesis, &membership, &a.operation_hash, true)?;
    let payload = loaded.payload.ok_or("no verified repair source payload")?;
    if loaded.head.sequence() != a.sequence
        || payload.sender != a.sender
        || payload.permission != a.permission
        || payload.grant_hash != a.grant_hash
        || payload.bytes.len() != a.record_len as usize
        || blake3::hash(&payload.bytes).as_bytes() != &a.record_hash
    {
        return Err("repair source journal differs from original approved transfer");
    }
    Ok(payload.bytes)
}

/// Return an owned snapshot at the independently pinned current head. Keep
/// the same lock through replay, scope validation and the final expiry check.
pub(super) fn fetch_authorized(
    root: &Path,
    genesis: &Head,
    membership: &VerifiedMembership,
    current: &[u8; 32],
    authorization: Authorized,
) -> Result<Vec<u8>, &'static str> {
    authorization.check_journal(genesis, membership, current)?;
    let _lock = lock(root, genesis)?;
    let loaded = load_locked(root, genesis, membership, current, true)?;
    let payload = loaded
        .payload
        .ok_or("no verified payload at approved head")?;
    authorization.check_commit(
        loaded.head.sequence(),
        payload.sender,
        payload.permission,
        &payload.grant_hash,
        &payload.bytes,
    )?;
    Ok(payload.bytes)
}

/// Caller must supply fresh independent membership, current pin, actual
/// authenticated sender/local peer and a trusted clock sampled after replay.
/// The publication and external pin advancement are not one transaction.
/// Errors after publication require explicit offline reconciliation.
pub(super) fn append(
    root: &Path,
    genesis: &Head,
    membership: &VerifiedMembership,
    expected: &[u8; 32],
    input: &Transfer<'_>,
    local: &PeerId,
    operation: &[u8],
    clock: impl FnOnce() -> Result<u64, &'static str>,
) -> Result<Head, &'static str> {
    let _lock = lock(root, genesis)?;
    let loaded = load_locked(root, genesis, membership, expected, false)?;
    let bytes = encode(operation, input.grant, input.record)?;
    if loaded.head.sequence() >= MAX_ENTRIES
        || loaded
            .total
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= MAX_TOTAL)
            .is_none()
    {
        return Err("replica journal quota exceeded");
    }
    let next =
        replica_operation::verify(&loaded.head, membership, input, local, clock()?, operation)?;
    let destination = path(root, next.sequence());
    publish_new_private(&destination, &bytes)?;
    if read(&destination, MAX_ENTRY)? != bytes {
        return Err("published replica journal entry mismatch");
    }
    Ok(load_locked(root, genesis, membership, next.hash(), false)?.head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica_grant::{self, Permission};
    use crate::replica_membership::{self, Context, Member};
    use crate::replica_operation::Policy;
    use ed25519_dalek::SigningKey;
    use libp2p::identity::Keypair;

    struct Fixture {
        roster: VerifiedMembership,
        genesis: Head,
        sender: PeerId,
        receiver: PeerId,
        grant: Vec<u8>,
        record: Vec<u8>,
        operation: Vec<u8>,
        key: SigningKey,
    }
    impl Fixture {
        fn new() -> Self {
            // Fixed keys ONLY in this cfg(test) fixture for subprocess reproducibility.
            let key = SigningKey::from_bytes(&[11; 32]);
            let sender = Keypair::ed25519_from_bytes([12; 32])
                .unwrap()
                .public()
                .to_peer_id();
            let receiver = Keypair::ed25519_from_bytes([13; 32])
                .unwrap()
                .public()
                .to_peer_id();
            let ctx = Context {
                workload: [7; 32],
                key_epoch: 1,
                replica_epoch: 1,
            };
            let bytes = replica_membership::issue(
                &ctx,
                &[Member {
                    peer: receiver,
                    store: true,
                    catch_up: false,
                }],
                &key,
            )
            .unwrap();
            let roster = VerifiedMembership::verify(
                &bytes,
                ctx,
                blake3::hash(&bytes).as_bytes(),
                key.verifying_key().as_bytes(),
            )
            .unwrap();
            let genesis = Head::initial(
                &roster,
                receiver,
                Policy {
                    profile: 0,
                    manifest: [2; 32],
                    envelope: [3; 32],
                },
            )
            .unwrap();
            let grant = replica_grant::issue(
                &roster.grant_scope(&receiver, Permission::Store).unwrap(),
                100,
                250,
                &key,
            )
            .unwrap();
            let mut record = vec![0; crate::dhdr_format::HEADER_LEN + 16];
            record[..6].copy_from_slice(crate::dhdr_format::MAGIC);
            record[6..38].fill(7);
            record[38..46].copy_from_slice(&1u64.to_be_bytes());
            record[47..79].fill(2);
            record[79] = 1;
            record[88..120].fill(4);
            record[120..152].fill(3);
            let input = Transfer {
                sender: &sender,
                permission: Permission::Store,
                grant: &grant,
                record: &record,
            };
            let operation =
                replica_operation::issue(&genesis, &roster, &input, 110, 200, &key).unwrap();
            Self {
                roster,
                genesis,
                sender,
                receiver,
                grant,
                record,
                operation,
                key,
            }
        }
        fn input(&self) -> Transfer<'_> {
            Transfer {
                sender: &self.sender,
                permission: Permission::Store,
                grant: &self.grant,
                record: &self.record,
            }
        }
        fn append(&self, root: &Path, now: u64) -> Result<Head, &'static str> {
            append(
                root,
                &self.genesis,
                &self.roster,
                self.genesis.hash(),
                &self.input(),
                &self.receiver,
                &self.operation,
                || Ok(now),
            )
        }
        fn committed_hash(&self) -> [u8; 32] {
            *blake3::hash(&self.operation).as_bytes()
        }
        fn ticket(&self) -> crate::replica_lab::Ticket {
            let context = self.roster.context();
            let roster = replica_membership::issue(
                &context,
                &[Member {
                    peer: self.receiver,
                    store: true,
                    catch_up: false,
                }],
                &self.key,
            )
            .unwrap();
            crate::replica_lab::Ticket {
                context,
                policy: Policy {
                    profile: 0,
                    manifest: [2; 32],
                    envelope: [3; 32],
                },
                authority: self.key.verifying_key().to_bytes(),
                roster,
                membership_hash: *self.roster.hash(),
                approval: crate::replica_session::Approval {
                    sender: self.sender,
                    receiver: self.receiver,
                    permission: Permission::Store,
                    operation_hash: self.committed_hash(),
                    grant_hash: *blake3::hash(&self.grant).as_bytes(),
                    record_hash: *blake3::hash(&self.record).as_bytes(),
                    record_len: self.record.len() as u32,
                    sequence: 1,
                },
            }
        }
        fn authorize(&self, ticket: &crate::replica_lab::Ticket) -> Authorized {
            use crate::replica_fetch_auth::{Pending, Scope};
            let client = Keypair::generate_ed25519().public().to_peer_id();
            let host = ticket.approval.receiver;
            let scope = Scope::from_ticket(
                ticket,
                blake3::hash(ticket.text().as_bytes()).as_bytes(),
                client,
            )
            .unwrap();
            let pending = Pending::issue(scope.clone(), &client, &host).unwrap();
            let proof = scope.sign(pending.challenge(), &self.key).unwrap();
            pending.authorize(&client, &host, &proof).unwrap()
        }
        fn fetch(&self, root: &Path) -> Result<Vec<u8>, &'static str> {
            fetch_authorized(
                root,
                &self.genesis,
                &self.roster,
                &self.committed_hash(),
                self.authorize(&self.ticket()),
            )
        }
    }

    mod fetch;

    #[test]
    fn reopen_replay_and_exact_ciphertext_are_bound() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("journal");
        let f = Fixture::new();
        init(&root, &f.genesis).unwrap();
        assert!(init(&root, &f.genesis).is_err());
        assert!(f.append(&root, 200).is_err());
        let next = f.append(&root, 150).unwrap();
        assert_eq!(next.sequence(), 1);
        assert!(f.append(&root, 150).is_err());
        assert!(load(&root, &f.genesis, &f.roster, f.genesis.hash()).is_err());
        assert_eq!(
            load(&root, &f.genesis, &f.roster, next.hash())
                .unwrap()
                .sequence(),
            1
        );
        let bytes = read(&path(&root, 1), MAX_ENTRY).unwrap();
        let (op, grant, record) = decode(&bytes).unwrap();
        assert_eq!(op, f.operation.as_slice());
        assert_eq!(grant, f.grant.as_slice());
        assert_eq!(record, f.record.as_slice());
        let mut second_record = f.record.clone();
        second_record[88] ^= 1;
        let input = Transfer {
            record: &second_record,
            ..f.input()
        };
        let op = replica_operation::issue(&next, &f.roster, &input, 150, 210, &f.key).unwrap();
        let last = append(
            &root,
            &f.genesis,
            &f.roster,
            next.hash(),
            &input,
            &f.receiver,
            &op,
            || Ok(160),
        )
        .unwrap();
        assert_eq!(last.sequence(), 2);
        assert_eq!(
            load(&root, &f.genesis, &f.roster, last.hash())
                .unwrap()
                .sequence(),
            2
        );
    }

    #[test]
    fn export_exact_latest_payload_without_changing_journal() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("journal");
        let out = dir.path().join("returned.dhdr");
        let f = Fixture::new();
        init(&root, &f.genesis).unwrap();
        let head = f.append(&root, 150).unwrap();
        let saved = read(&path(&root, 1), MAX_ENTRY).unwrap();
        let hash = blake3::hash(&f.record);
        export_latest(
            &root,
            &f.genesis,
            &f.roster,
            head.hash(),
            1,
            hash.as_bytes(),
            f.record.len() as u32,
            &out,
        )
        .unwrap();
        assert_eq!(read(&out, MAX_RECORD).unwrap(), f.record);
        assert!(export_latest(
            &root,
            &f.genesis,
            &f.roster,
            head.hash(),
            1,
            hash.as_bytes(),
            f.record.len() as u32,
            &out
        )
        .is_err());
        assert_eq!(read(&out, MAX_RECORD).unwrap(), f.record);
        assert_eq!(read(&path(&root, 1), MAX_ENTRY).unwrap(), saved);
        assert_eq!(
            load(&root, &f.genesis, &f.roster, head.hash())
                .unwrap()
                .sequence(),
            1
        );
    }

    #[test]
    fn export_rejects_bad_pins_corruption_and_journal_destination() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("journal");
        let out = dir.path().join("returned.dhdr");
        let f = Fixture::new();
        init(&root, &f.genesis).unwrap();
        let head = f.append(&root, 150).unwrap();
        let hash = blake3::hash(&f.record);
        let len = f.record.len() as u32;
        for (pin, seq, digest, size) in [
            (*f.genesis.hash(), 1, *hash.as_bytes(), len),
            (*head.hash(), 2, *hash.as_bytes(), len),
            (*head.hash(), 1, [9; 32], len),
            (*head.hash(), 1, *hash.as_bytes(), len + 1),
        ] {
            assert!(
                export_latest(&root, &f.genesis, &f.roster, &pin, seq, &digest, size, &out)
                    .is_err()
            );
            assert!(!out.exists());
        }
        let inside = root.join("unexpected.dhdr");
        assert!(export_latest(
            &root,
            &f.genesis,
            &f.roster,
            head.hash(),
            1,
            hash.as_bytes(),
            len,
            &inside
        )
        .is_err());
        assert!(!inside.exists());
        let file = path(&root, 1);
        let mut bytes = read(&file, MAX_ENTRY).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&file, &bytes).unwrap();
        assert!(export_latest(
            &root,
            &f.genesis,
            &f.roster,
            head.hash(),
            1,
            hash.as_bytes(),
            len,
            &out
        )
        .is_err());
        assert!(!out.exists());
    }

    #[test]
    fn simultaneous_competing_operations_have_one_winner() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("journal");
        let f = Fixture::new();
        init(&root, &f.genesis).unwrap();
        let mut second = Fixture::new();
        second.record[88] ^= 1;
        second.operation = replica_operation::issue(
            &second.genesis,
            &second.roster,
            &second.input(),
            110,
            200,
            &second.key,
        )
        .unwrap();
        let barrier = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|s| {
            let a = s.spawn(|| {
                barrier.wait();
                f.append(&root, 150)
            });
            let b = s.spawn(|| {
                barrier.wait();
                second.append(&root, 150)
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        let winner = if a.is_ok() {
            f.committed_hash()
        } else {
            second.committed_hash()
        };
        assert_eq!(
            load(&root, &f.genesis, &f.roster, &winner)
                .unwrap()
                .sequence(),
            1
        );
    }

    #[test]
    fn corruption_gap_rollback_and_unexpected_files_fail_closed() {
        let dir = crate::owner_file_access::private_test_dir();
        let root = dir.path().join("journal");
        let f = Fixture::new();
        init(&root, &f.genesis).unwrap();
        let next = f.append(&root, 150).unwrap();
        let file = path(&root, 1);
        let mut bytes = read(&file, MAX_ENTRY).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&file, &bytes).unwrap();
        assert!(load(&root, &f.genesis, &f.roster, next.hash()).is_err());
        std::fs::rename(&file, path(&root, 2)).unwrap();
        assert!(load(&root, &f.genesis, &f.roster, next.hash()).is_err());
        std::fs::remove_file(path(&root, 2)).unwrap();
        assert!(load(&root, &f.genesis, &f.roster, next.hash()).is_err());
        std::fs::write(root.join("orphan"), b"x").unwrap();
        assert!(load(&root, &f.genesis, &f.roster, f.genesis.hash()).is_err());
    }

    #[test]
    fn malformed_package_lengths_never_panic_or_parse() {
        let f = Fixture::new();
        let bytes = encode(&f.operation, &f.grant, &f.record).unwrap();
        for i in 0..bytes.len() {
            assert!(decode(&bytes[..i]).is_err());
        }
        let mut altered = bytes.clone();
        altered[6..10].fill(255);
        assert!(decode(&altered).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(decode(&extra).is_err());
    }

    const CHILD: &str = "DH_REPLICA_JOURNAL_TEST_CHILD";
    #[test]
    fn crash_child() {
        let Some(root) = std::env::var_os(CHILD) else {
            return;
        };
        let f = Fixture::new();
        f.append(Path::new(&root), 150).unwrap();
        panic!("child did not reach crash checkpoint");
    }

    #[test]
    fn abrupt_exit_never_publishes_partial_entry_and_reopen_is_fail_closed() {
        for stage in [
            "temporary_created",
            "partial_write",
            "data_synced",
            "published",
            "temporary_removed",
            "completed",
        ] {
            let dir = crate::owner_file_access::private_test_dir();
            let root = dir.path().join("journal");
            let f = Fixture::new();
            init(&root, &f.genesis).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "replica_journal::tests::crash_child",
                    "--nocapture",
                ])
                .env(CHILD, &root)
                .env("DH_OWNER_TEST_CRASH_STAGE", stage)
                .env("DH_OWNER_TEST_CRASH_TARGET", &root)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(86), "{stage}");
            let final_path = path(&root, 1);
            let published = matches!(stage, "published" | "temporary_removed" | "completed");
            assert_eq!(final_path.exists(), published, "{stage}");
            if published {
                assert_eq!(
                    read(&final_path, MAX_ENTRY).unwrap(),
                    encode(&f.operation, &f.grant, &f.record).unwrap()
                );
            }
            // Unpublished orphans (and Unix's extra hard-link name at
            // "published") are not silently cleaned or promoted.
            let orphan = !published || (!cfg!(windows) && stage == "published");
            assert!(load(&root, &f.genesis, &f.roster, f.genesis.hash()).is_err());
            if published && !orphan {
                assert_eq!(
                    load(&root, &f.genesis, &f.roster, &f.committed_hash())
                        .unwrap()
                        .sequence(),
                    1
                );
            } else {
                assert!(load(&root, &f.genesis, &f.roster, &f.committed_hash()).is_err());
            }
            assert!(f.append(&root, 150).is_err());
        }
    }
}
