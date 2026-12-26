//! Experimental owner-authorized membership transitions and a private local
//! append-only journal. This is not distributed consensus or writer fencing.
use crate::replica_membership::{Context, VerifiedMembership};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 6] = b"DHMT\x00\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaMembershipTransition/signature/v1\0";
const BODY: usize = 178;
const CERT: usize = BODY + 128;
const MAX_PACKAGE: usize = CERT + crate::replica_membership::MAX_BYTES;
// Bound the experimental journal to 256 transitions, not a production retention policy.
const MAX_EPOCH: u32 = 257;

fn body(old: &VerifiedMembership, next: &VerifiedMembership) -> Result<Vec<u8>, &'static str> {
    let a = old.context();
    let b = next.context();
    if a.workload != b.workload
        || a.key_epoch != b.key_epoch
        || a.replica_epoch.checked_add(1) != Some(b.replica_epoch)
        || old.authority() == next.authority()
        || old.hash() == next.hash()
    {
        return Err("invalid membership successor");
    }
    let mut bytes = Vec::with_capacity(BODY);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&a.workload);
    bytes.extend_from_slice(&a.key_epoch.to_be_bytes());
    bytes.extend_from_slice(&a.replica_epoch.to_be_bytes());
    bytes.extend_from_slice(&b.replica_epoch.to_be_bytes());
    bytes.extend_from_slice(old.hash());
    bytes.extend_from_slice(next.hash());
    bytes.extend_from_slice(old.authority());
    bytes.extend_from_slice(next.authority());
    Ok(bytes)
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(DOMAIN.len() + body.len());
    result.extend_from_slice(DOMAIN);
    result.extend_from_slice(body);
    result
}

fn verify_signature(key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "invalid transition key")?;
    if key.is_weak() {
        return Err("weak transition key");
    }
    let sig = Signature::from_bytes(
        signature
            .try_into()
            .map_err(|_| "invalid transition signature length")?,
    );
    key.verify_strict(message, &sig)
        .map_err(|_| "invalid transition signature")
}

/// Both owner-derived keys must correspond to the verified snapshots.
/// A proposal is not an activation or evidence of replica readiness.
#[allow(dead_code)] // laboratory issuance path, exercised by owner tests and future activation
pub(super) fn issue(
    old: &VerifiedMembership,
    next: &VerifiedMembership,
    next_bytes: &[u8],
    old_key: &SigningKey,
    next_key: &SigningKey,
) -> Result<Vec<u8>, &'static str> {
    if old.authority() != old_key.verifying_key().as_bytes()
        || next.authority() != next_key.verifying_key().as_bytes()
        || next_bytes.len() > crate::replica_membership::MAX_BYTES
        || blake3::hash(next_bytes).as_bytes() != next.hash()
    {
        return Err("transition signing keys or roster bytes mismatch");
    }
    let mut bytes = body(old, next)?;
    let message = transcript(&bytes);
    bytes.extend_from_slice(&old_key.sign(&message).to_bytes());
    bytes.extend_from_slice(&next_key.sign(&message).to_bytes());
    bytes.extend_from_slice(next_bytes);
    verify(old, &bytes)?;
    Ok(bytes)
}

/// The old snapshot must be independently authenticated and current.
/// The old signature delegates to the next authority; the next signature
/// proves possession, not independent agreement or recovery derivation.
pub(super) fn verify(
    old: &VerifiedMembership,
    bytes: &[u8],
) -> Result<VerifiedMembership, &'static str> {
    if bytes.len() <= CERT || bytes.len() > MAX_PACKAGE || !bytes.starts_with(MAGIC) {
        return Err("invalid membership transition size or version");
    }
    let a = old.context();
    let next_epoch = a
        .replica_epoch
        .checked_add(1)
        .ok_or("membership epoch exhausted")?;
    if next_epoch > 0x7fff_ffff
        || bytes[6..38] != a.workload
        || bytes[38..42] != a.key_epoch.to_be_bytes()
        || bytes[42..46] != a.replica_epoch.to_be_bytes()
        || bytes[46..50] != next_epoch.to_be_bytes()
        || &bytes[50..82] != old.hash().as_slice()
        || &bytes[114..146] != old.authority().as_slice()
    {
        return Err("membership transition does not extend trusted predecessor");
    }
    let message = transcript(&bytes[..BODY]);
    verify_signature(old.authority(), &message, &bytes[BODY..BODY + 64])?;
    let next_hash: [u8; 32] = bytes[82..114].try_into().unwrap();
    let next_authority: [u8; 32] = bytes[146..178].try_into().unwrap();
    verify_signature(&next_authority, &message, &bytes[BODY + 64..CERT])?;
    let next = VerifiedMembership::verify(
        &bytes[CERT..],
        Context {
            replica_epoch: next_epoch,
            ..a
        },
        &next_hash,
        &next_authority,
    )?;
    if body(old, &next)?.as_slice() != &bytes[..BODY] {
        return Err("invalid canonical membership transition");
    }
    Ok(next)
}

fn path(root: &Path, epoch: u32) -> PathBuf {
    root.join(format!("{epoch:08x}.dhmt"))
}

fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((MAX_PACKAGE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read membership transition")?;
    if bytes.len() > MAX_PACKAGE {
        return Err("membership transition exceeds size limit");
    }
    Ok(bytes)
}

/// A dedicated existing private directory for one workload, one genesis
/// (epoch 1), and one key epoch. No automatic trust bootstrap, truncation,
/// selection of a newer pin or repair. Use a quiescent directory for reads.
/// Same-account and privileged filesystem mutation are outside this model.
pub(super) fn load(
    root: &Path,
    genesis: &VerifiedMembership,
    expected: &[u8; 32],
) -> Result<VerifiedMembership, &'static str> {
    if genesis.context().replica_epoch != 1 {
        return Err("membership genesis must be epoch one");
    }
    let _guard = crate::owner_file_access::check_private_parent(&root.join("membership-probe"))?;
    let mut epochs = Vec::new();
    for (index, item) in std::fs::read_dir(root)
        .map_err(|_| "cannot enumerate membership journal")?
        .enumerate()
    {
        if index >= (MAX_EPOCH - 1) as usize {
            return Err("membership journal exceeds entry limit");
        }
        let name = item
            .map_err(|_| "cannot inspect membership journal")?
            .file_name();
        let name = name.to_str().ok_or("invalid membership journal filename")?;
        let digits = name
            .strip_suffix(".dhmt")
            .ok_or("unexpected membership journal entry")?;
        let epoch =
            u32::from_str_radix(digits, 16).map_err(|_| "invalid membership journal epoch")?;
        if !(2..=MAX_EPOCH).contains(&epoch) || digits != format!("{epoch:08x}") {
            return Err("noncanonical membership journal epoch");
        }
        epochs.push(epoch);
    }
    epochs.sort_unstable();
    let mut head = genesis.clone();
    for epoch in epochs {
        if head.context().replica_epoch.checked_add(1) != Some(epoch) {
            return Err("gap in membership journal");
        }
        head = verify(&head, &read(&path(root, epoch))?)?;
    }
    if head.hash() != expected {
        return Err("membership head differs from independently trusted pin");
    }
    Ok(head)
}

/// Exclusive next-epoch publication prevents two competing local appends
/// from winning the same filename. A returned error may follow publication:
/// reconcile the independently trusted pin offline; never blindly retry with
/// a pin computed from the directory. This is not atomic pin advancement.
#[allow(dead_code)] // local journal writer is not connected to a production admission path
pub(super) fn append(
    root: &Path,
    genesis: &VerifiedMembership,
    expected: &[u8; 32],
    package: &[u8],
) -> Result<VerifiedMembership, &'static str> {
    let head = load(root, genesis, expected)?;
    let next = verify(&head, package)?;
    if next.context().replica_epoch > MAX_EPOCH {
        return Err("membership journal epoch limit");
    }
    let destination = path(root, next.context().replica_epoch);
    crate::owner_file_access::publish_new_private(&destination, package)?;
    if read(&destination)? != package {
        return Err("published membership transition mismatch");
    }
    load(root, genesis, next.hash())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica_grant::{self, Permission};
    use crate::replica_membership::{self, Member};
    use libp2p::identity::Keypair;

    fn key() -> SigningKey {
        SigningKey::generate(&mut rand_crypto::rng())
    }
    fn roster(
        epoch: u32,
        key_epoch: u32,
        key: &SigningKey,
    ) -> (VerifiedMembership, Vec<u8>, libp2p::PeerId) {
        let context = Context {
            workload: [7; 32],
            key_epoch,
            replica_epoch: epoch,
        };
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let bytes = replica_membership::issue(
            &context,
            &[Member {
                peer,
                store: true,
                catch_up: true,
            }],
            key,
        )
        .unwrap();
        let verified = VerifiedMembership::verify(
            &bytes,
            context,
            blake3::hash(&bytes).as_bytes(),
            key.verifying_key().as_bytes(),
        )
        .unwrap();
        (verified, bytes, peer)
    }

    #[test]
    fn exact_successor_requires_both_signatures_and_rejects_old_grant() {
        let a = key();
        let b = key();
        let (old, _, peer) = roster(1, 1, &a);
        let (next, bytes, new_peer) = roster(2, 1, &b);
        let grant = replica_grant::issue(
            &old.grant_scope(&peer, Permission::Store).unwrap(),
            100,
            200,
            &a,
        )
        .unwrap();
        let package = issue(&old, &next, &bytes, &a, &b).unwrap();
        let verified = verify(&old, &package).unwrap();
        assert_eq!(verified.hash(), next.hash());
        assert!(verified
            .verify_grant(&grant, &peer, Permission::Store, 150)
            .is_err());
        let grant = replica_grant::issue(
            &verified.grant_scope(&new_peer, Permission::Store).unwrap(),
            100,
            200,
            &b,
        )
        .unwrap();
        verified
            .verify_grant(&grant, &new_peer, Permission::Store, 150)
            .unwrap();
        assert!(verify(&verified, &package).is_err());
        assert!(issue(&old, &next, &bytes, &b, &a).is_err());
        for i in [BODY, BODY + 64] {
            let mut altered = package.clone();
            altered[i] ^= 1;
            assert!(verify(&old, &altered).is_err());
        }
    }

    #[test]
    fn reject_skipped_epoch_key_epoch_change_same_key_and_fork() {
        let a = key();
        let b = key();
        let (old, _, _) = roster(1, 1, &a);
        for (epoch, ke, k) in [(3, 1, &b), (2, 2, &b), (2, 1, &a), (1, 1, &b)] {
            let (next, bytes, _) = roster(epoch, ke, k);
            assert!(issue(&old, &next, &bytes, &a, k).is_err());
        }
        let (next, bytes, _) = roster(2, 1, &b);
        let package = issue(&old, &next, &bytes, &a, &b).unwrap();
        let (fork, _, _) = roster(1, 1, &a);
        assert!(verify(&fork, &package).is_err());
        let (_, wrong, _) = roster(2, 1, &b);
        assert!(issue(&old, &next, &wrong, &a, &b).is_err());
    }

    #[test]
    fn all_single_byte_mutations_and_truncations_rejected() {
        let a = key();
        let b = key();
        let (old, _, _) = roster(1, 1, &a);
        let (next, bytes, _) = roster(2, 1, &b);
        let package = issue(&old, &next, &bytes, &a, &b).unwrap();
        for i in 0..package.len() {
            let mut altered = package.clone();
            altered[i] ^= 1;
            assert!(verify(&old, &altered).is_err());
            assert!(verify(&old, &package[..i]).is_err());
        }
        let mut extra = package;
        extra.push(0);
        assert!(verify(&old, &extra).is_err());
    }

    #[test]
    fn journal_reopens_rejects_stale_pin_and_competing_append() {
        let dir = crate::owner_file_access::private_test_dir();
        let a = key();
        let b = key();
        let c = key();
        let (old, _, _) = roster(1, 1, &a);
        let (next, bytes, _) = roster(2, 1, &b);
        let (other, other_bytes, _) = roster(2, 1, &b);
        let package = issue(&old, &next, &bytes, &a, &b).unwrap();
        let competing = issue(&old, &other, &other_bytes, &a, &b).unwrap();
        load(dir.path(), &old, old.hash()).unwrap();
        append(dir.path(), &old, old.hash(), &package).unwrap();
        assert!(load(dir.path(), &old, old.hash()).is_err());
        assert!(append(dir.path(), &old, old.hash(), &competing).is_err());
        assert_eq!(read(&path(dir.path(), 2)).unwrap(), package);
        let (third, third_bytes, _) = roster(3, 1, &c);
        let second = issue(&next, &third, &third_bytes, &b, &c).unwrap();
        append(dir.path(), &old, next.hash(), &second).unwrap();
        assert_eq!(
            load(dir.path(), &old, third.hash()).unwrap().hash(),
            third.hash()
        );
        assert!(load(dir.path(), &old, next.hash()).is_err());
        std::fs::remove_file(path(dir.path(), 2)).unwrap();
        assert!(load(dir.path(), &old, third.hash()).is_err());
    }

    #[test]
    fn journal_rejects_corruption_unknown_entry_and_full_rollback_against_current_pin() {
        let dir = crate::owner_file_access::private_test_dir();
        let a = key();
        let b = key();
        let (old, _, _) = roster(1, 1, &a);
        let (next, bytes, _) = roster(2, 1, &b);
        let package = issue(&old, &next, &bytes, &a, &b).unwrap();
        append(dir.path(), &old, old.hash(), &package).unwrap();
        let mut damaged = package;
        damaged[BODY] ^= 1;
        std::fs::write(path(dir.path(), 2), damaged).unwrap();
        assert!(load(dir.path(), &old, next.hash()).is_err());
        std::fs::remove_file(path(dir.path(), 2)).unwrap();
        assert!(load(dir.path(), &old, next.hash()).is_err());
        std::fs::write(dir.path().join("unexpected"), b"x").unwrap();
        assert!(load(dir.path(), &old, old.hash()).is_err());
    }
}
