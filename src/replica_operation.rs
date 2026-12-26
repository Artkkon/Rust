//! Experimental owner-authorized immutable payload transfers.
//! Not a writer delegation, network protocol or storage transaction.
use crate::dhdr_format;
use crate::replica_grant::Permission;
use crate::replica_membership::VerifiedMembership;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::PeerId;

const MAGIC: &[u8; 6] = b"DHOP\x00\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaOperation/payload/v1\0";
const MAX_VALIDITY: u64 = 300;
const FIXED: usize = 235;
pub(super) const MAX_BYTES: usize = FIXED + 2 * 256 + 64;

#[derive(Clone, Copy)]
pub(super) struct Policy {
    pub(super) profile: u8,
    pub(super) manifest: [u8; 32],
    pub(super) envelope: [u8; 32],
}

/// A local sequence for one replica, exact roster and key/manifest context.
/// Never initialize from a received operation, or reset after restart.
#[derive(Clone)]
pub(super) struct Head {
    workload: [u8; 32],
    key_epoch: u32,
    membership: [u8; 32],
    replica_epoch: u32,
    receiver: PeerId,
    policy: Policy,
    sequence: u64,
    hash: [u8; 32],
}

pub(super) struct Transfer<'a> {
    pub(super) sender: &'a PeerId,
    pub(super) permission: Permission,
    pub(super) grant: &'a [u8],
    pub(super) record: &'a [u8],
}

impl Head {
    /// Explicit new stream setup only, with independently pinned inputs.
    pub(super) fn initial(
        membership: &VerifiedMembership,
        receiver: PeerId,
        policy: Policy,
    ) -> Result<Self, &'static str> {
        if policy.profile > 2 || policy.manifest == [0; 32] || policy.envelope == [0; 32] {
            return Err("invalid replica payload policy");
        }
        // At least one storage permission must be authorized for the target.
        if membership
            .grant_scope(&receiver, Permission::Store)
            .is_err()
            && membership
                .grant_scope(&receiver, Permission::CatchUp)
                .is_err()
        {
            return Err("receiver is not an approved replica");
        }
        let context = membership.context();
        let mut h = blake3::Hasher::new();
        h.update(b"DecentralHost/ReplicaOperation/genesis/v1\0");
        h.update(&context.workload);
        h.update(&context.key_epoch.to_be_bytes());
        h.update(&context.replica_epoch.to_be_bytes());
        h.update(membership.hash());
        h.update(&[policy.profile]);
        h.update(&policy.manifest);
        h.update(&policy.envelope);
        h.update(&receiver.to_bytes());
        Ok(Self {
            workload: context.workload,
            key_epoch: context.key_epoch,
            membership: *membership.hash(),
            replica_epoch: context.replica_epoch,
            receiver,
            policy,
            sequence: 0,
            hash: *h.finalize().as_bytes(),
        })
    }

    pub(super) fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn check_genesis(
        &self,
        membership: &VerifiedMembership,
    ) -> Result<(), &'static str> {
        let expected = Self::initial(membership, self.receiver, self.policy)?;
        if self.sequence != 0 || self.hash != expected.hash {
            return Err("journal genesis differs from approved membership");
        }
        Ok(())
    }

    fn body(
        &self,
        membership: &VerifiedMembership,
        input: &Transfer<'_>,
        not_before: u64,
        expires: u64,
        now: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let context = membership.context();
        if self.workload != context.workload
            || self.key_epoch != context.key_epoch
            || self.replica_epoch != context.replica_epoch
            || &self.membership != membership.hash()
            || input.sender == &self.receiver
        {
            return Err("operation does not match pinned replica stream");
        }
        if not_before == 0
            || now < not_before
            || now >= expires
            || expires
                .checked_sub(not_before)
                .filter(|n| (1..=MAX_VALIDITY).contains(n))
                .is_none()
        {
            return Err("replica operation expired or invalid validity");
        }
        // Here the receiver is the locally pinned destination, not the
        // remote sender. Its identity is checked again by verify below.
        membership.verify_grant(input.grant, &self.receiver, input.permission, now)?;
        dhdr_format::validate_payload(input.record)?;
        let record = input.record;
        if record[6..38] != self.workload
            || record[38..46] != u64::from(self.key_epoch).to_be_bytes()
            || record[46] != self.policy.profile
            || record[47..79] != self.policy.manifest
            || record[120..152] != self.policy.envelope
        {
            return Err("replica payload differs from independently pinned policy");
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or("replica operation sequence exhausted")?;
        let mut bytes = Vec::with_capacity(FIXED + 2 * 256);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.workload);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.replica_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.membership);
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&self.hash);
        bytes.push(input.permission as u8);
        bytes.extend_from_slice(&not_before.to_be_bytes());
        bytes.extend_from_slice(&expires.to_be_bytes());
        bytes.extend_from_slice(blake3::hash(input.grant).as_bytes());
        bytes.extend_from_slice(blake3::hash(record).as_bytes());
        bytes.extend_from_slice(&(record.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&record[88..120]);
        for peer in [input.sender, &self.receiver] {
            let encoded = peer.to_bytes();
            let len = u8::try_from(encoded.len()).map_err(|_| "invalid replica operation peer")?;
            if len == 0 {
                return Err("empty replica operation peer");
            }
            bytes.push(len);
            bytes.extend_from_slice(&encoded);
        }
        Ok(bytes)
    }
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(DOMAIN.len() + body.len());
    result.extend_from_slice(DOMAIN);
    result.extend_from_slice(body);
    result
}

/// Owner approves the exact sender, ciphertext and next sequence.
/// This does not give the sender the owner's signing key or a DEK.
pub(super) fn issue(
    head: &Head,
    membership: &VerifiedMembership,
    input: &Transfer<'_>,
    now: u64,
    expires: u64,
    key: &SigningKey,
) -> Result<Vec<u8>, &'static str> {
    if key.verifying_key().as_bytes() != membership.authority() {
        return Err("replica operation signing key mismatch");
    }
    let mut bytes = head.body(membership, input, now, expires, now)?;
    let signature = key.sign(&transcript(&bytes));
    bytes.extend_from_slice(&signature.to_bytes());
    Ok(bytes)
}

/// Verify an inbound transfer. input.sender MUST be the authenticated
/// Noise peer, local_peer MUST be the receiving node's actual identity.
/// Current roster, policy, head and time must be independently trusted.
/// Returns a proposed next head, not permission to commit without an
/// atomic compare-and-swap of head and ciphertext. Reusing the old head
/// allows verification again; this is intentionally a pure primitive.
pub(super) fn verify(
    head: &Head,
    membership: &VerifiedMembership,
    input: &Transfer<'_>,
    local_peer: &PeerId,
    now: u64,
    bytes: &[u8],
) -> Result<Head, &'static str> {
    if local_peer != &head.receiver
        || bytes.len() <= FIXED + 64
        || bytes.len() > MAX_BYTES
        || !bytes.starts_with(MAGIC)
    {
        return Err("invalid replica operation destination or format");
    }
    let start = u64::from_be_bytes(bytes[119..127].try_into().unwrap());
    let expires = u64::from_be_bytes(bytes[127..135].try_into().unwrap());
    let end = bytes.len() - 64;
    let expected = head.body(membership, input, start, expires, now)?;
    if expected.as_slice() != &bytes[..end] {
        return Err("replica operation differs from approved next state or transfer");
    }
    let key = VerifyingKey::from_bytes(membership.authority())
        .map_err(|_| "invalid replica operation key")?;
    if key.is_weak() {
        return Err("weak replica operation key");
    }
    let signature = Signature::from_bytes(bytes[end..].try_into().unwrap());
    key.verify_strict(&transcript(&expected), &signature)
        .map_err(|_| "invalid replica operation signature")?;
    let mut next = head.clone();
    next.sequence = head
        .sequence
        .checked_add(1)
        .ok_or("replica operation sequence exhausted")?;
    next.hash = *blake3::hash(bytes).as_bytes();
    Ok(next)
}

/// Historical integrity only: recover the signed sender and permission,
/// verify at the signed start time, never authorize live network operations.
/// Exact stored bytes must chain to an independently trusted current pin.
/// This does not prove the actual past arrival time or Noise connection.
/// The returned sender and permission come from the verified signed operation.
pub(super) fn verify_history(
    head: &Head,
    membership: &VerifiedMembership,
    operation: &[u8],
    grant: &[u8],
    record: &[u8],
) -> Result<(Head, PeerId, Permission), &'static str> {
    if operation.len() <= FIXED + 64 || operation.len() > MAX_BYTES || !operation.starts_with(MAGIC)
    {
        return Err("invalid historical replica operation");
    }
    let permission = match operation[118] {
        1 => Permission::Store,
        2 => Permission::CatchUp,
        _ => return Err("invalid historical permission"),
    };
    let len = operation[FIXED] as usize;
    let sender_bytes = operation
        .get(FIXED + 1..FIXED + 1 + len)
        .ok_or("truncated historical sender")?;
    let sender = PeerId::from_bytes(sender_bytes).map_err(|_| "invalid historical sender")?;
    let start = u64::from_be_bytes(operation[119..127].try_into().unwrap());
    let input = Transfer {
        sender: &sender,
        permission,
        grant,
        record,
    };
    let next = verify(head, membership, &input, &head.receiver, start, operation)?;
    Ok((next, sender, permission))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica_grant;
    use crate::replica_membership::{self, Context, Member};
    use libp2p::identity::Keypair;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }
    fn roster(key: &SigningKey, receiver: PeerId, epoch: u32) -> VerifiedMembership {
        let context = Context {
            workload: [1; 32],
            key_epoch: 1,
            replica_epoch: epoch,
        };
        let bytes = replica_membership::issue(
            &context,
            &[Member {
                peer: receiver,
                store: true,
                catch_up: true,
            }],
            key,
        )
        .unwrap();
        VerifiedMembership::verify(
            &bytes,
            context,
            blake3::hash(&bytes).as_bytes(),
            key.verifying_key().as_bytes(),
        )
        .unwrap()
    }
    fn payload() -> Vec<u8> {
        let mut record = vec![0; dhdr_format::HEADER_LEN + 16];
        record[..6].copy_from_slice(dhdr_format::MAGIC);
        record[6..38].fill(1);
        record[38..46].copy_from_slice(&1u64.to_be_bytes());
        record[47..79].fill(2);
        record[79] = 1;
        record[88..120].fill(4);
        record[120..152].fill(3);
        record
    }
    struct Fixture {
        key: SigningKey,
        sender: PeerId,
        receiver: PeerId,
        roster: VerifiedMembership,
        head: Head,
        grant: Vec<u8>,
        record: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            let key = SigningKey::generate(&mut rand_crypto::rng());
            let receiver = peer();
            let roster = roster(&key, receiver, 1);
            let head = Head::initial(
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
            Self {
                key,
                sender: peer(),
                receiver,
                roster,
                head,
                grant,
                record: payload(),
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
        fn signed(&self) -> Vec<u8> {
            issue(&self.head, &self.roster, &self.input(), 110, 200, &self.key).unwrap()
        }
        fn check(&self, bytes: &[u8]) -> Result<Head, &'static str> {
            verify(
                &self.head,
                &self.roster,
                &self.input(),
                &self.receiver,
                150,
                bytes,
            )
        }
    }

    #[test]
    fn exact_chain_rejects_replayed_or_competing_operation_against_advanced_head() {
        let f = Fixture::new();
        let first = f.signed();
        let next = f.check(&first).unwrap();
        assert_eq!(next.sequence(), 1);
        assert_eq!(next.hash(), blake3::hash(&first).as_bytes());
        assert!(verify(&next, &f.roster, &f.input(), &f.receiver, 150, &first).is_err());
        let mut other = f.record.clone();
        other[88] ^= 1;
        let input = Transfer {
            record: &other,
            ..f.input()
        };
        let competing = issue(&f.head, &f.roster, &input, 110, 200, &f.key).unwrap();
        assert!(verify(&next, &f.roster, &input, &f.receiver, 150, &competing).is_err());
        let second = issue(&next, &f.roster, &input, 150, 200, &f.key).unwrap();
        assert_eq!(
            verify(&next, &f.roster, &input, &f.receiver, 150, &second)
                .unwrap()
                .sequence(),
            2
        );
        assert!(f.check(&second).is_err());
    }

    #[test]
    fn authenticated_sender_destination_grant_and_record_are_bound() {
        let f = Fixture::new();
        let bytes = f.signed();
        let outsider = peer();
        let input = Transfer {
            sender: &outsider,
            ..f.input()
        };
        assert!(verify(&f.head, &f.roster, &input, &f.receiver, 150, &bytes).is_err());
        assert!(verify(&f.head, &f.roster, &f.input(), &outsider, 150, &bytes).is_err());
        let other_grant = replica_grant::issue(
            &f.roster
                .grant_scope(&f.receiver, Permission::Store)
                .unwrap(),
            100,
            251,
            &f.key,
        )
        .unwrap();
        let input = Transfer {
            grant: &other_grant,
            ..f.input()
        };
        assert!(verify(&f.head, &f.roster, &input, &f.receiver, 150, &bytes).is_err());
        let input = Transfer {
            permission: Permission::CatchUp,
            ..f.input()
        };
        assert!(verify(&f.head, &f.roster, &input, &f.receiver, 150, &bytes).is_err());
        let mut record = f.record.clone();
        *record.last_mut().unwrap() ^= 1;
        let input = Transfer {
            record: &record,
            ..f.input()
        };
        assert!(verify(&f.head, &f.roster, &input, &f.receiver, 150, &bytes).is_err());
    }

    #[test]
    fn policy_and_current_membership_are_required_even_for_owner_signatures() {
        let f = Fixture::new();
        let bytes = f.signed();
        for offset in [6, 45, 46, 47, 79, 80, 88, 120, 199] {
            let mut record = f.record.clone();
            record[offset] ^= 1;
            let input = Transfer {
                record: &record,
                ..f.input()
            };
            // Record ID may change, provided the operation is newly authorized.
            if offset != 88 {
                // A nonce/length byte at 199 changes framing, not just policy.
                assert!(issue(&f.head, &f.roster, &input, 110, 200, &f.key).is_err());
            }
            assert!(verify(&f.head, &f.roster, &input, &f.receiver, 150, &bytes).is_err());
        }
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let new = roster(&key, f.receiver, 2);
        assert!(verify(&f.head, &new, &f.input(), &f.receiver, 150, &bytes).is_err());
        assert!(issue(&f.head, &f.roster, &f.input(), 110, 200, &key).is_err());
    }

    #[test]
    fn both_expiry_windows_and_sequence_overflow_are_checked() {
        let f = Fixture::new();
        let bytes = f.signed();
        for now in [0, 109, 200, 250, u64::MAX] {
            assert!(verify(&f.head, &f.roster, &f.input(), &f.receiver, now, &bytes).is_err());
        }
        assert!(verify(&f.head, &f.roster, &f.input(), &f.receiver, 110, &bytes).is_ok());
        let long = issue(&f.head, &f.roster, &f.input(), 110, 300, &f.key).unwrap();
        assert!(verify(&f.head, &f.roster, &f.input(), &f.receiver, 250, &long).is_err());
        assert!(issue(&f.head, &f.roster, &f.input(), 110, 411, &f.key).is_err());
        let mut head = f.head.clone();
        head.sequence = u64::MAX;
        assert!(issue(&head, &f.roster, &f.input(), 110, 200, &f.key).is_err());
    }

    #[test]
    fn exact_encoding_and_signature_reject_mutations_and_truncations() {
        let f = Fixture::new();
        let bytes = f.signed();
        for i in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[i] ^= 1;
            assert!(f.check(&changed).is_err());
            assert!(f.check(&bytes[..i]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(f.check(&extra).is_err());
        assert!(f.check(&vec![0; MAX_BYTES + 1]).is_err());
    }
}
