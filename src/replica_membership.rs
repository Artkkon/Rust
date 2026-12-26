//! Experimental owner-signed storage membership, independent of scheduler
//! state, writer fencing and readiness receipts. A verified roster is a
//! snapshot, not evidence that the caller's independent pins are current.
use crate::replica_grant::{self, Permission, Scope};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::PeerId;

const MAGIC: &[u8; 6] = b"DHRM\x00\x01";
const DOMAIN: &[u8] = b"DecentralHost/ReplicaMembership/signature/v1\0";
const HEADER: usize = 48;
const MAX_MEMBERS: usize = 1024;
const MAX_PEER: usize = 255;
const SIG_LEN: usize = 64;
pub(super) const MAX_BYTES: usize = HEADER + MAX_MEMBERS * (MAX_PEER + 2) + SIG_LEN;

#[derive(Clone, Copy)]
pub(super) struct Context {
    pub(super) workload: [u8; 32],
    pub(super) key_epoch: u32,
    pub(super) replica_epoch: u32,
}

impl Context {
    fn validate(&self) -> Result<(), &'static str> {
        if self.workload == [0; 32]
            || !(1..=0x7fff_ffff).contains(&self.key_epoch)
            || !(1..=0x7fff_ffff).contains(&self.replica_epoch)
        {
            return Err("invalid replica membership context");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct Member {
    pub(super) peer: PeerId,
    pub(super) store: bool,
    pub(super) catch_up: bool,
}

impl Member {
    fn flags(&self) -> u8 {
        u8::from(self.store) | (u8::from(self.catch_up) << 1)
    }
}

pub(super) fn body(context: &Context, members: &[Member]) -> Result<Vec<u8>, &'static str> {
    context.validate()?;
    if members.is_empty() || members.len() > MAX_MEMBERS {
        return Err("invalid replica membership count");
    }
    let mut entries: Vec<_> = members
        .iter()
        .map(|m| (m.peer.to_bytes(), m.flags()))
        .collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if entries.windows(2).any(|p| p[0].0 == p[1].0) {
        return Err("duplicate replica member");
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&context.workload);
    bytes.extend_from_slice(&context.key_epoch.to_be_bytes());
    bytes.extend_from_slice(&context.replica_epoch.to_be_bytes());
    bytes.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for (peer, flags) in entries {
        if peer.is_empty() || peer.len() > MAX_PEER || flags == 0 {
            return Err("invalid replica member");
        }
        bytes.push(peer.len() as u8);
        bytes.extend_from_slice(&peer);
        bytes.push(flags);
    }
    Ok(bytes)
}

fn transcript(body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(DOMAIN.len() + body.len());
    result.extend_from_slice(DOMAIN);
    result.extend_from_slice(body);
    result
}

/// Called by the owner-side scoped replication signer.
pub(super) fn issue(
    context: &Context,
    members: &[Member],
    key: &SigningKey,
) -> Result<Vec<u8>, &'static str> {
    let mut bytes = body(context, members)?;
    let signature = key.sign(&transcript(&bytes));
    bytes.extend_from_slice(&signature.to_bytes());
    Ok(bytes)
}

#[derive(Clone)]
pub(super) struct VerifiedMembership {
    context: Context,
    authority: [u8; 32],
    hash: [u8; 32],
    members: Vec<Member>,
}

impl VerifiedMembership {
    /// All expectations must come from independently trusted *current*
    /// state, never from the roster or a grant presented by a peer.
    pub(super) fn verify(
        bytes: &[u8],
        context: Context,
        expected_hash: &[u8; 32],
        authority: &[u8; 32],
    ) -> Result<Self, &'static str> {
        context.validate()?;
        if bytes.len() < HEADER + SIG_LEN
            || bytes.len() > MAX_BYTES
            || !bytes.starts_with(MAGIC)
            || blake3::hash(bytes).as_bytes() != expected_hash
        {
            return Err("invalid or unpinned replica membership");
        }
        if bytes[6..38] != context.workload
            || bytes[38..42] != context.key_epoch.to_be_bytes()
            || bytes[42..46] != context.replica_epoch.to_be_bytes()
        {
            return Err("replica membership differs from current context");
        }
        let count = u16::from_be_bytes(bytes[46..48].try_into().unwrap()) as usize;
        if count == 0 || count > MAX_MEMBERS {
            return Err("invalid replica membership count");
        }
        let end = bytes.len() - SIG_LEN;
        let mut rest = &bytes[HEADER..end];
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let len = *rest.first().ok_or("truncated member")? as usize;
            if len == 0 || rest.len() < len + 2 {
                return Err("truncated or empty replica peer");
            }
            let peer_bytes = &rest[1..1 + len];
            let peer = PeerId::from_bytes(peer_bytes).map_err(|_| "invalid replica peer")?;
            if peer.to_bytes().as_slice() != peer_bytes {
                return Err("noncanonical replica peer");
            }
            let flags = rest[1 + len];
            if !(1..=3).contains(&flags) {
                return Err("invalid replica permission bits");
            }
            members.push(Member {
                peer,
                store: flags & 1 != 0,
                catch_up: flags & 2 != 0,
            });
            rest = &rest[len + 2..];
        }
        if !rest.is_empty() || body(&context, &members)?.as_slice() != &bytes[..end] {
            return Err("noncanonical or duplicate replica membership");
        }
        let key =
            VerifyingKey::from_bytes(authority).map_err(|_| "invalid membership authority")?;
        if key.is_weak() {
            return Err("weak membership authority");
        }
        let signature = Signature::from_bytes(bytes[end..].try_into().unwrap());
        key.verify_strict(&transcript(&bytes[..end]), &signature)
            .map_err(|_| "invalid membership signature")?;
        Ok(Self {
            context,
            authority: *authority,
            hash: *expected_hash,
            members,
        })
    }

    /// Read-only canonical roster; only verified membership exposes members.
    pub(super) fn members(&self) -> &[Member] {
        &self.members
    }

    pub(super) fn context(&self) -> Context {
        self.context
    }
    pub(super) fn authority(&self) -> &[u8; 32] {
        &self.authority
    }
    pub(super) fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    pub(super) fn grant_scope(
        &self,
        peer: &PeerId,
        permission: Permission,
    ) -> Result<Scope, &'static str> {
        let member = self
            .members
            .iter()
            .find(|m| &m.peer == peer)
            .ok_or("peer is outside current replica membership")?;
        if !match permission {
            Permission::Store => member.store,
            Permission::CatchUp => member.catch_up,
        } {
            return Err("permission is outside current replica membership");
        }
        Ok(Scope {
            workload: self.context.workload,
            key_epoch: self.context.key_epoch,
            replica_epoch: self.context.replica_epoch,
            membership: self.hash,
            replica: *peer,
            permission,
        })
    }

    /// The caller must refresh/reverify the snapshot at the operation boundary.
    /// The peer is the actual Noise-authenticated replica, not a supplied ID.
    pub(super) fn verify_grant(
        &self,
        grant: &[u8],
        peer: &PeerId,
        permission: Permission,
        now: u64,
    ) -> Result<(), &'static str> {
        let scope = self.grant_scope(peer, permission)?;
        replica_grant::verify(grant, &scope, peer, &self.authority, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }
    fn key() -> SigningKey {
        SigningKey::generate(&mut rand_crypto::rng())
    }
    fn pin(bytes: &[u8]) -> [u8; 32] {
        *blake3::hash(bytes).as_bytes()
    }
    fn context() -> Context {
        Context {
            workload: [1; 32],
            key_epoch: 2,
            replica_epoch: 3,
        }
    }
    fn members() -> Vec<Member> {
        (0..5)
            .map(|i| Member {
                peer: peer(),
                store: true,
                catch_up: i != 0,
            })
            .collect()
    }
    fn checked(bytes: &[u8], ctx: Context, key: &SigningKey) -> VerifiedMembership {
        VerifiedMembership::verify(bytes, ctx, &pin(bytes), &key.verifying_key().to_bytes())
            .unwrap()
    }

    #[test]
    fn five_members_canonical_order_and_scoped_permissions() {
        let ctx = context();
        let key = key();
        let mut members = members();
        let bytes = issue(&ctx, &members, &key).unwrap();
        let restricted = members[0].peer;
        members.reverse();
        assert_eq!(issue(&ctx, &members, &key).unwrap(), bytes);
        let roster = checked(&bytes, ctx, &key);
        for member in &members {
            let scope = roster.grant_scope(&member.peer, Permission::Store).unwrap();
            let grant = replica_grant::issue(&scope, 100, 200, &key).unwrap();
            roster
                .verify_grant(&grant, &member.peer, Permission::Store, 150)
                .unwrap();
            assert!(roster
                .verify_grant(&grant, &member.peer, Permission::Store, 200)
                .is_err());
            assert!(roster
                .verify_grant(&grant, &peer(), Permission::Store, 150)
                .is_err());
        }
        assert!(roster
            .grant_scope(&restricted, Permission::CatchUp)
            .is_err());
        assert!(roster.grant_scope(&peer(), Permission::Store).is_err());
    }

    #[test]
    fn same_epoch_alternative_roster_and_removed_peer_cannot_use_old_grant() {
        let ctx = context();
        let key = key();
        let mut members = members();
        let old = issue(&ctx, &members, &key).unwrap();
        let old_roster = checked(&old, ctx, &key);
        let removed = members.remove(0).peer;
        let retained = members[0].peer;
        let removed_grant = replica_grant::issue(
            &old_roster.grant_scope(&removed, Permission::Store).unwrap(),
            100,
            200,
            &key,
        )
        .unwrap();
        let retained_grant = replica_grant::issue(
            &old_roster
                .grant_scope(&retained, Permission::Store)
                .unwrap(),
            100,
            200,
            &key,
        )
        .unwrap();
        let alternative = issue(&ctx, &members, &key).unwrap();
        assert!(VerifiedMembership::verify(
            &old,
            ctx,
            &pin(&alternative),
            &key.verifying_key().to_bytes()
        )
        .is_err());
        let next_ctx = Context {
            replica_epoch: 4,
            ..ctx
        };
        let next_key = SigningKey::generate(&mut rand_crypto::rng());
        let next = issue(&next_ctx, &members, &next_key).unwrap();
        let roster = checked(&next, next_ctx, &next_key);
        assert!(roster
            .verify_grant(&removed_grant, &removed, Permission::Store, 150)
            .is_err());
        assert!(roster
            .verify_grant(&retained_grant, &retained, Permission::Store, 150)
            .is_err());
        assert!(VerifiedMembership::verify(
            &old,
            next_ctx,
            &pin(&old),
            &key.verifying_key().to_bytes()
        )
        .is_err());
        // A competing snapshot with the same epoch is not interchangeable.
        let alternate = checked(&alternative, ctx, &key);
        assert!(alternate
            .verify_grant(&retained_grant, &retained, Permission::Store, 150)
            .is_err());
    }

    #[test]
    fn malformed_and_tampered_records_rejected_even_with_recomputed_hash() {
        let ctx = context();
        let key = key();
        let bytes = issue(&ctx, &members(), &key).unwrap();
        let public = key.verifying_key().to_bytes();
        for i in 0..bytes.len() {
            let mut altered = bytes.clone();
            altered[i] ^= 1;
            assert!(VerifiedMembership::verify(&altered, ctx, &pin(&altered), &public).is_err());
            assert!(
                VerifiedMembership::verify(&bytes[..i], ctx, &pin(&bytes[..i]), &public).is_err()
            );
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(VerifiedMembership::verify(&extra, ctx, &pin(&extra), &public).is_err());
        assert!(
            VerifiedMembership::verify(&vec![0; MAX_BYTES + 1], ctx, &[0; 32], &public).is_err()
        );
    }

    #[test]
    fn invalid_members_and_context_rejected() {
        let ctx = context();
        let key = key();
        let mut members = members();
        assert!(issue(&ctx, &[], &key).is_err());
        assert!(issue(&ctx, &vec![members[0].clone(); MAX_MEMBERS + 1], &key).is_err());
        members.push(members[0].clone());
        assert!(issue(&ctx, &members, &key).is_err());
        members.pop();
        members[0].store = false;
        members[0].catch_up = false;
        assert!(issue(&ctx, &members, &key).is_err());
        members[0].store = true;
        for invalid in [
            Context {
                workload: [0; 32],
                ..ctx
            },
            Context {
                key_epoch: 0,
                ..ctx
            },
            Context {
                replica_epoch: 0,
                ..ctx
            },
            Context {
                replica_epoch: 0x8000_0000,
                ..ctx
            },
        ] {
            assert!(issue(&invalid, &members, &key).is_err());
        }
    }

    #[test]
    fn wrong_authority_epoch_workload_and_domain_rejected() {
        let ctx = context();
        let key = key();
        let members = members();
        let bytes = issue(&ctx, &members, &key).unwrap();
        let public = key.verifying_key().to_bytes();
        assert!(VerifiedMembership::verify(
            &bytes,
            ctx,
            &pin(&bytes),
            &SigningKey::generate(&mut rand_crypto::rng())
                .verifying_key()
                .to_bytes()
        )
        .is_err());
        for wrong in [
            Context {
                workload: [2; 32],
                ..ctx
            },
            Context {
                key_epoch: 3,
                ..ctx
            },
            Context {
                replica_epoch: 4,
                ..ctx
            },
        ] {
            assert!(VerifiedMembership::verify(&bytes, wrong, &pin(&bytes), &public).is_err());
        }
        let mut raw = body(&ctx, &members).unwrap();
        let sig = key.sign(&raw);
        raw.extend_from_slice(&sig.to_bytes());
        assert!(VerifiedMembership::verify(&raw, ctx, &pin(&raw), &public).is_err());
    }
}
