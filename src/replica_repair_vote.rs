//! Experimental one-decision ballot primitive, not a consensus protocol.
//! Offline laboratory CLI only; no network, DHMT append, grant or fencing integration.
//! The caller must independently authenticate the current roster AND request
//! pin, authorize voting, and establish freshness at the operation boundary.
use crate::replica_membership::{self, Context, Member, VerifiedMembership};
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::{
    identity::{ed25519, Keypair, PublicKey},
    PeerId,
};
use std::{
    collections::BTreeSet,
    io::Read,
    path::{Path, PathBuf},
};

pub(crate) mod lab;

const REQUEST: &[u8; 6] = b"DHVB\0\x01";
const VOTE: &[u8; 6] = b"DHVV\0\x01";
const AUTH: &[u8; 6] = b"DHVA\0\x01";
const AUTH_DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/authorize-ballot-only/v1\0";
const AUTH_BODY: usize = 6 + 32 + 32 + 8 + 8;
const AUTH_LEN: usize = AUTH_BODY + 64;
const AUTH_TTL: u64 = 60;
const REQUEST_DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/ballot-only/v1\0";
const VOTE_DOMAIN: &[u8] = b"DecentralHost/ReplicaRepair/vote-only/v1\0";
// Matches ReplicationAuthorizationSigner::sign_authorization. The owner
// integration test checks the actual signer, not just a synthetic transcript.
const SCOPED_DOMAIN: &[u8] = b"decentralhost:replication-authority-authorization:v1\0";
const N: usize = 5;
const QUORUM: usize = 4;
const REQUEST_BODY: usize = 242;
pub(super) const REQUEST_LEN: usize = REQUEST_BODY + 64;
const VOTE_BODY: usize = 146;
const VOTE_LEN: usize = VOTE_BODY + 64;
const LOCK: &str = "repair-votes.lock";
const IDENTITY: &str = "voter.dhvv";

fn strict_key(raw: &[u8; 32]) -> Result<VerifyingKey, &'static str> {
    let key = VerifyingKey::from_bytes(raw).map_err(|_| "invalid ballot public key")?;
    if key.is_weak() {
        return Err("weak ballot public key");
    }
    Ok(key)
}

fn peer_key(peer: &PeerId) -> Result<[u8; 32], &'static str> {
    let key = PublicKey::try_decode_protobuf(peer.as_ref().digest())
        .map_err(|_| "ballot peer must have an inline Ed25519 identity")?;
    if key.to_peer_id() != *peer {
        return Err("noncanonical ballot peer");
    }
    let raw = key
        .try_into_ed25519()
        .map_err(|_| "ballot peer must use Ed25519")?
        .to_bytes();
    strict_key(&raw)?;
    Ok(raw)
}

fn peer(raw: &[u8; 32]) -> Result<PeerId, &'static str> {
    strict_key(raw)?;
    let key = ed25519::PublicKey::try_from_bytes(raw).map_err(|_| "invalid ballot peer key")?;
    Ok(PublicKey::from(key).to_peer_id())
}

fn voters(old: &VerifiedMembership) -> Result<BTreeSet<[u8; 32]>, &'static str> {
    if old.members().len() != N {
        return Err("experimental repair ballot requires five predecessor members");
    }
    let mut keys = BTreeSet::new();
    for member in old.members() {
        let key = peer_key(&member.peer)?;
        if !member.store || &key == old.authority() || !keys.insert(key) {
            return Err("invalid or duplicate predecessor voter");
        }
    }
    Ok(keys)
}

fn next_epoch(ctx: Context) -> Result<u32, &'static str> {
    ctx.replica_epoch
        .checked_add(1)
        .filter(|n| *n <= 0x7fff_ffff)
        .ok_or("repair ballot epoch exhausted")
}

// The body carries only public membership metadata and commitments, never
// the private DHPQ archive, tenant descriptor, seed, DEK or device signature.
// The owner export gate checks the retained DHPQ and a new fresh proof.
pub(super) fn request_body(
    old: &VerifiedMembership,
    proposal: [u8; 32],
    roster: [u8; 32],
    remove: PeerId,
    candidate: PeerId,
    next_authority: [u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let keys = voters(old)?;
    let removed = peer_key(&remove)?;
    let added = peer_key(&candidate)?;
    strict_key(&next_authority)?;
    if proposal == [0; 32]
        || roster == [0; 32]
        || !keys.contains(&removed)
        || keys.contains(&added)
        || keys.contains(&next_authority)
        || next_authority == added
        || &added == old.authority()
        || &next_authority == old.authority()
    {
        return Err("invalid ballot replacement or authority roles");
    }
    let ctx = old.context();
    let next = next_epoch(ctx)?;
    let mut members: Vec<Member> = old
        .members()
        .iter()
        .filter(|m| m.peer != remove)
        .cloned()
        .collect();
    members.push(Member {
        peer: candidate,
        store: true,
        catch_up: false,
    });
    let expected = replica_membership::body(
        &Context {
            replica_epoch: next,
            ..ctx
        },
        &members,
    )?;
    if blake3::hash(&expected).as_bytes() != &roster {
        return Err("ballot roster differs from exact replacement");
    }
    let mut bytes = Vec::with_capacity(REQUEST_BODY);
    bytes.extend(REQUEST);
    bytes.extend(ctx.workload);
    bytes.extend(ctx.key_epoch.to_be_bytes());
    bytes.extend(ctx.replica_epoch.to_be_bytes());
    bytes.extend(next.to_be_bytes());
    bytes.extend(old.hash());
    bytes.extend(proposal);
    bytes.extend(roster);
    bytes.extend(removed);
    bytes.extend(added);
    bytes.extend(next_authority);
    Ok(bytes)
}

pub(super) fn owner_message(body: &[u8]) -> Vec<u8> {
    [REQUEST_DOMAIN, body].concat()
}

fn owner_transcript(ctx: Context, body: &[u8]) -> Vec<u8> {
    let mut bytes = SCOPED_DOMAIN.to_vec();
    bytes.extend(ctx.workload);
    bytes.extend(ctx.replica_epoch.to_be_bytes());
    bytes.extend(owner_message(body));
    bytes
}

pub(super) fn authorization_body(
    request: &[u8; 32],
    evidence: &[u8; 32],
    issued: u64,
    deadline: u64,
) -> Result<Vec<u8>, &'static str> {
    if *request == [0; 32]
        || *evidence == [0; 32]
        || issued == 0
        || !matches!(deadline.checked_sub(issued), Some(1..=AUTH_TTL))
    {
        return Err("invalid ballot authorization interval or commitment");
    }
    let mut body = AUTH.to_vec();
    body.extend(request);
    body.extend(evidence);
    body.extend(issued.to_be_bytes());
    body.extend(deadline.to_be_bytes());
    Ok(body)
}

pub(super) fn authorization_message(body: &[u8]) -> Vec<u8> {
    [AUTH_DOMAIN, body].concat()
}

// A live authorization is tied to the exact verified scope. It cannot be
// constructed from the historical audit or used for another ballot.
pub(super) struct LiveBallot<'a> {
    scope: &'a Scope,
    issued: u64,
    deadline: u64,
}

impl LiveBallot<'_> {
    fn check(&self, now: u64) -> Result<(), &'static str> {
        if now < self.issued || now >= self.deadline {
            return Err("expired or future ballot authorization");
        }
        Ok(())
    }
}

/// Immutable reviewed scope. This is not a live authorization. Pins must
/// come from independently trusted state, never from an untrusted request.
pub(super) struct Scope {
    context: Context,
    next: u32,
    predecessor: [u8; 32],
    request: [u8; 32],
    authority: [u8; 32],
    voters: BTreeSet<[u8; 32]>,
}

impl Scope {
    pub(super) fn verify(
        old: &VerifiedMembership,
        bytes: &[u8],
        pin: &[u8; 32],
    ) -> Result<Self, &'static str> {
        if bytes.len() != REQUEST_LEN
            || !bytes.starts_with(REQUEST)
            || blake3::hash(bytes).as_bytes() != pin
        {
            return Err("invalid or unpinned repair ballot");
        }
        let proposal = bytes[82..114].try_into().unwrap();
        let roster = bytes[114..146].try_into().unwrap();
        let remove = peer(&bytes[146..178].try_into().unwrap())?;
        let candidate = peer(&bytes[178..210].try_into().unwrap())?;
        let next_authority = bytes[210..242].try_into().unwrap();
        let body = request_body(old, proposal, roster, remove, candidate, next_authority)?;
        if bytes[..REQUEST_BODY] != body {
            return Err("ballot differs from trusted predecessor or replacement");
        }
        let context = old.context();
        strict_key(old.authority())?
            .verify_strict(
                &owner_transcript(context, &body),
                &Signature::from_bytes(bytes[REQUEST_BODY..].try_into().unwrap()),
            )
            .map_err(|_| "invalid owner ballot signature")?;
        Ok(Self {
            context,
            next: next_epoch(context)?,
            predecessor: *old.hash(),
            request: *pin,
            authority: *old.authority(),
            voters: voters(old)?,
        })
    }

    /// Verify the separate live owner authorization. The owner attests
    /// the fresh proof; the evidence hash is not an independent node proof.
    /// The caller still needs authenticated, independently current pins.
    pub(super) fn authorize(&self, bytes: &[u8], now: u64) -> Result<LiveBallot<'_>, &'static str> {
        if bytes.len() != AUTH_LEN || !bytes.starts_with(AUTH) || bytes[6..38] != self.request {
            return Err("ballot authorization differs from exact request");
        }
        let evidence = bytes[38..70].try_into().unwrap();
        let issued = u64::from_be_bytes(bytes[70..78].try_into().unwrap());
        let deadline = u64::from_be_bytes(bytes[78..86].try_into().unwrap());
        let body = authorization_body(&self.request, &evidence, issued, deadline)?;
        if bytes[..AUTH_BODY] != body {
            return Err("noncanonical ballot authorization");
        }
        let mut transcript = SCOPED_DOMAIN.to_vec();
        transcript.extend(self.context.workload);
        transcript.extend(self.context.replica_epoch.to_be_bytes());
        transcript.extend(authorization_message(&body));
        strict_key(&self.authority)?
            .verify_strict(
                &transcript,
                &Signature::from_bytes(bytes[AUTH_BODY..].try_into().unwrap()),
            )
            .map_err(|_| "invalid ballot authorization signature")?;
        let live = LiveBallot {
            scope: self,
            issued,
            deadline,
        };
        live.check(now)?;
        Ok(live)
    }

    fn vote_body(&self, key: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        if !self.voters.contains(key) {
            return Err("voter is outside predecessor roster");
        }
        let mut bytes = Vec::with_capacity(VOTE_BODY);
        bytes.extend(VOTE);
        bytes.extend(self.context.workload);
        bytes.extend(self.context.key_epoch.to_be_bytes());
        bytes.extend(self.context.replica_epoch.to_be_bytes());
        bytes.extend(self.next.to_be_bytes());
        bytes.extend(self.predecessor);
        bytes.extend(self.request);
        bytes.extend(key);
        Ok(bytes)
    }

    fn verify_vote(&self, bytes: &[u8]) -> Result<[u8; 32], &'static str> {
        if bytes.len() != VOTE_LEN || !bytes.starts_with(VOTE) {
            return Err("invalid repair vote framing");
        }
        let key = bytes[114..146].try_into().unwrap();
        let body = self.vote_body(&key)?;
        if bytes[..VOTE_BODY] != body {
            return Err("vote differs from exact ballot");
        }
        strict_key(&key)?
            .verify_strict(
                &[VOTE_DOMAIN, body.as_slice()].concat(),
                &Signature::from_bytes(bytes[VOTE_BODY..].try_into().unwrap()),
            )
            .map_err(|_| "invalid repair vote signature")?;
        Ok(key)
    }

    /// Diagnostic only. No caller-supplied threshold, duplicate counting,
    /// candidate vote, or mixed request/epoch. Never a transition capability.
    pub(super) fn verify_quorum(&self, votes: &[&[u8]]) -> Result<usize, &'static str> {
        if !(QUORUM..=N).contains(&votes.len()) {
            return Err("repair ballot requires four of five votes");
        }
        let mut unique = BTreeSet::new();
        for vote in votes {
            if !unique.insert(self.verify_vote(vote)?) {
                return Err("duplicate repair vote");
            }
        }
        Ok(unique.len())
    }
}

fn read(path: &Path, max: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    crate::owner_file_access::open_regular(path, true)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read private repair vote")?;
    if bytes.len() > max {
        return Err("repair vote record exceeds limit");
    }
    Ok(bytes)
}

/// One explicitly provisioned protected directory per local node identity.
/// Cooperating binaries only; deletion, rollback or copied identities are
/// outside this local guard. The state lock is held for this object's life.
pub(super) struct VoteStore {
    root: PathBuf,
    voter: [u8; 32],
    _lock: crate::process_lock::ProcessLock,
}

impl VoteStore {
    pub(super) fn initialize(root: &Path, expected: &PeerId) -> Result<(), &'static str> {
        let voter = peer_key(expected)?;
        crate::owner_file_access::init_private_directory(root)?;
        let _lock = crate::process_lock::ProcessLock::acquire(&root.join(LOCK))
            .map_err(|_| "cannot initialize repair vote lock")?;
        crate::owner_file_access::publish_new_private(&root.join(IDENTITY), &voter)?;
        Ok(())
    }

    pub(super) fn open(root: &Path, expected: &PeerId) -> Result<Self, &'static str> {
        let voter = peer_key(expected)?;
        let lock = crate::process_lock::ProcessLock::acquire_existing(&root.join(LOCK))
            .map_err(|_| "repair vote state missing, unsafe or busy")?;
        if read(&root.join(IDENTITY), 32)?.as_slice() != voter {
            return Err("repair vote store belongs to another identity");
        }
        Ok(Self {
            root: root.to_owned(),
            voter,
            _lock: lock,
        })
    }

    fn slot(&self, scope: &Scope) -> PathBuf {
        // Intentionally exclude predecessor hash, request hash and key epoch:
        // a competing roster or key epoch cannot get another slot for this
        // workload and replica epoch. Never clear a slot on timeout.
        self.root.join(format!(
            "{}-{:08x}.dhvv",
            hex::encode(scope.context.workload),
            scope.context.replica_epoch
        ))
    }

    pub(super) fn recover(&self, scope: &Scope) -> Result<Vec<u8>, &'static str> {
        let saved = read(&self.slot(scope), VOTE_LEN)?;
        if scope.verify_vote(&saved)? != self.voter {
            return Err("retained vote belongs to another voter");
        }
        Ok(saved)
    }

    /// The caller must establish independently current authority and protected
    /// identity custody. A signed vote is not returned before exclusive
    /// publication and readback. A repeat can only recover the same bytes.
    #[allow(dead_code)] // exercised by repair-lab tests; live network integration is still pending
    pub(super) fn cast_live(
        &self,
        live: &LiveBallot<'_>,
        key: &Keypair,
    ) -> Result<Vec<u8>, &'static str> {
        self.cast_at(live, key, crate::replica_lab::clock)
    }

    fn cast_at(
        &self,
        live: &LiveBallot<'_>,
        key: &Keypair,
        clock: impl Fn() -> Result<u64, &'static str>,
    ) -> Result<Vec<u8>, &'static str> {
        live.check(clock()?)?;
        let saved = self.cast(live.scope, key)?;
        // Do not return a newly persisted (or replayed) vote after expiry.
        // Preserve the decision even on an ambiguous/late result.
        live.check(clock()?)?;
        Ok(saved)
    }

    fn cast(&self, scope: &Scope, key: &Keypair) -> Result<Vec<u8>, &'static str> {
        if peer_key(&key.public().to_peer_id())? != self.voter {
            return Err("vote signer differs from bound identity");
        }
        let body = scope.vote_body(&self.voter)?;
        let path = self.slot(scope);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return self.recover(scope),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("cannot inspect repair vote slot; preserve evidence"),
        }
        let signature = key
            .sign(&[VOTE_DOMAIN, body.as_slice()].concat())
            .map_err(|_| "cannot sign repair vote")?;
        if signature.len() != 64 {
            return Err("invalid vote signature length");
        }
        let mut bytes = body;
        bytes.extend(signature);
        scope.verify_vote(&bytes)?;
        crate::owner_file_access::publish_new_private(&path, &bytes)?;
        let saved = self.recover(scope)?;
        if saved != bytes {
            return Err("published vote differs; preserve evidence");
        }
        Ok(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn old(keys: &[Keypair], authority: &SigningKey, ctx: Context) -> VerifiedMembership {
        let members: Vec<_> = keys
            .iter()
            .map(|k| Member {
                peer: k.public().to_peer_id(),
                store: true,
                catch_up: true,
            })
            .collect();
        let bytes = replica_membership::issue(&ctx, &members, authority).unwrap();
        VerifiedMembership::verify(
            &bytes,
            ctx,
            blake3::hash(&bytes).as_bytes(),
            &authority.verifying_key().to_bytes(),
        )
        .unwrap()
    }
    fn request(
        old: &VerifiedMembership,
        authority: &SigningKey,
        proposal: [u8; 32],
        candidate: PeerId,
    ) -> Vec<u8> {
        let remove = old.members()[0].peer;
        let mut members: Vec<_> = old
            .members()
            .iter()
            .filter(|m| m.peer != remove)
            .cloned()
            .collect();
        members.push(Member {
            peer: candidate,
            store: true,
            catch_up: false,
        });
        let ctx = old.context();
        let roster = replica_membership::body(
            &Context {
                replica_epoch: ctx.replica_epoch + 1,
                ..ctx
            },
            &members,
        )
        .unwrap();
        let next = SigningKey::generate(&mut rand_crypto::rng());
        let mut body = request_body(
            old,
            proposal,
            *blake3::hash(&roster).as_bytes(),
            remove,
            candidate,
            next.verifying_key().to_bytes(),
        )
        .unwrap();
        let sig = authority.sign(&owner_transcript(ctx, &body));
        body.extend(sig.to_bytes());
        body
    }

    #[test]
    fn four_of_five_and_exact_request_binding() {
        let keys: Vec<_> = (0..5).map(|_| Keypair::generate_ed25519()).collect();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let ctx = Context {
            workload: [1; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = old(&keys, &owner, ctx);
        let candidate = Keypair::generate_ed25519();
        let bytes = request(&roster, &owner, [2; 32], candidate.public().to_peer_id());
        let pin = blake3::hash(&bytes);
        let scope = Scope::verify(&roster, &bytes, pin.as_bytes()).unwrap();
        let competing = request(&roster, &owner, [3; 32], candidate.public().to_peer_id());
        let other =
            Scope::verify(&roster, &competing, blake3::hash(&competing).as_bytes()).unwrap();
        assert!(Scope::verify(&roster, &bytes, &[0; 32]).is_err());
        for i in [0, 6, 38, 42, 46, 50, 82, 114, 146, 178, 210, 242, 305] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(Scope::verify(&roster, &bad, blake3::hash(&bad).as_bytes()).is_err());
        }
        for n in [0, 6, REQUEST_BODY, REQUEST_LEN - 1] {
            assert!(
                Scope::verify(&roster, &bytes[..n], blake3::hash(&bytes[..n]).as_bytes()).is_err()
            );
        }
        let mut votes = Vec::new();
        let root = crate::owner_file_access::private_test_dir();
        for (i, key) in keys.iter().enumerate() {
            let path = root.path().join(format!("voter-{i}"));
            let peer = key.public().to_peer_id();
            assert!(VoteStore::open(&path, &peer).is_err());
            VoteStore::initialize(&path, &peer).unwrap();
            let store = VoteStore::open(&path, &peer).unwrap();
            assert!(VoteStore::open(&path, &peer).is_err());
            assert!(store.recover(&scope).is_err());
            assert!(store.cast(&scope, &candidate).is_err());
            let vote = store.cast(&scope, key).unwrap();
            assert_eq!(store.cast(&scope, key).unwrap(), vote);
            assert!(store.cast(&other, key).is_err());
            drop(store);
            assert!(VoteStore::initialize(&path, &peer).is_err());
            assert!(VoteStore::open(&path, &candidate.public().to_peer_id()).is_err());
            let store = VoteStore::open(&path, &peer).unwrap();
            assert_eq!(store.recover(&scope).unwrap(), vote);
            assert!(store.cast(&other, key).is_err());
            assert!(other.verify_vote(&vote).is_err());
            votes.push(vote);
        }
        let refs: Vec<_> = votes.iter().map(Vec::as_slice).collect();
        for n in 0..4 {
            assert!(scope.verify_quorum(&refs[..n]).is_err());
        }
        assert_eq!(scope.verify_quorum(&refs[..4]), Ok(4));
        assert_eq!(scope.verify_quorum(&refs), Ok(5));
        for omitted in 0..5 {
            let subset: Vec<_> = refs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != omitted)
                .map(|(_, v)| *v)
                .collect();
            assert_eq!(scope.verify_quorum(&subset), Ok(4));
        }
        assert!(scope
            .verify_quorum(&[refs[0], refs[0], refs[1], refs[2]])
            .is_err());
        let mut bad = votes[0].clone();
        bad[VOTE_LEN - 1] ^= 1;
        assert!(scope
            .verify_quorum(&[&bad, refs[1], refs[2], refs[3]])
            .is_err());
        assert!(scope
            .vote_body(&peer_key(&candidate.public().to_peer_id()).unwrap())
            .is_err());
        let small = old(&keys[..2], &owner, ctx);
        assert!(Scope::verify(&small, &bytes, pin.as_bytes()).is_err());
    }

    fn auth(
        scope: &Scope,
        owner: &SigningKey,
        evidence: [u8; 32],
        issued: u64,
        deadline: u64,
    ) -> Vec<u8> {
        let mut body = authorization_body(&scope.request, &evidence, issued, deadline).unwrap();
        let mut transcript = SCOPED_DOMAIN.to_vec();
        transcript.extend(scope.context.workload);
        transcript.extend(scope.context.replica_epoch.to_be_bytes());
        transcript.extend(authorization_message(&body));
        body.extend(owner.sign(&transcript).to_bytes());
        body
    }

    #[test]
    fn live_authorization_is_separate_and_expiry_never_unlocks_vote() {
        let keys: Vec<_> = (0..5).map(|_| Keypair::generate_ed25519()).collect();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let ctx = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = old(&keys, &owner, ctx);
        let candidate = Keypair::generate_ed25519().public().to_peer_id();
        let bytes = request(&roster, &owner, [2; 32], candidate);
        let scope = Scope::verify(&roster, &bytes, blake3::hash(&bytes).as_bytes()).unwrap();
        let alternative = request(&roster, &owner, [3; 32], candidate);
        let other =
            Scope::verify(&roster, &alternative, blake3::hash(&alternative).as_bytes()).unwrap();
        let first = auth(&scope, &owner, [4; 32], 100, 160);
        assert!(scope.authorize(&bytes, 100).is_err());
        assert!(scope.authorize(&first, 99).is_err());
        assert!(scope.authorize(&first, 160).is_err());
        assert!(other.authorize(&first, 100).is_err());
        for i in [0, 6, 38, 70, 78, 86, AUTH_LEN - 1] {
            let mut bad = first.clone();
            bad[i] ^= 1;
            assert!(scope.authorize(&bad, 100).is_err());
        }
        assert!(authorization_body(&scope.request, &[4; 32], 100, 161).is_err());
        let live = scope.authorize(&first, 100).unwrap();
        let root = crate::owner_file_access::private_test_dir();
        let dir = root.path().join("votes");
        let p = keys[0].public().to_peer_id();
        VoteStore::initialize(&dir, &p).unwrap();
        let store = VoteStore::open(&dir, &p).unwrap();
        assert!(store.cast_at(&live, &keys[0], || Ok(160)).is_err());
        assert!(store.recover(&scope).is_err());
        let clock = std::cell::Cell::new(159);
        assert!(store
            .cast_at(&live, &keys[0], || {
                let now = clock.get();
                clock.set(160);
                Ok(now)
            })
            .is_err());
        let saved = store.recover(&scope).unwrap();
        let renewed = auth(&scope, &owner, [5; 32], 200, 260);
        let live = scope.authorize(&renewed, 200).unwrap();
        assert_eq!(store.cast_at(&live, &keys[0], || Ok(200)).unwrap(), saved);
        let conflict = auth(&other, &owner, [6; 32], 200, 260);
        let live = other.authorize(&conflict, 200).unwrap();
        assert!(store.cast_at(&live, &keys[0], || Ok(200)).is_err());
        assert_eq!(store.recover(&scope).unwrap(), saved);
    }

    #[test]
    fn conflicting_roster_and_key_epoch_share_slot_and_corruption_fails_closed() {
        let keys: Vec<_> = (0..5).map(|_| Keypair::generate_ed25519()).collect();
        let owner = SigningKey::generate(&mut rand_crypto::rng());
        let ctx = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 2,
        };
        let a = old(&keys, &owner, ctx);
        let b = old(
            &keys,
            &owner,
            Context {
                key_epoch: 2,
                ..ctx
            },
        );
        let candidate = Keypair::generate_ed25519().public().to_peer_id();
        let x = request(&a, &owner, [8; 32], candidate);
        let y = request(&b, &owner, [9; 32], candidate);
        let first = Scope::verify(&a, &x, blake3::hash(&x).as_bytes()).unwrap();
        let second = Scope::verify(&b, &y, blake3::hash(&y).as_bytes()).unwrap();
        let root = crate::owner_file_access::private_test_dir();
        let dir = root.path().join("votes");
        let p = keys[0].public().to_peer_id();
        VoteStore::initialize(&dir, &p).unwrap();
        let store = VoteStore::open(&dir, &p).unwrap();
        let saved = store.cast(&first, &keys[0]).unwrap();
        assert_eq!(store.slot(&first), store.slot(&second));
        assert!(store.cast(&second, &keys[0]).is_err());
        let path = store.slot(&first);
        drop(store);
        // Corruption is injected only into this dedicated test fixture.
        std::fs::write(&path, b"broken").unwrap();
        let store = VoteStore::open(&dir, &p).unwrap();
        assert!(store.recover(&first).is_err());
        assert!(store.cast(&first, &keys[0]).is_err());
        assert_ne!(saved.as_slice(), b"broken");
        assert_eq!(std::fs::read(path).unwrap().as_slice(), b"broken");
    }
}
