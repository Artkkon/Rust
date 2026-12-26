//! Experimental DHRF read authorization. No network listener, journal read,
//! DEK release or production freshness/membership authority in this module.
//! Local policy supplies the independently pinned storage ticket and the
//! approved new client PeerId; a remote message cannot establish trust.
use crate::replica_grant::Permission;
use crate::replica_lab::{MultiTicket, Ticket};
use crate::replica_membership::VerifiedMembership;
use crate::replica_operation::{Head, Policy};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::PeerId;
use rand::{rngs::OsRng, RngCore};
use std::time::{Duration, Instant};

const DOMAIN: &[u8] = b"DecentralHost/ReplicaFetch/authorization/v1\0";
const TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Scope {
    ticket_hash: [u8; 32],
    // Both are already committed by ticket_hash in the v1 signature transcript.
    store_sender: PeerId,
    store_grant: [u8; 32],
    workload: [u8; 32],
    key_epoch: u32,
    replica_epoch: u32,
    membership: [u8; 32],
    sequence: u64,
    operation: [u8; 32],
    record: [u8; 32],
    record_len: u32,
    profile: u8,
    manifest: [u8; 32],
    envelope: [u8; 32],
    authority: VerifyingKey,
    client: PeerId,
    host: PeerId,
}

impl Scope {
    /// The caller must independently retain the original approved ticket
    /// hash and establish its current applicability. An old storage ticket
    /// is not itself a live fetch authorization or a freshness service.
    pub(super) fn from_ticket(
        ticket: &Ticket,
        pin: &[u8; 32],
        client: PeerId,
    ) -> Result<Self, &'static str> {
        if blake3::hash(ticket.text().as_bytes()).as_bytes() != pin {
            return Err("fetch ticket differs from independent pin");
        }
        let (membership, _) = ticket.verified()?;
        Self::from_verified_fields(ticket, &membership, pin, client)
    }

    /// The original multi-ticket text has a separate format prefix. Its
    /// exact independent hash remains part of the existing DHRF transcript.
    pub(super) fn from_multi_ticket(
        ticket: &MultiTicket,
        pin: &[u8; 32],
        client: PeerId,
    ) -> Result<Self, &'static str> {
        if blake3::hash(ticket.text().as_bytes()).as_bytes() != pin {
            return Err("multi-fetch ticket differs from independent pin");
        }
        let (membership, _) = ticket.verified()?;
        Self::from_verified_fields(ticket.fields(), &membership, pin, client)
    }

    fn from_verified_fields(
        ticket: &Ticket,
        membership: &VerifiedMembership,
        pin: &[u8; 32],
        client: PeerId,
    ) -> Result<Self, &'static str> {
        let a = ticket.approval;
        if client == a.receiver {
            return Err("fetch client and replica must differ");
        }
        let authority = VerifyingKey::from_bytes(membership.authority())
            .map_err(|_| "invalid fetch authority")?;
        if authority.is_weak() {
            return Err("weak fetch authority");
        }
        Ok(Self {
            ticket_hash: *pin,
            store_sender: a.sender,
            store_grant: a.grant_hash,
            workload: ticket.context.workload,
            key_epoch: ticket.context.key_epoch,
            replica_epoch: ticket.context.replica_epoch,
            membership: *membership.hash(),
            sequence: a.sequence,
            operation: a.operation_hash,
            record: a.record_hash,
            record_len: a.record_len,
            profile: ticket.policy.profile,
            manifest: ticket.policy.manifest,
            envelope: ticket.policy.envelope,
            authority,
            client,
            host: a.receiver,
        })
    }

    pub(super) fn record_len(&self) -> u32 {
        self.record_len
    }
    pub(super) fn check_peers(&self, client: &PeerId, host: &PeerId) -> Result<(), &'static str> {
        if client != &self.client || host != &self.host {
            return Err("fetch authenticated peers differ from approval");
        }
        Ok(())
    }
    pub(super) fn workload(&self) -> &[u8; 32] {
        &self.workload
    }
    pub(super) fn replica_epoch(&self) -> u32 {
        self.replica_epoch
    }

    /// Both sides reconstruct this exact transcript from local policy and
    /// the fixed-size server challenge. No attacker-controlled scope parser.
    fn transcript(&self, challenge: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        if *challenge == [0; 32] {
            return Err("invalid fetch challenge");
        }
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&self.ticket_hash);
        bytes.extend_from_slice(&self.workload);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.replica_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.membership);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.operation);
        bytes.extend_from_slice(&self.record);
        bytes.extend_from_slice(&self.record_len.to_be_bytes());
        bytes.push(self.profile);
        bytes.extend_from_slice(&self.manifest);
        bytes.extend_from_slice(&self.envelope);
        bytes.extend_from_slice(self.authority.as_bytes());
        for peer in [&self.client, &self.host] {
            let encoded = peer.to_bytes();
            let len = u8::try_from(encoded.len()).map_err(|_| "invalid fetch peer length")?;
            bytes.push(len);
            bytes.extend_from_slice(&encoded);
        }
        bytes.extend_from_slice(challenge);
        Ok(bytes)
    }

    pub(super) fn sign(
        &self,
        challenge: &[u8; 32],
        key: &SigningKey,
    ) -> Result<[u8; 64], &'static str> {
        if key.verifying_key() != self.authority {
            return Err("fetch key differs from approved authority");
        }
        Ok(key.sign(&self.transcript(challenge)?).to_bytes())
    }

    pub(super) fn check_record(&self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() != self.record_len as usize || blake3::hash(bytes).as_bytes() != &self.record
        {
            return Err("fetch ciphertext differs from approved record");
        }
        crate::dhdr_format::validate_payload(bytes)?;
        if bytes[6..38] != self.workload
            || bytes[38..46] != u64::from(self.key_epoch).to_be_bytes()
            || bytes[46] != self.profile
            || bytes[47..79] != self.manifest
            || bytes[120..152] != self.envelope
        {
            return Err("fetch ciphertext context differs from approval");
        }
        Ok(())
    }
}

/// One fresh challenge per authenticated connection. The real transport
/// supplies both peers. No unbounded cache and no reusable request token.
pub(super) struct Pending {
    scope: Scope,
    challenge: [u8; 32],
    deadline: Instant,
}

impl Pending {
    pub(super) fn issue(
        scope: Scope,
        authenticated_client: &PeerId,
        local_host: &PeerId,
    ) -> Result<Self, &'static str> {
        if authenticated_client != &scope.client || local_host != &scope.host {
            return Err("fetch authenticated peers differ from approval");
        }
        let mut challenge = [0; 32];
        OsRng
            .try_fill_bytes(&mut challenge)
            .map_err(|_| "fetch challenge entropy unavailable")?;
        scope.transcript(&challenge)?;
        let deadline = Instant::now()
            .checked_add(TTL)
            .ok_or("fetch challenge clock overflow")?;
        Ok(Self {
            scope,
            challenge,
            deadline,
        })
    }

    pub(super) fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    /// Consumes the pending request on success OR failure. A new approved
    /// connection and random challenge are required even after a bad proof.
    pub(super) fn authorize(
        self,
        authenticated_client: &PeerId,
        local_host: &PeerId,
        signature: &[u8; 64],
    ) -> Result<Authorized, &'static str> {
        if Instant::now() >= self.deadline {
            return Err("fetch challenge expired");
        }
        if authenticated_client != &self.scope.client || local_host != &self.scope.host {
            return Err("fetch authenticated peers differ from approval");
        }
        self.scope
            .authority
            .verify_strict(
                &self.scope.transcript(&self.challenge)?,
                &Signature::from_bytes(signature),
            )
            .map_err(|_| "invalid fetch authority proof")?;
        if Instant::now() >= self.deadline {
            return Err("fetch challenge expired");
        }
        Ok(Authorized {
            scope: self.scope,
            deadline: self.deadline,
            #[cfg(test)]
            test_clock: None,
        })
    }
}

/// A successful proof permits one exact record check or one journal fetch.
pub(super) struct Authorized {
    scope: Scope,
    deadline: Instant,
    #[cfg(test)]
    test_clock: Option<Box<dyn Fn() -> Instant + Send + Sync>>,
}

impl Authorized {
    fn ensure_live(&self) -> Result<(), &'static str> {
        let now = Instant::now();
        #[cfg(test)]
        let now = self
            .test_clock
            .as_ref()
            .map_or(now, |clock| now.max(clock()));
        if now >= self.deadline {
            return Err("fetch authorization expired");
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn use_test_clock(&mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) {
        self.test_clock = Some(Box::new(clock));
    }

    pub(super) fn check_journal(
        &self,
        genesis: &Head,
        membership: &VerifiedMembership,
        current: &[u8; 32],
    ) -> Result<(), &'static str> {
        let scope = &self.scope;
        let context = membership.context();
        if membership.hash() != &scope.membership
            || membership.authority() != scope.authority.as_bytes()
            || context.workload != scope.workload
            || context.key_epoch != scope.key_epoch
            || context.replica_epoch != scope.replica_epoch
            || current != &scope.operation
        {
            return Err("journal context differs from fetch authorization");
        }
        let policy = Policy {
            profile: scope.profile,
            manifest: scope.manifest,
            envelope: scope.envelope,
        };
        let approved_genesis = Head::initial(membership, scope.host, policy)?;
        if genesis.sequence() != 0 || genesis.hash() != approved_genesis.hash() {
            return Err("journal genesis differs from fetch authorization");
        }
        // Last check before the caller opens the marker or acquires its lock.
        self.ensure_live()
    }

    pub(super) fn check_commit(
        self,
        sequence: u64,
        sender: PeerId,
        permission: Permission,
        grant_hash: &[u8; 32],
        record: &[u8],
    ) -> Result<(), &'static str> {
        if sequence != self.scope.sequence
            || sender != self.scope.store_sender
            || permission != Permission::Store
            || grant_hash != &self.scope.store_grant
        {
            return Err("journal commit differs from approved storage ticket");
        }
        self.check(record)
    }

    pub(super) fn check(self, bytes: &[u8]) -> Result<(), &'static str> {
        self.ensure_live()?;
        self.scope.check_record(bytes)?;
        self.ensure_live()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        replica_grant::Permission,
        replica_membership::{self, Context, Member},
        replica_operation::Policy,
        replica_session::Approval,
    };
    use libp2p::identity::Keypair;

    fn peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    fn fixture() -> (Ticket, Scope, SigningKey, Vec<u8>) {
        let key = SigningKey::generate(&mut rand_crypto::rng());
        let host = peer();
        let context = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let roster = replica_membership::issue(
            &context,
            &[Member {
                peer: host,
                store: true,
                catch_up: false,
            }],
            &key,
        )
        .unwrap();
        let mut bytes = vec![0; crate::dhdr_format::HEADER_LEN + 16];
        bytes[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        bytes[6..38].fill(7);
        bytes[38..46].copy_from_slice(&1u64.to_be_bytes());
        bytes[47..79].fill(2);
        bytes[79] = 1;
        bytes[88..120].fill(4);
        bytes[120..152].fill(3);
        let ticket = Ticket {
            context,
            policy: Policy {
                profile: 0,
                manifest: [2; 32],
                envelope: [3; 32],
            },
            authority: key.verifying_key().to_bytes(),
            membership_hash: *blake3::hash(&roster).as_bytes(),
            roster,
            approval: Approval {
                sender: peer(),
                receiver: host,
                permission: Permission::Store,
                operation_hash: [8; 32],
                grant_hash: [9; 32],
                record_hash: *blake3::hash(&bytes).as_bytes(),
                record_len: bytes.len() as u32,
                sequence: 1,
            },
        };
        let scope = Scope::from_ticket(
            &ticket,
            blake3::hash(ticket.text().as_bytes()).as_bytes(),
            peer(),
        )
        .unwrap();
        (ticket, scope, key, bytes)
    }

    fn issue(scope: &Scope) -> Pending {
        Pending::issue(scope.clone(), &scope.client, &scope.host).unwrap()
    }

    #[test]
    fn exact_ticket_and_fresh_proof_authorize_only_exact_ciphertext() {
        let (_, scope, key, bytes) = fixture();
        let pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        pending
            .authorize(&scope.client, &scope.host, &proof)
            .unwrap()
            .check(&bytes)
            .unwrap();
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        let pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        assert!(pending
            .authorize(&scope.client, &scope.host, &proof)
            .unwrap()
            .check(&bad)
            .is_err());
    }

    #[test]
    fn wrong_ticket_and_peer_pins_fail_before_authorization() {
        let (ticket, scope, key, _) = fixture();
        assert!(Scope::from_ticket(&ticket, &[0; 32], scope.client).is_err());
        assert!(Scope::from_ticket(
            &ticket,
            blake3::hash(ticket.text().as_bytes()).as_bytes(),
            scope.host
        )
        .is_err());
        assert!(Pending::issue(scope.clone(), &peer(), &scope.host).is_err());
        assert!(Pending::issue(scope.clone(), &scope.client, &peer()).is_err());
        let pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        assert!(pending.authorize(&peer(), &scope.host, &proof).is_err());
        let pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        assert!(pending.authorize(&scope.client, &peer(), &proof).is_err());
    }

    #[test]
    fn changed_scope_fields_and_wrong_domain_or_key_fail() {
        let (_, scope, key, _) = fixture();
        let attacker = SigningKey::generate(&mut rand_crypto::rng());
        let pending = issue(&scope);
        assert!(scope.sign(pending.challenge(), &attacker).is_err());
        assert!(scope.sign(&[0; 32], &key).is_err());
        let changed = [
            Scope {
                ticket_hash: [9; 32],
                ..scope.clone()
            },
            Scope {
                workload: [9; 32],
                ..scope.clone()
            },
            Scope {
                key_epoch: 2,
                ..scope.clone()
            },
            Scope {
                replica_epoch: 2,
                ..scope.clone()
            },
            Scope {
                membership: [9; 32],
                ..scope.clone()
            },
            Scope {
                sequence: 2,
                ..scope.clone()
            },
            Scope {
                operation: [9; 32],
                ..scope.clone()
            },
            Scope {
                record: [9; 32],
                ..scope.clone()
            },
            Scope {
                record_len: scope.record_len + 1,
                ..scope.clone()
            },
            Scope {
                profile: 1,
                ..scope.clone()
            },
            Scope {
                manifest: [9; 32],
                ..scope.clone()
            },
            Scope {
                envelope: [9; 32],
                ..scope.clone()
            },
            Scope {
                client: peer(),
                ..scope.clone()
            },
            Scope {
                host: peer(),
                ..scope.clone()
            },
        ];
        for other in changed {
            let pending = issue(&scope);
            let proof = other.sign(pending.challenge(), &key).unwrap();
            assert!(pending
                .authorize(&scope.client, &scope.host, &proof)
                .is_err());
        }
        let pending = issue(&scope);
        let mut transcript = scope.transcript(pending.challenge()).unwrap();
        transcript[0] ^= 1;
        let proof = key.sign(&transcript).to_bytes();
        assert!(pending
            .authorize(&scope.client, &scope.host, &proof)
            .is_err());
        let pending = issue(&scope);
        let proof = attacker
            .sign(&scope.transcript(pending.challenge()).unwrap())
            .to_bytes();
        assert!(pending
            .authorize(&scope.client, &scope.host, &proof)
            .is_err());
    }

    #[test]
    fn fresh_challenge_and_expiry_reject_replayed_proof() {
        let (_, scope, key, bytes) = fixture();
        let pending = issue(&scope);
        let old = *pending.challenge();
        let proof = scope.sign(&old, &key).unwrap();
        pending
            .authorize(&scope.client, &scope.host, &proof)
            .unwrap()
            .check(&bytes)
            .unwrap();
        let pending = issue(&scope);
        assert_ne!(*pending.challenge(), old);
        assert!(pending
            .authorize(&scope.client, &scope.host, &proof)
            .is_err());
        let mut pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        pending.deadline = Instant::now();
        assert!(pending
            .authorize(&scope.client, &scope.host, &proof)
            .is_err());
        let pending = issue(&scope);
        let proof = scope.sign(pending.challenge(), &key).unwrap();
        let mut token = pending
            .authorize(&scope.client, &scope.host, &proof)
            .unwrap();
        token.deadline = Instant::now();
        assert!(token.check(&bytes).is_err());
    }

    #[test]
    fn multi_fetch_proof_is_bound_to_the_exact_target_ticket() {
        use crate::replica_lab::MultiTicket;
        let (mut t, _, key, bytes) = fixture();
        let first = t.approval.receiver;
        let second = peer();
        let members = [
            Member {
                peer: first,
                store: true,
                catch_up: false,
            },
            Member {
                peer: second,
                store: true,
                catch_up: false,
            },
        ];
        t.roster = replica_membership::issue(&t.context, &members, &key).unwrap();
        t.membership_hash = *blake3::hash(&t.roster).as_bytes();
        let other = Ticket {
            context: t.context,
            policy: t.policy,
            authority: t.authority,
            roster: t.roster.clone(),
            membership_hash: t.membership_hash,
            approval: Approval {
                receiver: second,
                operation_hash: [12; 32],
                grant_hash: [13; 32],
                ..t.approval
            },
        };
        let a = MultiTicket::new(t).unwrap();
        let b = MultiTicket::new(other).unwrap();
        let a_pin = *blake3::hash(a.text().as_bytes()).as_bytes();
        let b_pin = *blake3::hash(b.text().as_bytes()).as_bytes();
        let client = peer();
        let sa = Scope::from_multi_ticket(&a, &a_pin, client).unwrap();
        let sb = Scope::from_multi_ticket(&b, &b_pin, client).unwrap();
        assert!(Scope::from_multi_ticket(&a, &b_pin, client).is_err());
        assert!(Scope::from_ticket(a.fields(), &a_pin, client).is_err());
        assert!(Scope::from_multi_ticket(&a, &a_pin, first).is_err());
        let pending = Pending::issue(sb.clone(), &client, &second).unwrap();
        let wrong = sa.sign(pending.challenge(), &key).unwrap();
        assert!(pending.authorize(&client, &second, &wrong).is_err());
        let pending = Pending::issue(sb.clone(), &client, &second).unwrap();
        let proof = sb.sign(pending.challenge(), &key).unwrap();
        pending
            .authorize(&client, &second, &proof)
            .unwrap()
            .check(&bytes)
            .unwrap();
    }
}
