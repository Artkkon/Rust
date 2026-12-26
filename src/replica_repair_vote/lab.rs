//! Offline laboratory commands. Only manually pinned, quiescent genesis
//! membership is supported. Not a current-head service or network endpoint.
use super::*;
use std::ffi::{OsStr, OsString};

const ROSTER: &str = "membership.dhrm";
const USAGE:&str="expected --workload <hex> --key-epoch <decimal> --expect-authority <hex> --expect-membership <hex>";

fn field(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<OsString, &'static str> {
    if args.next().as_deref() != Some(OsStr::new(name)) {
        return Err("unexpected or missing vote laboratory argument");
    }
    args.next().ok_or("missing vote laboratory value")
}

fn decode<const L: usize>(value: OsString) -> Result<[u8; L], &'static str> {
    let s = value.to_str().ok_or("non-UTF8 vote laboratory field")?;
    if s.len() != L * 2 {
        return Err("invalid vote laboratory hex length");
    }
    let mut bytes = [0; L];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| "invalid vote laboratory hex")?;
    Ok(bytes)
}

pub(crate) struct Pins {
    context: Context,
    authority: [u8; 32],
    membership: [u8; 32],
}

impl Pins {
    pub(crate) fn parse(args: &mut impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let workload = decode(field(args, "--workload")?)?;
        let epoch = field(args, "--key-epoch")?;
        let text = epoch.to_str().ok_or(USAGE)?;
        let key_epoch: u32 = text.parse().map_err(|_| USAGE)?;
        if text != key_epoch.to_string() {
            return Err("noncanonical key epoch");
        }
        let authority = decode(field(args, "--expect-authority")?)?;
        let membership = decode(field(args, "--expect-membership")?)?;
        let context = Context {
            workload,
            key_epoch,
            replica_epoch: 1,
        };
        if workload == [0; 32] || membership == [0; 32] || !(1..=0x7fff_ffff).contains(&key_epoch) {
            return Err("invalid laboratory genesis pins");
        }
        strict_key(&authority)?;
        Ok(Self {
            context,
            authority,
            membership,
        })
    }

    fn verify(&self, bytes: &[u8]) -> Result<VerifiedMembership, &'static str> {
        let old =
            VerifiedMembership::verify(bytes, self.context, &self.membership, &self.authority)?;
        voters(&old)?;
        Ok(old)
    }

    fn load(&self, path: &Path) -> Result<(Vec<u8>, VerifiedMembership), &'static str> {
        let bytes = read(path, replica_membership::MAX_BYTES)?;
        let old = self.verify(&bytes)?;
        Ok((bytes, old))
    }
}

pub(crate) fn membership_arg(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<PathBuf, &'static str> {
    Ok(field(args, "--membership")?.into())
}

pub(crate) struct Ballot {
    bytes: [u8; REQUEST_LEN],
    pin: [u8; 32],
}

impl Ballot {
    pub(crate) fn parse(args: &mut impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let bytes = decode(field(args, "--ballot")?)?;
        let pin = decode(field(args, "--expect-ballot")?)?;
        Ok(Self { bytes, pin })
    }

    fn scope(&self, old: &VerifiedMembership) -> Result<Scope, &'static str> {
        Scope::verify(old, &self.bytes, &self.pin)
    }
}

pub(crate) fn authorization_arg(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<[u8; AUTH_LEN], &'static str> {
    decode(field(args, "--authorization")?)
}

pub(crate) fn initialize(
    root: &Path,
    expected: &PeerId,
    pins: &Pins,
    membership: &Path,
) -> Result<(), &'static str> {
    let (bytes, old) = pins.load(membership)?;
    if !voters(&old)?.contains(&peer_key(expected)?) {
        return Err("laboratory identity is not a genesis voter");
    }
    VoteStore::initialize(root, expected)?;
    let _store = VoteStore::open(root, expected)?;
    let path = root.join(ROSTER);
    crate::owner_file_access::publish_new_private(&path, &bytes)?;
    let (saved, _) = pins.load(&path)?;
    if saved != bytes {
        return Err("retained roster differs; preserve evidence");
    }
    Ok(())
}

pub(crate) fn cast(
    root: &Path,
    expected: &PeerId,
    pins: &Pins,
    ballot: &Ballot,
    authorization: &[u8; AUTH_LEN],
    key: &Keypair,
) -> Result<Vec<u8>, &'static str> {
    cast_at(
        root,
        expected,
        pins,
        ballot,
        authorization,
        key,
        crate::replica_lab::clock,
    )
}

fn cast_at(
    root: &Path,
    expected: &PeerId,
    pins: &Pins,
    ballot: &Ballot,
    authorization: &[u8; AUTH_LEN],
    key: &Keypair,
    clock: impl Fn() -> Result<u64, &'static str>,
) -> Result<Vec<u8>, &'static str> {
    if key.public().to_peer_id() != *expected {
        return Err("wrong laboratory voting identity");
    }
    let store = VoteStore::open(root, expected)?;
    let (_, old) = pins.load(&root.join(ROSTER))?;
    let scope = ballot.scope(&old)?;
    let live = scope.authorize(authorization, clock()?)?;
    store.cast_at(&live, key, clock)
}

// Shared bounded CLI parser; the verifier still enforces the threshold.
pub(crate) fn parse_votes(
    mut args: impl Iterator<Item = OsString>,
) -> Result<Vec<[u8; VOTE_LEN]>, &'static str> {
    let mut votes = Vec::new();
    while let Some(flag) = args.next() {
        if flag != "--vote" || votes.len() == N {
            return Err("unexpected or excessive quorum vote arguments");
        }
        votes.push(decode(args.next().ok_or("missing quorum vote")?)?);
    }
    Ok(votes)
}

pub(crate) fn verify_quorum(mut args: impl Iterator<Item = OsString>) -> Result<(), &'static str> {
    let pins = Pins::parse(&mut args)?;
    let membership = membership_arg(&mut args)?;
    let ballot = Ballot::parse(&mut args)?;
    let votes = parse_votes(args)?;
    let (_, old) = pins.load(&membership)?;
    let scope = ballot.scope(&old)?;
    let refs: Vec<_> = votes.iter().map(|v| v.as_slice()).collect();
    let count = scope.verify_quorum(&refs)?;
    println!("Verified historical repair ballot quorum: {count} of 5");
    println!("Ballot BLAKE3 {}", hex::encode(ballot.pin));
    println!("Signature aggregation only. No live authorization, transition, grant, fencing, admission or activation.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn offline_lab_pins_protected_store_and_live_cast() {
        let keys: Vec<_> = (0..5).map(|_| Keypair::generate_ed25519()).collect();
        let authority = SigningKey::generate(&mut rand_crypto::rng());
        let candidate = Keypair::generate_ed25519();
        let successor = SigningKey::generate(&mut rand_crypto::rng());
        let ctx = Context {
            workload: [7; 32],
            key_epoch: 1,
            replica_epoch: 1,
        };
        let members: Vec<_> = keys
            .iter()
            .map(|k| Member {
                peer: k.public().to_peer_id(),
                store: true,
                catch_up: false,
            })
            .collect();
        let roster = replica_membership::issue(&ctx, &members, &authority).unwrap();
        let pins = Pins {
            context: ctx,
            authority: authority.verifying_key().to_bytes(),
            membership: *blake3::hash(&roster).as_bytes(),
        };
        let old = pins.verify(&roster).unwrap();
        let remove = members[0].peer;
        let mut next = members[1..].to_vec();
        next.push(Member {
            peer: candidate.public().to_peer_id(),
            store: true,
            catch_up: false,
        });
        let body = replica_membership::body(
            &Context {
                replica_epoch: 2,
                ..ctx
            },
            &next,
        )
        .unwrap();
        let mut request = request_body(
            &old,
            [2; 32],
            *blake3::hash(&body).as_bytes(),
            remove,
            candidate.public().to_peer_id(),
            successor.verifying_key().to_bytes(),
        )
        .unwrap();
        request.extend(authority.sign(&owner_transcript(ctx, &request)).to_bytes());
        let ballot = Ballot {
            pin: *blake3::hash(&request).as_bytes(),
            bytes: request.try_into().unwrap(),
        };
        let mut auth = authorization_body(&ballot.pin, &[3; 32], 100, 160).unwrap();
        let mut transcript = SCOPED_DOMAIN.to_vec();
        transcript.extend(ctx.workload);
        transcript.extend(ctx.replica_epoch.to_be_bytes());
        transcript.extend(authorization_message(&auth));
        auth.extend(authority.sign(&transcript).to_bytes());
        let auth: [u8; AUTH_LEN] = auth.try_into().unwrap();
        let root = crate::owner_file_access::private_test_dir();
        let membership = root.path().join("source.dhrm");
        crate::owner_file_access::publish_new_private(&membership, &roster).unwrap();
        let outsider = root.path().join("outsider");
        assert!(initialize(
            &outsider,
            &candidate.public().to_peer_id(),
            &pins,
            &membership
        )
        .is_err());
        assert!(!outsider.exists());
        let mut votes = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let dir = root.path().join(format!("voter-{i}"));
            let peer = key.public().to_peer_id();
            assert!(cast_at(&dir, &peer, &pins, &ballot, &auth, key, || Ok(100)).is_err());
            initialize(&dir, &peer, &pins, &membership).unwrap();
            assert!(initialize(&dir, &peer, &pins, &membership).is_err());
            let wrong = Pins {
                context: ctx,
                authority: pins.authority,
                membership: [9; 32],
            };
            assert!(cast_at(&dir, &peer, &wrong, &ballot, &auth, key, || Ok(100)).is_err());
            assert!(cast_at(&dir, &peer, &pins, &ballot, &auth, &candidate, || Ok(100)).is_err());
            assert!(cast_at(&dir, &peer, &pins, &ballot, &auth, key, || Ok(160)).is_err());
            let signed = cast_at(&dir, &peer, &pins, &ballot, &auth, key, || Ok(100)).unwrap();
            assert_eq!(
                cast_at(&dir, &peer, &pins, &ballot, &auth, key, || Ok(101)).unwrap(),
                signed
            );
            votes.push(signed);
            // A corrupted retained roster must fail even for a valid replay.
            std::fs::write(dir.join(ROSTER), b"broken").unwrap();
            assert!(cast_at(&dir, &peer, &pins, &ballot, &auth, key, || Ok(102)).is_err());
            assert_eq!(
                std::fs::read(dir.join(ROSTER)).unwrap().as_slice(),
                b"broken"
            );
        }
        let args = vec![
            "--workload".into(),
            hex::encode(ctx.workload).into(),
            "--key-epoch".into(),
            "1".into(),
            "--expect-authority".into(),
            hex::encode(pins.authority).into(),
            "--expect-membership".into(),
            hex::encode(pins.membership).into(),
            "--membership".into(),
            membership.into(),
            "--ballot".into(),
            hex::encode(ballot.bytes).into(),
            "--expect-ballot".into(),
            hex::encode(ballot.pin).into(),
        ];
        let mut args: Vec<OsString> = args;
        for vote in &votes[..3] {
            args.extend([OsString::from("--vote"), hex::encode(vote).into()]);
        }
        assert!(verify_quorum(args.clone().into_iter()).is_err());
        let mut duplicate = args.clone();
        duplicate.extend([OsString::from("--vote"), hex::encode(&votes[0]).into()]);
        assert!(verify_quorum(duplicate.into_iter()).is_err());
        args.extend([OsString::from("--vote"), hex::encode(&votes[3]).into()]);
        assert!(verify_quorum(args.clone().into_iter()).is_ok());
        args.push("--unexpected".into());
        assert!(verify_quorum(args.into_iter()).is_err());
    }
}
