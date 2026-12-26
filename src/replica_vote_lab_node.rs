//! Explicit offline voting for a protected DHRP laboratory identity.
//! No listener, arbitrary state path, key generation, or fallback.
use crate::replica_repair_vote::lab::{self, Ballot, Pins};
use std::ffi::OsString;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let mode = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing repair vote mode")?;
    if mode != "init" && mode != "cast" {
        return Err("repair vote mode must be init or cast".into());
    }
    let (instance, expected) = crate::replica_lab_identity::take_pin(&mut args)?;
    let pins = Pins::parse(&mut args)?;
    // No path can be supplied for the node-local decision store.
    let root = crate::host_offer_store::node_state_directory()?
        .join(format!("node-{instance}"))
        .join("repair-votes");
    if mode == "init" {
        let membership = lab::membership_arg(&mut args)?;
        if args.next().is_some() {
            return Err("unexpected vote init arguments".into());
        }
        let (_key, _identity_lock) = crate::replica_lab_identity::load(&instance, &expected)?;
        lab::initialize(&root, &expected, &pins, &membership)?;
        println!("Initialized pinned genesis repair vote store for {expected}");
        println!("Offline laboratory only. Preserve this store; no reset, listener or activation.");
    } else {
        let ballot = Ballot::parse(&mut args)?;
        let authorization = lab::authorization_arg(&mut args)?;
        if args.next().is_some() {
            return Err("unexpected vote cast arguments".into());
        }
        let (key, _identity_lock) = crate::replica_lab_identity::load(&instance, &expected)?;
        let signed = lab::cast(&root, &expected, &pins, &ballot, &authorization, &key)?;
        println!("Repair vote DHVV: {}", hex::encode(signed));
        println!("Offline laboratory vote only; no membership transition or activation.");
    }
    Ok(())
}
