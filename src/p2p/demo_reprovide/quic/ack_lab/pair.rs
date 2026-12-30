//! Split the lab over two independent endpoints. Each endpoint uses
//! only its own disposable profile and never requests the other key.
use super::*;

pub(in crate::p2p::demo_reprovide::quic) struct Released {
    grant: [u8; 32],
    digest: [u8; 32],
    sent: usize,
    processed: usize,
    duplicates: usize,
}

// A has the only snapshot-capable behaviour. B can be entered only from
// one of the two expected local outcomes, never on a generic network error.
pub(in crate::p2p::demo_reprovide::quic) async fn release(
    route: &Route,
    root: &Path,
    instance: &str,
    policy: &Policy,
) -> Result<Released, Error> {
    let (key, dir) = reopen_at(root, route.local_peer, instance)?;
    let (mut access, snapshot) = if route.serving {
        let grant = policy.read(&root.join("read.dhqr"), grant::now()?)?;
        let r = &grant.reference;
        let snapshot = Snapshot::load(
            root,
            &r.slot,
            r.digest,
            Some(r.discovery),
            route.remote_peer,
        )?;
        snapshot.admit()?;
        (Access::Publisher { grant, dir }, Some(snapshot))
    } else {
        (
            Access::Client {
                policy: Box::new(policy.clone()),
                dir,
                accepted: None,
            },
            None,
        )
    };
    let mut audit = Audit {
        relay_only: true,
        ..Audit::default()
    };
    let result = transfer(key, route, &mut access, snapshot.as_ref(), Some(&mut audit)).await;
    let err = result
        .err()
        .ok_or("unexpected success on withheld circuit")?;
    let outcome = if route.serving {
        if !audit.closed_before_ack || audit.sent != 1 || audit.pending.is_none() {
            return Err(err);
        }
        "STOPPED_UNCONFIRMED"
    } else {
        if !err.is::<Withheld>() || audit.received != 1 || audit.processed != 1 {
            return Err(err);
        }
        "COMMITTED_ACK_WITHHELD"
    };
    let (grant, dir) = active(&access)?;
    one_marker(dir, grant)?;
    let digest = grant.reference.digest;
    println!("RELAY_A {outcome} SHA256 {}", hex::encode(digest));
    Ok(Released {
        grant: Sha256::digest(&grant.wire).into(),
        digest,
        sent: audit.sent,
        processed: audit.processed,
        duplicates: audit.received.saturating_sub(audit.processed),
    })
}

impl Released {
    pub(in crate::p2p::demo_reprovide::quic) async fn confirm(
        self,
        route: &Route,
        root: &Path,
        instance: &str,
        policy: Policy,
    ) -> Result<(), Error> {
        let (key, dir) = reopen_at(root, route.local_peer, instance)?;
        let now = grant::now()?;
        let (access, pending) = if route.serving {
            let (access, pending) = publisher_record(root, dir, &policy, now)?;
            (access, Some(pending))
        } else {
            (reader_record(dir, policy, now)?, None)
        };
        let (grant, dir) = active(&access)?;
        if route.serving != (self.sent == 1)
            || grant.reference.digest != self.digest
            || <[u8; 32]>::from(Sha256::digest(&grant.wire)) != self.grant
        {
            return Err("authorization changed between circuits".into());
        }
        let mut audit = Audit {
            pending,
            ..Audit::default()
        };
        receipt_only(&key, route, &access, &mut audit).await?;
        one_marker(dir, grant)?;
        if audit.pending.is_some() || audit.sent != 0 || audit.received != 0 || audit.processed != 0
        {
            return Err("unexpected activity on receipt circuit".into());
        }
        println!(
            "RELAY_B RECEIPT_CONFIRMED sent={} processed={} duplicates={} SHA256 {}",
            self.sent,
            self.processed,
            self.duplicates,
            hex::encode(self.digest)
        );
        Ok(())
    }
}
