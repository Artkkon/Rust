//! Split the lab over two independent endpoints. Each endpoint uses
//! only its own disposable profile and never requests the other key.
use super::*;

pub(in crate::p2p::demo_reprovide::quic) struct Released {
    standby: Box<ReceiptCircuit>,
    grant: [u8; 32],
    digest: [u8; 32],
    sent: usize,
    processed: usize,
    duplicates: usize,
}

pub(in crate::p2p::demo_reprovide::quic) async fn standby(
    route: &Route,
    root: &Path,
    instance: &str,
) -> Result<Box<ReceiptCircuit>, Error> {
    let (key, _) = reopen_at(root, route.local_peer, instance)?;
    let circuit = ReceiptCircuit::open(&key, route).await?;
    println!("PREFLIGHT B AUTHENTICATED");
    Ok(Box::new(circuit))
}

// Only A has the snapshot protocol. B stays open, but sending a receipt
// requires an expected local outcome on A, never a generic network error.
pub(in crate::p2p::demo_reprovide::quic) async fn release(
    route: &Route,
    standby: Box<ReceiptCircuit>,
    root: &Path,
    instance: &str,
    policy: &Policy,
) -> Result<Released, Error> {
    let (key, dir) = reopen_at(root, route.local_peer, instance)?;
    if route.local_peer != *standby.swarm.local_peer_id()
        || route.remote_peer != standby.remote_peer
        || route.serving != standby.serving
    {
        return Err("receipt participant changed before release".into());
    }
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
        standby: Some(standby),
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
        standby: audit.standby.ok_or("lost receipt circuit")?,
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
        self.standby.exchange(&key, &access, &mut audit).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn losing_the_live_backup_after_commit_never_confirms_or_releases_again(
    ) -> Result<(), Error> {
        let silent = reserve()?;
        let first = [reserve()?, reserve()?, reserve()?];
        let second = [reserve()?, reserve()?, reserve()?];
        let hi = first[0].local_addr()?.port().to_string();
        let ci = first[1].local_addr()?.port().to_string();
        let client = fixture::prepare(Role::Client, &ci)?;
        let workload = hex::encode(rand::random::<[u8; 32]>());
        let host = fixture::prepare(
            Role::Publisher {
                client: client.peer,
                workload: workload.clone(),
            },
            &hi,
        )?;
        let policy = Policy::new(
            host.peer,
            client.peer,
            &workload,
            host.publisher.as_ref().unwrap(),
        )?;
        let a = Circuit::new(host.peer, client.peer, &first, &silent)?;
        let b = Circuit::new(host.peer, client.peer, &second, &silent)?;
        let p = Profiles::new(&host, &client, hi, ci);
        drop(second);
        tokio::time::timeout(Duration::from_secs(40), async {
            let mut hub = Box::pin(b.serve());
            let (sender, receiver) = tokio::select! {
                _ = &mut hub => return Err::<(), Error>("B stopped early".into()),
                ready = tokio::time::timeout(Duration::from_secs(15), async {
                    tokio::try_join!(
                        standby(&b.server, &p.host, &p.host_instance),
                        standby(&b.reader, &p.client, &p.client_instance)
                    )
                }) => ready??,
            };
            drop(first);
            let ((), sent, read) = tokio::select! {
                _ = &mut hub => return Err("B stopped during release".into()),
                result = async { tokio::try_join!(
                    a.serve(),
                    release(&a.server, sender, &p.host, &p.host_instance, &policy),
                    release(&a.reader, receiver, &p.client, &p.client_instance, &policy)
                ) } => result?,
            };
            assert_eq!(sent.digest, read.digest);
            assert_eq!((sent.sent, read.processed, read.duplicates), (1, 1, 0));
            let (_, hd) = p.publisher(host.peer)?;
            let (_, cd) = p.reader(client.peer)?;
            let file = Receipt::file(&cd, read.grant);
            let committed = std::fs::read(&file)?;
            // Deliberately drop only this test relay after both local outcomes.
            drop(hub);
            let (publisher, reader) = tokio::join!(
                sent.confirm(&b.server, &p.host, &p.host_instance, policy.clone()),
                read.confirm(&b.reader, &p.client, &p.client_instance, policy.clone())
            );
            assert!(publisher.is_err() && reader.is_err());
            assert!(!hd.join(CONFIRMED).try_exists()?);
            assert!(std::fs::read(file)? == committed);
            let now = grant::now()?;
            let grant = policy.read(&p.host.join("read.dhqr"), now)?;
            for dir in [hd, cd] {
                one_marker(&dir, &grant)?;
                assert!(grant.consume(&dir, now).is_err());
            }
            Ok(())
        })
        .await??;
        host.tmp.close()?;
        client.tmp.close()?;
        Ok(())
    }
}
