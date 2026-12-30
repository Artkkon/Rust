//! Run both A endpoints and their relay in a process that exits without
//! destructors. The parent owns cleanup, the original approvals and B.
//! No child mode, user-selected profile path or exit hook in the shipped CLI.
use super::*;
use std::process::{Command, Stdio};

pub(super) const COMMITTED: i32 = 86;
const CHILD: &str = "DH_TEST_RECEIPT_CRASH";

// Only disposable paths and public pins travel over the test pipe. Neither
// the challenge nor a copy of the pending/committed bytes returns to us.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    profiles: Profiles,
    host: String,
    client: String,
    workload: String,
    issuer: String,
}

async fn commit_child() -> Result<(), Error> {
    let input: Setup = serde_json::from_reader(std::io::stdin().take(16384))?;
    let host = input.host.parse()?;
    let client = input.client.parse()?;
    let policy = Policy::new(host, client, &input.workload, &input.issuer)?;
    let silent = reserve()?;
    let first = [reserve()?, reserve()?, reserve()?];
    let a = Circuit::new(host, client, &first, &silent)?;
    tokio::time::timeout(
        Duration::from_secs(45),
        withhold(&a, &input.profiles, policy, first, true),
    )
    .await??;
    Err("child never reached the commit boundary".into())
}

fn stop_after_commit(setup: &Setup) -> Result<(), Error> {
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "p2p::demo_reprovide::quic::ack_lab::restart::receipt_after_process_exit_cannot_release_or_confirm_twice",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let write = serde_json::to_writer(child.stdin.take().ok_or("missing child pipe")?, setup);
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err("commit process stalled".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    write?;
    assert_eq!(
        status.code(),
        Some(COMMITTED),
        "required exit between commit and ACK"
    );
    Ok(())
}

fn check_incomplete_state(grant: &grant::Grant, expected: Receipt) -> Result<(), Error> {
    // Perturb separate synthetic records. Do not repair A's state in the test.
    let tmp = crate::owner_file_access::private_test_dir();
    let dir = tmp.path();
    let recover = || Receipt::recover(dir, grant);
    let foreign = dir.join("foreign.dhqr-used");
    let file = dir.join(PENDING);
    let bytes = expected.expectation();
    publish_new_private(&file, &bytes)?;
    assert!(recover().is_err());
    publish_new_private(&foreign, b"DHQR-used-v1")?;
    assert!(recover().is_err());
    std::fs::rename(foreign, dir.join(grant.marker_name()))?;
    assert!(recover()? == expected);
    for i in [0, bytes.len() - 65, bytes.len() - 33] {
        let mut damaged = bytes.clone();
        damaged[i] ^= 1;
        std::fs::write(&file, damaged)?;
        assert!(recover().is_err());
    }
    std::fs::write(&file, &bytes[..bytes.len() - 1])?;
    assert!(recover().is_err());
    std::fs::write(&file, [bytes.as_slice(), &[0]].concat())?;
    assert!(recover().is_err());
    Ok(())
}

#[tokio::test]
async fn receipt_after_process_exit_cannot_release_or_confirm_twice() -> Result<(), Error> {
    if std::env::var_os(CHILD).is_some() {
        return commit_child().await;
    }
    after_process_exit(false).await
}

#[tokio::test]
async fn receipt_after_process_exit_lost_echo_is_final_only_at_publisher() -> Result<(), Error> {
    after_process_exit(true).await
}

async fn after_process_exit(lose_echo: bool) -> Result<(), Error> {
    let silent = reserve()?;
    let second = [reserve()?, reserve()?, reserve()?];
    let ci = second[1].local_addr()?.port().to_string();
    let hi = second[0].local_addr()?.port().to_string();
    let client = fixture::prepare(Role::Client, &ci)?;
    let workload = hex::encode(rand::random::<[u8; 32]>());
    let host = fixture::prepare(
        Role::Publisher {
            client: client.peer,
            workload: workload.clone(),
        },
        &hi,
    )?;
    let b = Circuit::new(host.peer, client.peer, &second, &silent)?;
    let setup = Setup {
        profiles: Profiles::new(&host, &client, hi, ci),
        host: host.peer.to_string(),
        client: client.peer.to_string(),
        workload,
        issuer: host.publisher.clone().ok_or("missing synthetic issuer")?,
    };
    let p = &setup.profiles;
    let policy = Policy::new(host.peer, client.peer, &setup.workload, &setup.issuer)?;
    assert!(recover_publisher(p, host.peer, &policy, grant::now()?).is_err());
    assert!(recover_reader(p, client.peer, policy.clone(), grant::now()?).is_err());

    stop_after_commit(&setup)?;
    let now = grant::now()?;
    // Change only one pin at a time. Both local key files must still match.
    assert!(recover_publisher(p, b.via.peer, &policy, now).is_err());
    assert!(recover_reader(p, b.via.peer, policy.clone(), now).is_err());
    let wrong = Policy::new(
        host.peer,
        client.peer,
        &setup.workload,
        &hex::encode(grant::peer_key(b.via.peer)?.to_bytes()),
    )?;
    assert!(recover_publisher(p, host.peer, &wrong, now).is_err());
    assert!(recover_reader(p, client.peer, wrong, now).is_err());
    for at in [0, now + 600] {
        assert!(recover_publisher(p, host.peer, &policy, at).is_err());
        assert!(recover_reader(p, client.peer, policy.clone(), at).is_err());
    }

    let (sender, publisher, pending) = recover_publisher(p, host.peer, &policy, now)?;
    let (recipient, reader) = recover_reader(p, client.peer, policy.clone(), now)?;
    let (issued, hd) = active(&publisher)?;
    let (accepted, cd) = active(&reader)?;
    assert!(issued.wire == accepted.wire);
    let committed = Receipt::load(cd, pending.grant, pending.digest)?;
    assert!(committed == pending);
    let record = Receipt::file(cd, committed.grant);
    let bytes = std::fs::read(&record)?;
    check_incomplete_state(issued, pending)?;
    assert!(!hd.join(CONFIRMED).try_exists()?);

    // Remove the source from the exercise. B must not reload the snapshot.
    std::fs::rename(p.host.join("vault_slots"), p.host.join("offline"))?;
    let deadline = Duration::from_secs(30);
    if lose_echo {
        let mut host_audit = Audit {
            pending: Some(pending),
            withhold_echo: true,
            ..Audit::default()
        };
        let mut client_audit = Audit::default();
        drop(second);
        // Keep polling the client independently. Cancelling its future on
        // the first error would say nothing about the remote outcome.
        let (hub, send, read) = tokio::time::timeout(deadline, async {
            tokio::join!(
                b.serve(),
                receipt_only(&sender, &b.server, &publisher, &mut host_audit),
                receipt_only(&recipient, &b.reader, &reader, &mut client_audit)
            )
        })
        .await?;
        hub?;
        assert!(send.is_err_and(|e| e.is::<Withheld>()));
        assert!(read.is_err(), "reader accepted a missing receipt response");
        assert!(host_audit.pending.is_none());
        assert_eq!(
            (
                host_audit.sent,
                client_audit.received,
                client_audit.processed
            ),
            (0, 0, 0)
        );
    } else {
        tokio::time::timeout(deadline, resume(&b, p, policy.clone(), second)).await??;
    }
    assert!(std::fs::read(hd.join(CONFIRMED))? == pending.expectation());
    assert!(std::fs::read(record)? == bytes);
    assert!(recover_publisher(p, host.peer, &policy, grant::now()?).is_err());
    assert!(issued.consume(hd, grant::now()?).is_err());
    assert!(accepted.consume(cd, grant::now()?).is_err());
    host.tmp.close()?;
    client.tmp.close()?;
    Ok(())
}
