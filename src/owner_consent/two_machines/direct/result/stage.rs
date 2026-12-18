//! Public Standard fixture only, never a general upload interface.
//! No sender-controlled lengths, paths, policy, digests or execution.
use super::super::super::{local_limits, MANIFEST, MODULE};
use super::*;
use crate::{local_consent::read, owner_file_access::PrivateTestDir};
use std::process::Command;

const STAGE: &str = "/decentralhost/lab/stage-web-demo/1.0.0";
const WEB: usize = 278;
const WASM: usize = 59;
type Body = [u8; WEB + WASM];

fn stage_port() -> u16 {
    let n = std::env::var("DH_STAGE_PORT").unwrap().parse().unwrap();
    assert!(n != 0 && n != port());
    n
}

fn hashes(body: &Body) -> [u8; 64] {
    let mut both = [0; 64];
    both[..32].copy_from_slice(&Sha256::digest(&body[..WEB]));
    both[32..].copy_from_slice(&Sha256::digest(&body[WEB..]));
    both
}

fn expected() -> [u8; 64] {
    let mut pins = [0; 64];
    pins[..32].copy_from_slice(&fixed::<32>(MANIFEST).unwrap());
    pins[32..].copy_from_slice(&fixed::<32>(MODULE).unwrap());
    pins
}

fn source(root: &Path) -> io::Result<Body> {
    let web = read(&root.join("web.json"), WEB, true).map_err(invalid)?;
    let wasm = read(&root.join("app.wasm"), WASM, true).map_err(invalid)?;
    if web.len() != WEB || wasm.len() != WASM {
        return Err(invalid("unexpected fixture sizes"));
    }
    let mut body = [0; WEB + WASM];
    body[..WEB].copy_from_slice(&web);
    body[WEB..].copy_from_slice(&wasm);
    if hashes(&body) != expected() {
        return Err(invalid("unexpected source package"));
    }
    Ok(body)
}

async fn read_body<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> io::Result<Body> {
    let mut body = [0; WEB + WASM];
    s.read_exact(&mut body).await?;
    expect_eof(s).await?;
    // Check the Yamux write half after EOF, as for the review ticket.
    s.write(&[]).await?;
    Ok(body)
}

fn stage(dir: PrivateTestDir, body: Body) -> io::Result<Option<PrivateTestDir>> {
    let root = dir.path();
    if std::fs::read_dir(root)?.next().is_some() {
        return Err(invalid("stage must start empty"));
    }
    if hashes(&body) != expected() {
        println!("REFUSED package digest mismatch before writing");
        return Ok(None);
    }
    publish_new_private(&root.join("web.json"), &body[..WEB]).map_err(invalid)?;
    publish_new_private(&root.join("app.wasm"), &body[WEB..]).map_err(invalid)?;
    local_limits(root);
    let output = Command::new(std::env::var_os("DH_LOCAL_TEST_CLI").unwrap())
        .current_dir(root)
        .args([
            "check-manifest",
            "web.json",
            "--limits",
            "limits.json",
            "--wasm",
            "app.wasm",
            "--expect-sha256",
            MANIFEST,
            MODULE,
        ])
        .output()?;
    let stdout =
        std::str::from_utf8(&output.stdout).map_err(|_| invalid("invalid static check output"))?;
    let has = |value: &str| stdout.lines().any(|line| line == value);
    if !output.status.success()
        || !output.stderr.is_empty()
        || !has("Static HTTP interface checked. No module executed or placement authorized.")
        || !has(&format!("manifest SHA256 {MANIFEST}"))
        || !has(&format!("wasm SHA256 {MODULE}"))
    {
        return Err(invalid("stage static validation failed"));
    }
    println!(
        "PASS received {WEB} manifest bytes and {WASM} WASM bytes, pins and static CLI verified"
    );
    Ok(Some(dir))
}

async fn response(s: &mut (impl AsyncRead + Unpin)) -> io::Result<bool> {
    let mut code = [0];
    s.read_exact(&mut code).await?;
    match code[0] {
        0 => {
            expect_eof(s).await?;
            Ok(false)
        }
        1 => {
            let mut digests = [0; 64];
            s.read_exact(&mut digests).await?;
            expect_eof(s).await?;
            if digests != expected() {
                return Err(invalid("incorrect stage acknowledgement"));
            }
            Ok(true)
        }
        _ => Err(invalid("unknown stage response")),
    }
}

pub(super) async fn send(
    root: &Path,
    owner: &Keypair,
    host: PeerId,
    corrupt: bool,
) -> io::Result<bool> {
    let mut body = source(root)?;
    if corrupt {
        body[WEB + WASM - 1] ^= 1;
    }
    bounded(EXCHANGE, async {
        dial_at(owner, ip("DH_DIRECT_HOST"), stage_port(), host)
            .await?
            .exchange_protocol(STAGE, |mut s, _, _| async move {
                s.write_all(&body).await?;
                s.close().await?;
                response(&mut s).await
            })
            .await
    })
    .await
}

pub(super) async fn receive_package(
    dir: PrivateTestDir,
    host: &Keypair,
    client: PeerId,
) -> io::Result<Option<(PrivateTestDir, Listener)>> {
    bounded(EXCHANGE, async {
        let listener = Listener::bind_at(
            host,
            stage_port(),
            ip("DH_DIRECT_HOST"),
            ip("DH_DIRECT_CLIENT"),
        )
        .await?;
        publish("peer.txt", &host.public().to_peer_id().to_string());
        listener
            .accept(client)
            .await?
            .exchange_protocol(STAGE, |mut s, _, _| async move {
                let body = read_body(&mut s).await?;
                let digests = hashes(&body);
                let dir = tokio::task::spawn_blocking(move || stage(dir, body))
                    .await
                    .map_err(io::Error::other)??;
                let Some(dir) = dir else {
                    s.write_all(&[0]).await?;
                    s.close().await?;
                    return Ok(None);
                };
                let next =
                    Listener::bind_at(host, port(), ip("DH_DIRECT_HOST"), ip("DH_DIRECT_CLIENT"))
                        .await?;
                s.write_all(&[1]).await?;
                s.write_all(&digests).await?;
                s.close().await?;
                Ok(Some((dir, next)))
            })
            .await
    })
    .await
}

#[test]
fn both_parts_must_match_before_staging() {
    let dir = private_test_dir();
    package(dir.path());
    let original = source(dir.path()).unwrap();
    for index in [0, WEB - 1, WEB, WEB + WASM - 1] {
        let mut bad = original;
        bad[index] ^= 1;
        assert!(stage(private_test_dir(), bad).unwrap().is_none());
    }
    let root = private_test_dir();
    publish_new_private(&root.path().join("app.wasm"), b"existing").unwrap();
    assert!(stage(root, original).is_err());
}

#[tokio::test]
async fn exact_stream_required_in_both_directions() {
    use crate::demo_payload_session::test_io::Duplex;
    use futures::io::Cursor;
    for n in [0, WEB - 1, WEB, WEB + WASM - 1, WEB + WASM, WEB + WASM + 1] {
        let (a, b) = tokio::io::duplex(1024);
        let mut b = Duplex(b);
        b.write_all(&vec![1; n]).await.unwrap();
        b.close().await.unwrap();
        assert_eq!(read_body(&mut Duplex(a)).await.is_ok(), n == WEB + WASM);
    }
    let valid = [&[1u8][..], &expected()].concat();
    assert!(response(&mut Cursor::new(&valid)).await.unwrap());
    assert!(!response(&mut Cursor::new([0])).await.unwrap());
    let mut swapped = valid.clone();
    swapped[1..].rotate_left(32);
    for bad in [
        vec![],
        vec![2],
        vec![0, 0],
        swapped,
        valid[..64].to_vec(),
        [&valid[..], &[0]].concat(),
    ] {
        assert!(response(&mut Cursor::new(bad)).await.is_err());
    }
}

#[tokio::test]
async fn full_package_without_eof_times_out() {
    use crate::demo_payload_session::test_io::Duplex;
    let (a, b) = tokio::io::duplex(1024);
    let mut b = Duplex(b);
    b.write_all(&[1; WEB + WASM]).await.unwrap();
    let result = bounded(
        std::time::Duration::from_millis(100),
        read_body(&mut Duplex(a)),
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
