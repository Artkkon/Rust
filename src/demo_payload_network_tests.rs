use super::{
    serve_one,
    tests::{fixture, slot},
};
use crate::{
    demo_payload_auth::{Operation, Scope},
    demo_payload_transport::{bounded, dial, transfer, Listener},
    demo_payload_wire::{read_frame, write_frame, Expected, Kind},
};
use ed25519_dalek::Signer;
use libp2p::identity::Keypair;
use std::{io, path::Path, time::Duration};

const LIMIT: Duration = Duration::from_secs(8);

async fn request<F>(
    scope: Scope,
    root: &Path,
    host: &Keypair,
    owner: &Keypair,
    authority: [u8; 32],
    input: Option<&[u8]>,
    sign: F,
) -> (io::Result<()>, io::Result<Option<Vec<u8>>>)
where
    F: FnOnce(&Scope) -> Result<[u8; 64], &'static str>,
{
    let listener = Listener::bind(host, 0).await.unwrap();
    let port = listener.port;
    let server = serve_one(listener, root, scope.clone(), authority);
    let caller = transfer(owner, port, scope, input, sign);
    tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller))
}

fn peers(scope: &mut Scope) -> (Keypair, Keypair) {
    let host = Keypair::generate_ed25519();
    let owner = Keypair::generate_ed25519();
    scope.host = host.public().to_peer_id();
    scope.client = owner.public().to_peer_id();
    (host, owner)
}

#[tokio::test]
async fn real_half_close_store_fetch_and_replayed_proof() {
    let (_dir, root, bytes, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let public = signer.verifying_key().to_bytes();
    let mut previous = None;
    let (s, c) = request(
        scope.clone(),
        &root,
        &host,
        &owner,
        public,
        Some(&bytes),
        |challenge| {
            let proof = signer.sign(&challenge.transcript()?).to_bytes();
            previous = Some((challenge.challenge, proof));
            Ok(proof)
        },
    )
    .await;
    s.unwrap();
    assert!(c.unwrap().is_none());
    assert_eq!(std::fs::read(slot(&root, &scope)).unwrap(), bytes);
    let (nonce, proof) = previous.unwrap();
    let (s, c) = request(
        scope.clone(),
        &root,
        &host,
        &owner,
        public,
        Some(&bytes),
        |challenge| {
            assert_ne!(challenge.challenge, nonce);
            Ok(proof)
        },
    )
    .await;
    assert_eq!(
        s.unwrap_err().to_string(),
        "invalid demo workload authority signature"
    );
    assert!(c.is_err());
    scope.operation = Operation::Fetch;
    let (s, c) = request(scope, &root, &host, &owner, public, None, |challenge| {
        Ok(signer.sign(&challenge.transcript()?).to_bytes())
    })
    .await;
    s.unwrap();
    assert_eq!(c.unwrap().unwrap(), bytes);
}

#[tokio::test]
async fn both_noise_peer_pins_and_bad_proof_fail_closed() {
    let (_dir, root, bytes, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let other = Keypair::generate_ed25519();
    let public = signer.verifying_key().to_bytes();
    let (s, c) = request(
        scope.clone(),
        &root,
        &host,
        &other,
        public,
        Some(&bytes),
        |_| panic!("unexpected signing call"),
    )
    .await;
    assert_eq!(s.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(c.is_err());
    let (s, c) = request(
        scope.clone(),
        &root,
        &other,
        &owner,
        public,
        Some(&bytes),
        |_| panic!("unexpected signing call"),
    )
    .await;
    assert_eq!(c.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(s.is_err());
    let (s, c) = request(
        scope.clone(),
        &root,
        &host,
        &owner,
        public,
        Some(&bytes),
        |_| Ok([0; 64]),
    )
    .await;
    assert_eq!(
        s.unwrap_err().to_string(),
        "invalid demo workload authority signature"
    );
    assert!(c.is_err());
    assert!(!slot(&root, &scope).exists());
}

#[tokio::test]
async fn disconnect_after_ready_leaves_no_record_and_rejects_second_connection() {
    let (_dir, root, _, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let server = serve_one(
        listener,
        &root,
        scope.clone(),
        signer.verifying_key().to_bytes(),
    );
    let caller = async {
        dial(&owner, port, scope.host)
            .await?
            .exchange(|mut stream, _, _| async move {
                write_frame(&mut stream, Kind::BeginStore, &[]).await?;
                let (_, challenge) =
                    read_frame(&mut stream, Expected::Control(&[Kind::Challenge])).await?;
                write_frame(
                    &mut stream,
                    Kind::Proof,
                    &signer.sign(&challenge).to_bytes(),
                )
                .await?;
                read_frame(&mut stream, Expected::Control(&[Kind::Ready])).await?;
                assert!(
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
                        .await
                        .is_err()
                );
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "disconnect fixture",
                ))
            })
            .await
    };
    let (s, c) = tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller));
    assert_ne!(s.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(c.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    assert!(!slot(&root, &scope).exists());
}

#[tokio::test]
async fn stalled_authenticated_session_expires_without_publishing() {
    let (_dir, root, _, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let (ready, observed) = tokio::sync::oneshot::channel();
    let server = async {
        let mut serving = Box::pin(serve_one(
            listener,
            &root,
            scope.clone(),
            signer.verifying_key().to_bytes(),
        ));
        tokio::select! {
            result = &mut serving => panic!("session ended before the stall: {result:?}"),
            result = observed => result.unwrap(),
        }
        bounded(Duration::from_millis(100), serving).await
    };
    let caller = async {
        dial(&owner, port, scope.host)
            .await?
            .exchange(|mut stream, _, _| async move {
                write_frame(&mut stream, Kind::BeginStore, &[]).await?;
                read_frame(&mut stream, Expected::Control(&[Kind::Challenge])).await?;
                ready.send(()).unwrap();
                read_frame(&mut stream, Expected::Control(&[Kind::Ready])).await?;
                Ok(())
            })
            .await
    };
    let (s, c) = tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller));
    assert_eq!(s.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_ne!(c.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!slot(&root, &scope).exists());
}

#[tokio::test]
async fn reset_after_complete_payload_is_not_request_fin() {
    let (_dir, root, bytes, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let server = serve_one(
        listener,
        &root,
        scope.clone(),
        signer.verifying_key().to_bytes(),
    );
    let caller = async {
        dial(&owner, port, scope.host)
            .await?
            .exchange(|mut stream, _, _| async move {
                write_frame(&mut stream, Kind::BeginStore, &[]).await?;
                let (_, challenge) =
                    read_frame(&mut stream, Expected::Control(&[Kind::Challenge])).await?;
                write_frame(
                    &mut stream,
                    Kind::Proof,
                    &signer.sign(&challenge).to_bytes(),
                )
                .await?;
                read_frame(&mut stream, Expected::Control(&[Kind::Ready])).await?;
                write_frame(&mut stream, Kind::Payload, &bytes).await?;
                drop(stream); // RST a still-open substream, keep its Noise connection alive.
                futures::future::pending::<io::Result<()>>().await
            })
            .await
    };
    let (s, c) = tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller));
    assert_eq!(
        s.unwrap_err().to_string(),
        "demo request stream reset before completion"
    );
    assert_ne!(c.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!slot(&root, &scope).exists());
}

async fn independent_dial(
    owner: &Keypair,
    port: u16,
    host: libp2p::PeerId,
) -> io::Result<libp2p::core::muxing::StreamMuxerBox> {
    use libp2p::{
        core::{
            transport::{DialOpts, PortUse},
            upgrade, Endpoint, Transport,
        },
        noise, tcp, yamux,
    };
    let addr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
    let mut transport = tcp::tokio::Transport::default()
        .upgrade(upgrade::Version::V1)
        .authenticate(noise::Config::new(owner).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let (remote, mux) = transport
        .dial(
            addr,
            DialOpts {
                role: Endpoint::Dialer,
                port_use: PortUse::New,
            },
        )
        .unwrap()
        .await?;
    assert_eq!(remote, host);
    Ok(mux)
}

#[tokio::test]
async fn production_rpc_is_not_negotiated_on_the_demo_listener() {
    use futures::future::poll_fn;
    use libp2p::core::muxing::StreamMuxer;
    use std::pin::Pin;
    let (_dir, root, _, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let server = serve_one(
        listener,
        &root,
        scope.clone(),
        signer.verifying_key().to_bytes(),
    );
    let caller = async {
        let mut mux = independent_dial(&owner, port, scope.host).await?;
        let raw = poll_fn(|cx| Pin::new(&mut mux).poll_outbound(cx)).await?;
        let negotiation = multistream_select::dialer_select_proto(
            raw,
            ["/decentral-host/blind-rpc/1.0.0"],
            multistream_select::Version::V1,
        );
        tokio::select! {
            result = negotiation => result.map(|_| ()).map_err(io::Error::other),
            result = poll_fn(|cx| Pin::new(&mut mux).poll_inbound(cx)) => result.map(|_| ()),
        }
    };
    let (s, c) = tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller));
    assert_ne!(s.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_ne!(c.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!slot(&root, &scope).exists());
}

#[tokio::test]
async fn host_refuses_another_stream_on_the_same_authenticated_connection() {
    use futures::{future::poll_fn, AsyncReadExt};
    use libp2p::core::muxing::StreamMuxer;
    use std::pin::Pin;
    let (_dir, root, _, mut scope, signer) = fixture();
    let (host, owner) = peers(&mut scope);
    let listener = Listener::bind(&host, 0).await.unwrap();
    let port = listener.port;
    let first_negotiated = std::cell::Cell::new(false);
    let server = serve_one(
        listener,
        &root,
        scope.clone(),
        signer.verifying_key().to_bytes(),
    );
    let caller = async {
        // An independent peer that permits two streams locally exercises the
        // host's limit, rather than the guard in our normal dialer.
        let mut mux = independent_dial(&owner, port, scope.host).await?;
        let a = poll_fn(|cx| Pin::new(&mut mux).poll_outbound(cx)).await?;
        let b = poll_fn(|cx| Pin::new(&mut mux).poll_outbound(cx)).await?;
        let protocols = [crate::demo_payload_transport::PROTOCOL];
        let exercise = async {
            let (_, mut first) = multistream_select::dialer_select_proto(
                a,
                protocols,
                multistream_select::Version::V1,
            )
            .await
            .map_err(io::Error::other)?;
            write_frame(&mut first, Kind::BeginStore, &[]).await?;
            read_frame(&mut first, Expected::Control(&[Kind::Challenge])).await?;
            first_negotiated.set(true);
            let (_, mut second) = multistream_select::dialer_select_proto(
                b,
                protocols,
                multistream_select::Version::V1,
            )
            .await
            .map_err(io::Error::other)?;
            write_frame(&mut second, Kind::BeginStore, &[]).await?;
            let mut byte = [0];
            second.read_exact(&mut byte).await?;
            panic!("second stream received an application response");
        };
        tokio::select! {
            result = exercise => result,
            result = poll_fn(|cx| Pin::new(&mut mux).poll_inbound(cx)) => {
                result?;
                panic!("unexpected inbound stream at dialer");
            }
        }
    };
    let (s, c): (_, io::Result<()>) = tokio::join!(bounded(LIMIT, server), bounded(LIMIT, caller));
    assert!(first_negotiated.get());
    assert_ne!(s.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_ne!(c.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!slot(&root, &scope).exists());
}

#[tokio::test]
async fn cancelled_waiter_cannot_release_an_active_file_job() {
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let first = tokio::spawn(super::file_job(move || {
        started.send(()).unwrap();
        wait.recv_timeout(LIMIT).unwrap();
        Ok(())
    }));
    tokio::time::timeout(LIMIT, running).await.unwrap().unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let mut second = tokio::spawn(super::file_job(|| Ok(())));
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut second)
        .await
        .is_err());
    release.send(()).unwrap();
    tokio::time::timeout(LIMIT, second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

// Re-exec this test only as the host. The child receives the same public CLI
// arguments as demo-dhpf-serve. The owner signing fixture stays in the parent.
#[tokio::test]
async fn separate_process_store_fetch_across_yamux_window() {
    use std::{ffi::OsString, process::Stdio};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        process::Command,
    };
    const CHILD: &str = "DH_TEST_DHPF_HOST_ARGS";
    if let Some(args) = std::env::var_os(CHILD) {
        let fields: Vec<String> = serde_json::from_str(args.to_str().unwrap()).unwrap();
        super::run(fields.into_iter().map(OsString::from))
            .await
            .unwrap();
        return;
    }

    let (_dir, root, mut bytes, mut scope, signer) = fixture();
    let owner = Keypair::generate_ed25519();
    scope.client = owner.public().to_peer_id();
    let header = crate::dhdr_format::HEADER_LEN;
    let size = 768 * 1024u32;
    bytes[header - 4..header].copy_from_slice(&size.to_be_bytes());
    bytes.resize(header + size as usize + 16, 0x37);
    scope.record_hash = *blake3::hash(&bytes).as_bytes();
    scope.record_len = bytes.len() as u32;
    for (name, operation) in [("store", Operation::Store), ("fetch", Operation::Fetch)] {
        scope.operation = operation;
        let fields = [
            root.to_str().unwrap().to_owned(),
            "0".into(),
            scope.client.to_string(),
            hex::encode(signer.verifying_key().to_bytes()),
            name.into(),
            hex::encode(scope.workload_id),
            scope.key_epoch.to_string(),
            hex::encode(scope.record_hash),
            scope.record_len.to_string(),
        ];
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "demo_payload_server::network_tests::separate_process_store_fetch_across_yamux_window", "--nocapture"])
            .env(CHILD, serde_json::to_string(&fields).unwrap())
            .stdin(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        bounded(LIMIT, async {
            let (port, host) = loop {
                let line = output
                    .next_line()
                    .await?
                    .ok_or_else(|| io::Error::other("host exited before bind"))?;
                if let Some((_, address)) = line.split_once("DHPF listening on 127.0.0.1:") {
                    let (port, id) = address.split_once("; host PeerId ").unwrap();
                    break (port.parse().unwrap(), id.parse().unwrap());
                }
            };
            scope.host = host;
            let approved = scope.clone();
            let input = (operation == Operation::Store).then_some(bytes.as_slice());
            let response = transfer(&owner, port, approved, input, |challenge| {
                Ok(signer.sign(&challenge.transcript()?).to_bytes())
            })
            .await?;
            if operation == Operation::Fetch {
                assert_eq!(response.unwrap(), bytes);
            } else {
                assert!(response.is_none());
            }
            assert!(child.wait().await?.success());
            Ok(())
        })
        .await
        .unwrap();
    }
}
