//! Explicit one-shot, independently pinned repair handoff over Noise/Yamux.
//! No daemon listener, owner secret, new roster or general fetch authority.
use crate::demo_payload_transport::{self as transport, bounded, Listener};
use crate::replica_readiness::repair_candidate::{
    decode,
    reservation::staging::{self, Ticket},
};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{identity::Keypair, PeerId};
use std::{
    ffi::{OsStr, OsString},
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

const PROTOCOL: &str = "/decentralhost/demo/dhrp-repair/1.0.0";
const BEGIN: &[u8; 6] = b"DHNT\0\x01";
const READY: &[u8; 6] = b"DHNY\0\x01";
const END: &[u8; 6] = b"DHNE\0\x01";
const ACK: &[u8; 6] = b"DHNA\0\x01";
type Error = Box<dyn std::error::Error + Send + Sync>;

fn invalid(e: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}
fn clock() -> io::Result<u64> {
    crate::replica_lab::clock().map_err(invalid)
}

struct Scope {
    ticket: Ticket,
    source: PeerId,
    original: [u8; 32],
    pin: [u8; 32],
}

impl Scope {
    fn new(
        ticket: Ticket,
        source: PeerId,
        original: [u8; 32],
        pin: [u8; 32],
    ) -> Result<Self, &'static str> {
        if ticket.network_pin(&source, &original)? != pin {
            return Err("network handoff differs from independent pin");
        }
        Ok(Self {
            ticket,
            source,
            original,
            pin,
        })
    }

    fn peers(&self, source: PeerId, candidate: PeerId) -> io::Result<()> {
        if source != self.source || candidate != self.ticket.peer().map_err(invalid)? {
            return Err(invalid("repair Noise peers differ from approval"));
        }
        self.ticket.require_live(clock()?).map_err(invalid)
    }
}

async fn magic<S: AsyncRead + Unpin>(s: &mut S, expected: &[u8; 6]) -> io::Result<()> {
    let mut bytes = [0; 6];
    s.read_exact(&mut bytes).await?;
    if &bytes != expected {
        return Err(invalid("invalid repair network frame"));
    }
    Ok(())
}

async fn eof<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<()> {
    if s.read(&mut [0u8; 1]).await? != 0 {
        return Err(invalid("unexpected trailing repair bytes"));
    }
    Ok(())
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    scope: &Scope,
    remote: PeerId,
    local: PeerId,
    record: &[u8],
) -> io::Result<[u8; staging::RECEIPT_LEN]> {
    scope.peers(local, remote)?;
    scope.ticket.check_record(record).map_err(invalid)?;
    s.write_all(BEGIN).await?;
    s.write_all(&scope.pin).await?;
    s.flush().await?;
    magic(s, READY).await?;
    scope.peers(local, remote)?;
    s.write_all(record).await?;
    s.write_all(END).await?;
    s.close().await?;
    magic(s, ACK).await?;
    let mut receipt = [0; staging::RECEIPT_LEN];
    s.read_exact(&mut receipt).await?;
    eof(s).await?;
    staging::verify_receipt(&scope.ticket, &receipt, clock()?).map_err(invalid)?;
    Ok(receipt)
}

async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    scope: &Scope,
    remote: PeerId,
    local: PeerId,
    key: &Keypair,
    directory: &Path,
) -> io::Result<[u8; staging::RECEIPT_LEN]> {
    scope.peers(remote, local)?;
    if key.public().to_peer_id() != local {
        return Err(invalid("repair local identity mismatch"));
    }
    magic(s, BEGIN).await?;
    let mut pin = [0; 32];
    s.read_exact(&mut pin).await?;
    if pin != scope.pin {
        return Err(invalid("repair request differs from approved handoff"));
    }
    // Before allowing any record bytes, verify the live reservation or the
    // exact already-staged retry. This does not consume any state.
    staging::preflight(directory, &scope.ticket, clock()?).map_err(invalid)?;
    s.write_all(READY).await?;
    s.flush().await?;
    let mut record = vec![0; scope.ticket.record_len() as usize];
    s.read_exact(&mut record).await?;
    magic(s, END).await?;
    eof(s).await?;
    crate::demo_payload_session::check_write_half(s).await?;
    scope.peers(remote, local)?;
    // Synchronous bounded local publication under the existing locks.
    // Timeouts cannot interrupt a blocking filesystem operation.
    let receipt = staging::stage_bytes(directory, &scope.ticket, key, &record).map_err(invalid)?;
    s.write_all(ACK).await?;
    s.write_all(&receipt).await?;
    s.close().await?;
    Ok(receipt)
}

fn field(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<OsString, Error> {
    if args.next().as_deref() != Some(OsStr::new(name)) {
        return Err(format!("expected {name}").into());
    }
    args.next()
        .ok_or_else(|| format!("missing {name} value").into())
}
fn peer(value: OsString) -> Result<PeerId, Error> {
    let value = value.into_string().map_err(|_| "invalid PeerId text")?;
    let peer: PeerId = value.parse()?;
    if peer.to_string() != value {
        return Err("noncanonical PeerId".into());
    }
    Ok(peer)
}

pub(super) fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Error> {
    let mode = args
        .next()
        .and_then(|v| v.into_string().ok())
        .ok_or("missing repair network mode")?;
    let (instance, local) = crate::replica_lab_identity::take_pin(&mut args)?;
    let source = peer(field(&mut args, "--source-peer")?)?;
    let original = decode::<32>(&field(&mut args, "--source-ticket-hash")?)?;
    let encoded = decode::<{ staging::TICKET_LEN }>(&field(&mut args, "--ticket")?)?;
    let ticket_pin = decode::<32>(&field(&mut args, "--expect-ticket")?)?;
    let pin = decode::<32>(&field(&mut args, "--expect-network")?)?;
    let ticket = Ticket::parse(encoded, &ticket_pin, crate::replica_lab::clock()?)?;
    let scope = Scope::new(ticket, source, original, pin)?;
    let port: u16 = field(&mut args, "--port")?
        .into_string()
        .map_err(|_| "invalid port")?
        .parse()?;
    if port == 0 {
        return Err("repair network requires explicit nonzero port".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match mode.as_str() {
        "send" => {
            if local != source {
                return Err("local identity is not the retained source".into());
            }
            let root = PathBuf::from(field(&mut args, "--journal")?);
            let ip = match args.next() {
                None => Ipv4Addr::LOCALHOST,
                Some(flag) if flag == "--candidate-ip" => transport::parse_lan_ip(
                    &args
                        .next()
                        .and_then(|v| v.into_string().ok())
                        .ok_or("missing candidate IP")?,
                )?,
                _ => return Err("unexpected repair sender argument".into()),
            };
            if args.next().is_some() {
                return Err("unexpected repair sender arguments".into());
            }
            let (key, _identity_lock) = crate::replica_lab_identity::load(&instance, &local)?;
            let original_ticket = crate::replica_lab::prompt_multi_ticket()?;
            if blake3::hash(original_ticket.text().as_bytes()).as_bytes() != &scope.original
                || original_ticket.fields().approval.receiver != local
                || &original_ticket.fields().approval.record_hash != scope.ticket.record_hash()
                || original_ticket.fields().approval.record_len != scope.ticket.record_len()
            {
                return Err("original source ticket differs from approved network handoff".into());
            }
            scope.ticket.require_live(crate::replica_lab::clock()?)?;
            let record = crate::replica_journal::repair_snapshot(&root, &original_ticket)?;
            scope.ticket.check_record(&record)?;
            let candidate = scope.ticket.peer()?;
            let scope_ref = &scope;
            let record_ref = &record;
            let receipt = runtime.block_on(bounded(transport::EXCHANGE, async {
                transport::dial_at(&key, ip, port, candidate)
                    .await?
                    .exchange_protocol(PROTOCOL, |mut s, remote, local| async move {
                        send(&mut s, scope_ref, remote, local, record_ref).await
                    })
                    .await
            }))?;
            println!(
                "Candidate staged ciphertext receipt: {}",
                hex::encode(receipt)
            );
        }
        "receive" => {
            if local != scope.ticket.peer()? {
                return Err("local identity is not the approved candidate".into());
            }
            let (ip, client) = match args.next() {
                None => (Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                Some(flag) if flag == "--lan-ip" => {
                    let ip = transport::parse_lan_ip(
                        &args
                            .next()
                            .and_then(|v| v.into_string().ok())
                            .ok_or("missing bind IP")?,
                    )?;
                    let client = transport::parse_lan_ip(
                        &field(&mut args, "--source-ip")?
                            .into_string()
                            .map_err(|_| "invalid source IP")?,
                    )?;
                    (ip, client)
                }
                _ => return Err("unexpected repair receiver argument".into()),
            };
            if args.next().is_some() {
                return Err("unexpected repair receiver arguments".into());
            }
            let (key, _identity_lock) = crate::replica_lab_identity::load(&instance, &local)?;
            let dir = crate::host_offer_store::node_state_directory()?
                .join(format!("node-{instance}"))
                .join("repair-reservation");
            staging::preflight(&dir, &scope.ticket, crate::replica_lab::clock()?)?;
            let scope_ref = &scope;
            let key_ref = &key;
            let dir_ref = &dir;
            let receipt = runtime.block_on(bounded(Duration::from_secs(60), async {
                let listener = Listener::bind_at(key_ref, port, ip, client).await?;
                println!("Repair receiver READY on {ip}:{}", listener.port);
                listener
                    .accept(source)
                    .await?
                    .exchange_protocol(PROTOCOL, |mut s, remote, local| async move {
                        receive(&mut s, scope_ref, remote, local, key_ref, dir_ref).await
                    })
                    .await
            }))?;
            println!(
                "Candidate staged ciphertext receipt: {}",
                hex::encode(receipt)
            );
        }
        _ => return Err("repair network mode must be send or receive".into()),
    }
    println!("Staging evidence only. No activation or execution permission.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica_readiness::repair_candidate::{reservation, Challenge};

    fn record() -> Vec<u8> {
        let mut data = vec![0u8; crate::dhdr_format::HEADER_LEN + 16];
        data[..6].copy_from_slice(crate::dhdr_format::MAGIC);
        data[6..38].fill(1);
        data[38..46].copy_from_slice(&1u64.to_be_bytes());
        data[47..79].fill(2);
        data[79] = 1;
        data[88..120].fill(3);
        data[120..152].fill(4);
        data
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Attempt {
        WrongPin,
        Truncated,
        Trailing,
        Reset,
        Valid,
    }

    #[tokio::test]
    async fn loopback_repair_rejects_wrong_pin_truncation_and_trailing_bytes_then_retries() {
        exercise(&[Attempt::WrongPin, Attempt::Truncated, Attempt::Trailing]).await;
    }

    #[tokio::test]
    async fn complete_repair_reset_before_fin_preserves_reservation_for_retry() {
        exercise(&[Attempt::Reset]).await;
    }

    async fn exercise(faults: &[Attempt]) {
        let base = crate::owner_file_access::private_test_dir();
        let dir = base.path().join("reservation");
        reservation::initialize(&dir).unwrap();
        let source_key = Keypair::generate_ed25519();
        let candidate_key = Keypair::generate_ed25519();
        let source = source_key.public().to_peer_id();
        let candidate = candidate_key.public().to_peer_id();
        let now = clock().unwrap();
        let challenge = Challenge::new([1; 32], candidate, now, now + 60).unwrap();
        let data = record();
        let proof =
            reservation::reserve(&dir, &challenge, &candidate_key, data.len() as u32).unwrap();
        let ticket = Ticket::new(
            &challenge,
            &proof,
            *blake3::hash(&data).as_bytes(),
            data.len() as u32,
            clock().unwrap(),
        )
        .unwrap();
        let pin = ticket.network_pin(&source, &[2; 32]).unwrap();
        assert_ne!(pin, ticket.network_pin(&source, &[3; 32]).unwrap());
        assert_ne!(
            pin,
            ticket
                .network_pin(&Keypair::generate_ed25519().public().to_peer_id(), &[2; 32])
                .unwrap()
        );
        let scope = Scope::new(ticket, source, [2; 32], pin).unwrap();
        assert!(scope.peers(candidate, source).is_err());
        let mut first = None;
        for mode in faults.iter().copied().chain([Attempt::Valid; 2]) {
            let listener = Listener::bind(&candidate_key, 0).await.unwrap();
            let port = listener.port;
            let scope_ref = &scope;
            let key_ref = &candidate_key;
            let dir_ref = &dir;
            let data_ref = &data;
            let server = async {
                listener
                    .accept(source)
                    .await?
                    .exchange_protocol(PROTOCOL, |mut s, remote, local| async move {
                        receive(&mut s, scope_ref, remote, local, key_ref, dir_ref).await
                    })
                    .await
            };
            let client = async {
                transport::dial(&source_key, port, candidate)
                    .await?
                    .exchange_protocol(PROTOCOL, |mut s, remote, local| async move {
                        if mode == Attempt::Valid {
                            return send(&mut s, scope_ref, remote, local, data_ref).await;
                        }
                        s.write_all(BEGIN).await?;
                        let mut pin = scope_ref.pin;
                        if mode == Attempt::WrongPin {
                            pin[0] ^= 1;
                        }
                        s.write_all(&pin).await?;
                        s.flush().await?;
                        if mode != Attempt::WrongPin {
                            magic(&mut s, READY).await?;
                            if mode == Attempt::Truncated {
                                s.write_all(&data_ref[..data_ref.len() - 1]).await?;
                            } else {
                                s.write_all(data_ref).await?;
                                s.write_all(END).await?;
                                if mode == Attempt::Reset {
                                    // Keep Noise alive so Yamux sends RST instead of FIN.
                                    s.flush().await?;
                                    drop(s);
                                    return futures::future::pending().await;
                                }
                                s.write_all(&[1]).await?;
                            }
                        }
                        s.close().await?;
                        Ok([0; staging::RECEIPT_LEN])
                    })
                    .await
            };
            let (a, b) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(server, client)
            })
            .await
            .unwrap();
            if mode != Attempt::Valid {
                if mode == Attempt::Reset {
                    // The pinned Yamux has delivered the full record and END.
                    // Its empty write reports the closed response half.
                    assert_eq!(a.unwrap_err().kind(), io::ErrorKind::WriteZero);
                    assert_ne!(b.unwrap_err().kind(), io::ErrorKind::TimedOut);
                } else {
                    assert!(a.is_err());
                }
                assert!(dir.join("reservation.dhps").exists());
                assert!(!dir.join("staged.dhpt").exists());
            } else {
                let receipt = b.unwrap();
                assert_eq!(a.unwrap(), receipt);
                if let Some(old) = first {
                    assert_eq!(old, receipt);
                }
                first = Some(receipt);
                assert!(dir.join("staged.dhpt").exists());
                assert!(!dir.join("reservation.dhps").exists());
            }
        }
        assert_eq!(
            staging::recover(&dir, &candidate, &scope.ticket.hash()).unwrap(),
            first.unwrap()
        );
    }
}
