mod consensus;
mod privacy_profile;
mod dashboard;
mod demo_keys;
mod dhdr_format;
mod demo_payload_auth;
mod demo_payload_wire;
mod demo_payload_session;
mod demo_payload_server;
mod demo_payload_transport;
mod demo_payload_store;
#[cfg(windows)]
mod private_file_windows;
mod economy;
mod identity;
#[cfg(any(windows, target_os = "linux"))]
mod identity_backup;
#[cfg(any(windows, target_os = "linux"))]
mod replica_readiness;
#[cfg(any(windows, target_os = "linux"))]
mod replica_repair_network;
mod replica_grant;
mod replica_membership;
mod replica_transition;
#[cfg(any(windows, target_os = "linux"))]
mod replica_repair_vote;
#[cfg(any(windows, target_os = "linux"))]
mod replica_vote_lab_node;
mod replica_operation;
mod replica_journal;
mod replica_session;
mod replica_receipt;
mod replica_server;
mod replica_lab;
mod replica_fetch_auth;
mod replica_fetch_session;
mod replica_fetch_server;
mod replica_lab_node;
#[cfg(all(test, any(windows, target_os = "linux")))]
#[path = "dhrp_physical/host.rs"]
mod dhrp_physical;
#[cfg(any(windows, target_os = "linux"))]
mod replica_lab_identity;
#[cfg(any(windows, target_os = "linux"))]
mod identity_restore_intent;
#[cfg(target_os = "linux")]
mod identity_systemd;
#[cfg(target_os = "linux")]
mod identity_systemd_prepare;
#[cfg(windows)]
mod identity_dpapi;
#[cfg(windows)]
mod user_dpapi;
mod owner_file_access;
#[cfg(target_os = "linux")]
mod owner_file_linux;
#[cfg(windows)]
mod owner_file_windows;
mod host_offer_store;
mod process_lock;
mod node_shutdown;
mod manifest;
mod manifest_cli;
mod local_consent;
mod node_startup;
mod p2p;
mod placement;
mod replica_scheduler;
mod replica_set_store;
mod writer_fence;
mod runtime;
mod telemetry;
mod tee;
mod tee_provider;
mod workload;

use identity::NodeIdentity;
use libp2p::identity::Keypair;
use std::env;
use std::ffi::OsStr;
use std::process::ExitCode;

fn main() -> Result<ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("wan-meet")) {
        p2p::demo_reprovide::quic::link::meet::run(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("demo-quic-relay")) {
        p2p::demo_reprovide::quic::hub::run(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("demo-quic-candidate")) {
        p2p::demo_reprovide::stun::run(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic-fixture", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("wan-rebind-check")) {
        return p2p::demo_reprovide::stun::rebind::run(args.collect());
    }
    #[cfg(all(feature = "demo-quic-fixture", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("wan-link-check")) {
        p2p::demo_reprovide::quic::link::check(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic-fixture", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("demo-quic-ack-check")) {
        p2p::demo_reprovide::quic::ack_lab::run(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic-fixture", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("demo-quic-session")) {
        p2p::demo_reprovide::quic::session::run(args.collect())?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(all(feature = "demo-quic-fixture", any(windows, target_os = "linux")))]
    if command.as_deref() == Some(OsStr::new("demo-quic-fixture")) {
        p2p::demo_reprovide::fixture::run(args)?;
        return Ok(ExitCode::SUCCESS);
    }
    if command.as_deref() == Some(OsStr::new("demo-dhax-checkpoint")) {
        return Ok(consensus::checkpoint_command(args));
    }
    if command.as_deref() == Some(OsStr::new("demo-dhax-preview")) {
        return Ok(consensus::preview_command(args));
    }
    if command.as_deref() == Some(OsStr::new("demo-dhax-verify")) {
        return Ok(consensus::verify_command(args));
    }
    if let Some(name @ ("demo-dhrp-identity-init" | "demo-dhrp-identity-check")) =
        command.as_deref().and_then(OsStr::to_str)
    {
        #[cfg(any(windows, target_os = "linux"))]
        {
            if name=="demo-dhrp-identity-init"{replica_lab_identity::init(args)?;}
            else{replica_lab_identity::check(args)?;}
            return Ok(ExitCode::SUCCESS);
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err("protected laboratory identity is supported on Windows/Linux only".into());
    }
    if let Some(name @ ("demo-dhrp-receive" | "demo-dhrp-receive-pinned" | "demo-dhrp-multi-receive-pinned" | "demo-dhrp-check" | "demo-dhrp-export" | "demo-dhrp-verify-receipt" | "demo-dhrf-serve-pinned" | "demo-dhrf-multi-serve-pinned")) =
        command.as_deref().and_then(OsStr::to_str)
    {
        replica_lab_node::run(name,args)?;
        return Ok(ExitCode::SUCCESS);
    }
    if command.as_deref() == Some(OsStr::new("demo-dhpf-serve")) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(demo_payload_server::run(args))?;
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        let backup_command = match command.as_deref().and_then(OsStr::to_str) {
            Some("export-node-identity") => Some(identity_backup::run_export(&mut args)),
            Some("attest-replica-readiness") => Some(attest_replica_readiness(&mut args)),
            Some("demo-dhrp-repair-candidate-consent") => Some(attest_repair_candidate(&mut args)),
            Some("demo-dhrp-repair-reservation") => Some(repair_reservation(&mut args)),
            Some("demo-dhrp-repair-stage") => Some(repair_stage(&mut args)),
            Some("demo-dhrp-repair-fresh-read") => Some(repair_fresh_read(&mut args)),
            Some("demo-dhrp-repair-network") => Some(replica_repair_network::run(&mut args)),
            Some("demo-dhrp-repair-vote") => Some(replica_vote_lab_node::run(&mut args)),
            Some("node-readiness-public-key") => Some(node_readiness_public_key(&mut args)),
            Some("verify-node-identity-backup") => Some(identity_backup::run_verify(&mut args)),
            Some("restore-node-identity-backup") => Some(identity_backup::run_restore(&mut args)),
            _ => None,
        };
        if let Some(result) = backup_command {
            return match result {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => {
                    eprintln!("{error}");
                    Ok(ExitCode::FAILURE)
                }
            };
        }
    }
    if command.as_deref() == Some(OsStr::new("prepare-node-identity-systemd")) {
        #[cfg(target_os = "linux")]
        return match identity_systemd_prepare::run(args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
        #[cfg(not(target_os = "linux"))]
        return Err("systemd credential preparation is Linux-only".into());
    }
    if command.as_deref() == Some(OsStr::new("bind-node-identity-systemd")) {
        #[cfg(target_os = "linux")]
        return match identity_systemd::run_bind(args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
        #[cfg(not(target_os = "linux"))]
        return Err("systemd identity binding is Linux-only".into());
    }
    if command.as_deref() == Some(OsStr::new("migrate-node-identity-dpapi")) {
        return match identity::run_dpapi_migration(args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
    }
    if command.as_deref() == Some(OsStr::new("protect-node-identity")) {
        return match identity::run_protect(args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
    }
    if let Some(name @ ("init-demo-payload-store" | "demo-store-payload" | "demo-fetch-payload")) =
        command.as_deref().and_then(OsStr::to_str)
    {
        return match demo_payload_store::run(name, args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
    }
    if command.as_deref() == Some(OsStr::new("check-manifest")) {
        return match manifest_cli::run(args) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("{error}");
                Ok(ExitCode::FAILURE)
            }
        };
    }
    match run_node() {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => match error.downcast_ref::<p2p::StartupError>() {
            Some(failure) => {
                eprintln!("{failure}");
                Ok(ExitCode::from(failure.code))
            }
            None => Err(error),
        },
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn node_readiness_public_key(mut args: impl Iterator<Item=std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let instance = args.next().and_then(|v| v.into_string().ok()).ok_or("missing instance")?;
    if args.next().is_some() { return Err("unexpected arguments".into()); }
    let key = identity_backup::existing(&host_offer_store::node_state_directory()?,&instance)?;
    let identity = NodeIdentity { signing_key: key };
    println!("PeerId: {}", libp2p::PeerId::from(identity.to_libp2p_keypair()?.public()));
    println!("Ed25519 public key: {}", hex::encode(identity.signing_key.verifying_key().to_bytes()));
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn attest_replica_readiness(mut args: impl Iterator<Item=std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::path::Path;
    let usage = "attest-replica-readiness <instance> <request> <private-staged-dir> <new-receipt> --expect-request-hash <64 hex>";
    let instance = args.next().and_then(|v| v.into_string().ok()).ok_or(usage)?;
    let request = args.next().ok_or(usage)?;
    let directory = args.next().ok_or(usage)?;
    let output = args.next().ok_or(usage)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-request-hash")) { return Err(usage.into()); }
    let pin = replica_readiness::hash_arg(&args.next().ok_or(usage)?)?;
    if args.next().is_some() { return Err(usage.into()); }
    let request = replica_readiness::Request::load(Path::new(&request), &pin)?;
    let key = identity_backup::existing(&host_offer_store::node_state_directory()?,&instance)?;
    let receipt = request.attest(&key,Path::new(&directory))?;
    crate::owner_file_access::publish_new_private(Path::new(&output), &receipt)?;
    replica_readiness::verify_file(&request,Path::new(&output))?;
    println!("Ciphertext-readiness receipt published. No activation or durability claim.");
    Ok(())
}



#[cfg(any(windows, target_os = "linux"))]
fn attest_repair_candidate(mut args: impl Iterator<Item = std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    use replica_readiness::repair_candidate::{decode, Challenge, LEN};
    let usage = "demo-dhrp-repair-candidate-consent <existing-lab-instance> --expect-peer-id <trusted-peer> <challenge-hex> --expect-challenge <hash> [--probe-directory <empty-private-dir> --record-length <bytes>]";
    let instance = args.next().and_then(|v| v.into_string().ok()).ok_or(usage)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-peer-id")) {
        return Err(usage.into());
    }
    let expected: libp2p::PeerId = args.next().and_then(|v| v.into_string().ok())
        .ok_or(usage)?.parse()?;
    let encoded = decode::<LEN>(&args.next().ok_or(usage)?)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-challenge")) {
        return Err(usage.into());
    }
    let pin = decode::<32>(&args.next().ok_or(usage)?)?;
    let probe = match args.next() {
        None => None,
        Some(flag) if flag == OsStr::new("--probe-directory") => {
            let directory = std::path::PathBuf::from(args.next().ok_or(usage)?);
            if args.next().as_deref() != Some(OsStr::new("--record-length")) {
                return Err(usage.into());
            }
            let length = args.next().and_then(|v| v.into_string().ok())
                .ok_or(usage)?.parse::<u32>()?;
            if args.next().is_some() { return Err(usage.into()); }
            Some((directory, length))
        }
        Some(_) => return Err(usage.into()),
    };
    let challenge = Challenge::parse(encoded, replica_lab::clock()?)?;
    if challenge.hash() != pin || challenge.peer()? != expected {
        return Err("challenge differs from independently trusted pin or node".into());
    }
    // Existing protected laboratory identity only; no generation or fallback.
    let (key, _lock) = replica_lab_identity::load(&instance, &expected)?;
    let capacity = if let Some((directory, length)) = probe {
        Some(replica_readiness::repair_candidate::probe_and_sign(&challenge, &key, &directory, length)?)
    } else { None };
    let signature = challenge.sign(&key, replica_lab::clock()?)?;
    println!("Candidate consent signature: {}", hex::encode(signature));
    if let Some(proof) = capacity {
        println!("Candidate capacity proof: {}", hex::encode(proof));
        println!("Local write probe only; no persistent reservation.");
    }
    println!("Identity consent only; no storage or execution authority.");
    Ok(())
}


#[cfg(any(windows, target_os = "linux"))]
fn repair_reservation(mut args: impl Iterator<Item = std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    use replica_readiness::repair_candidate::{decode, Challenge, LEN, reservation};
    let usage = "demo-dhrp-repair-reservation init|reserve|sweep <existing-lab-instance> --expect-peer-id <trusted-peer> [<challenge-hex> --expect-challenge <hash> --record-length <bytes>]";
    let mode = args.next().ok_or(usage)?;
    let (instance, expected) = replica_lab_identity::take_pin(&mut args)?;
    let input = match mode.to_str() {
        Some("init" | "sweep") => None,
        Some("reserve") => {
            let encoded = decode::<LEN>(&args.next().ok_or(usage)?)?;
            if args.next().as_deref() != Some(OsStr::new("--expect-challenge")) {
                return Err(usage.into());
            }
            let pin = decode::<32>(&args.next().ok_or(usage)?)?;
            if args.next().as_deref() != Some(OsStr::new("--record-length")) {
                return Err(usage.into());
            }
            let length = args.next().and_then(|v| v.into_string().ok())
                .ok_or(usage)?.parse::<u32>()?;
            let challenge = Challenge::parse(encoded, replica_lab::clock()?)?;
            if challenge.hash() != pin || challenge.peer()? != expected {
                return Err("reservation challenge differs from independent pin or node".into());
            }
            Some((challenge, length))
        }
        _ => return Err(usage.into()),
    };
    if args.next().is_some() { return Err(usage.into()); }

    let (key, _identity_lock) = replica_lab_identity::load(&instance, &expected)?;
    let directory = host_offer_store::node_state_directory()?
        .join(format!("node-{instance}")).join("repair-reservation");
    match mode.to_str() {
        Some("init") => {
            reservation::initialize(&directory)?;
            println!("Initialized dedicated private reservation directory.");
        }
        Some("sweep") => {
            let live = reservation::sweep(&directory, &expected, replica_lab::clock()?)?;
            println!("{}", if live { "Live reservation retained." } else { "Reservation slot empty." });
        }
        Some("reserve") => {
            let (challenge, length) = input.ok_or(usage)?;
            let proof = reservation::reserve(&directory, &challenge, &key, length)?;
            let consent = challenge.sign(&key, replica_lab::clock()?)?;
            println!("Candidate consent signature: {}", hex::encode(consent));
            println!("Candidate reservation proof: {}", hex::encode(proof));
            println!("Local placeholder allocation only; no storage or execution authority.");
        }
        _ => return Err(usage.into()),
    }
    Ok(())
}


#[cfg(any(windows, target_os = "linux"))]
fn repair_stage(mut args: impl Iterator<Item = std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    use replica_readiness::repair_candidate::{decode, reservation::staging};
    let usage = "demo-dhrp-repair-stage import|recover <existing-lab-instance> --expect-peer-id <trusted-peer> --expect-ticket <hash> [--ticket <hex> --ciphertext <private-DHDR-file>]";
    let mode = args.next().ok_or(usage)?;
    let (instance, expected) = replica_lab_identity::take_pin(&mut args)?;
    if args.next().as_deref() != Some(OsStr::new("--expect-ticket")) {
        return Err(usage.into());
    }
    let pin = decode::<32>(&args.next().ok_or(usage)?)?;
    let input = match mode.to_str() {
        Some("recover") => None,
        Some("import") => {
            if args.next().as_deref() != Some(OsStr::new("--ticket")) {
                return Err(usage.into());
            }
            let encoded = decode::<{ staging::TICKET_LEN }>(&args.next().ok_or(usage)?)?;
            let ticket = staging::Ticket::parse(encoded, &pin, replica_lab::clock()?)?;
            if ticket.peer()? != expected { return Err("staging ticket targets another node".into()); }
            if args.next().as_deref() != Some(OsStr::new("--ciphertext")) {
                return Err(usage.into());
            }
            Some((ticket, std::path::PathBuf::from(args.next().ok_or(usage)?)))
        }
        _ => return Err(usage.into()),
    };
    if args.next().is_some() { return Err(usage.into()); }

    let (key, _identity_lock) = replica_lab_identity::load(&instance, &expected)?;
    let directory = host_offer_store::node_state_directory()?
        .join(format!("node-{instance}")).join("repair-reservation");
    let receipt = if let Some((ticket, path)) = input {
        staging::stage(&directory, &ticket, &key, &path)?
    } else {
        staging::recover(&directory, &expected, &pin)?
    };
    println!("Candidate staged ciphertext receipt: {}", hex::encode(receipt));
    println!("Staging evidence only; no membership, execution or current authorization claim.");
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn repair_fresh_read(mut args: impl Iterator<Item = std::ffi::OsString>)
    -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let (instance, expected) = replica_lab_identity::take_pin(&mut args)?;
    let (key, _identity_lock) = replica_lab_identity::load(&instance, &expected)?;
    let directory = host_offer_store::node_state_directory()?
        .join(format!("node-{instance}")).join("repair-reservation");
    replica_readiness::repair_candidate::reservation::staging::fresh::node(&directory, &key, args)?;
    Ok(())
}

#[tokio::main]
async fn run_node() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let raw_args: Vec<String> = env::args().collect();
    let args: Vec<String> = if raw_args.len() == 1 {
        let mut defaults = vec![raw_args[0].clone(), "p2p".to_string(), "9001".to_string()];
        if let Ok(boot) = env::var("DECENTRALHOST_BOOTSTRAP") {
            if !boot.trim().is_empty() {
                defaults.push(boot.trim().to_string());
            }
        }
        defaults
    } else {
        raw_args
    };

    if args.get(1).map(|s| s.as_str()) == Some("p2p") {
        #[cfg(any(windows, target_os = "linux"))]
        match args.get(4).map(String::as_str) {
            Some("demo-reprovide") => return p2p::demo_reprovide::run(&args[2..]).await,
            Some("demo-check-provider") => return p2p::demo_reprovide::check(&args[2..]).await,
            Some("demo-quic-serve" | "demo-quic-check") => {
                #[cfg(feature = "demo-quic")]
                return p2p::demo_reprovide::quic::run(&args[2..]).await;
                #[cfg(not(feature = "demo-quic"))]
                return Err("direct demo QUIC requires --features demo-quic".into());
            }
            _ => {}
        }
        let port = args.get(2).map(|p| p.parse::<u16>()).transpose()
            .map_err(|_| node_startup::PORT_ERROR)?.unwrap_or(9000);
        let ws_port = node_startup::ws_port(port)?;
        let bootstrap = args.get(3).cloned();
        let action = match args.get(4).map(|s| s.as_str()) {
            Some("host-relay") => p2p::NodeAction::HostViaRelay,
            Some("demo-deploy") if args.len() == 5 => p2p::NodeAction::DemoDeployTestApp,
            #[cfg(any(windows, target_os = "linux"))]
            Some("demo-deploy") if args.len() == 7 && args[5] == "--save-recovery-pin" => {
                let path = std::path::PathBuf::from(&args[6]);
                if !path.is_absolute() {
                    return Err(p2p::demo_reprovide::USAGE.into());
                }
                p2p::NodeAction::DemoDeploySavingPin(path)
            }
            Some("demo-deploy") => return Err("unexpected demo-deploy arguments".into()),
            Some("demo-deploy-bot") => p2p::NodeAction::DemoDeployBotWithDb,
            Some("demo-deploy-ai") => p2p::NodeAction::DemoDeployAiJob,
            Some("demo-find") => p2p::NodeAction::DemoFindTestApp,
            Some("demo-gateway") => p2p::NodeAction::DemoGatewayProxy,
            None => p2p::NodeAction::ListenOnly,
            Some(action) => {
                return Err(std::io::Error::other(format!("unknown P2P action: {action}")).into());
            }
        };
        p2p::listeners::check_ports(port, ws_port)?;
        // Install handlers before loading state or starting listeners.
        let shutdown = node_shutdown::Signals::install()?;
        let legacy_key_file = format!("node_{}.key", port);

        let identity = NodeIdentity::load_or_generate_for_node(
            &port.to_string(),
            std::path::Path::new(&legacy_key_file),
        )?;
        let keypair: Keypair = identity.to_libp2p_keypair()?;
        let hw = telemetry::NodeResources::collect();
        let gpu_label = hw
            .gpu
            .as_ref()
            .map(|g| format!("{} ({}/{} MB VRAM)", g.model, g.available_vram_mb, g.total_vram_mb))
            .unwrap_or_else(|| "none".to_string());
        println!(
            "[TELEMETRY] Node HW: CPU {} cores | RAM {}/{} MB | Disk {} MB | GPU: {}",
            hw.cpu_cores, hw.available_ram_mb, hw.total_ram_mb, hw.available_disk_mb, gpu_label
        );
        return p2p::run_p2p_node(identity.signing_key, keypair, port, bootstrap, action, shutdown).await;
    }

    println!("Usage: cargo run -- p2p <port> [bootstrap_multiaddr] [demo-deploy|demo-deploy-bot|demo-deploy-ai|demo-find|demo-gateway|host-relay]");
    #[cfg(any(windows, target_os = "linux"))]
    println!("{}", p2p::demo_reprovide::USAGE);
    #[cfg(all(feature = "demo-quic", any(windows, target_os = "linux")))]
    println!("{}", p2p::demo_reprovide::quic::USAGE);
    println!("{}", consensus::USAGE);
    println!("{}", consensus::PREVIEW_USAGE);
    println!("{}", consensus::CHECKPOINT_USAGE);
    println!("{}", manifest_cli::USAGE);
    println!("{}", demo_payload_store::USAGE);
    println!("{}", identity::PROTECT_USAGE);
    println!("{}", identity::DPAPI_USAGE);
    #[cfg(any(windows, target_os = "linux"))]
    {
        println!("{}", identity_backup::EXPORT_USAGE);
        println!("{}", identity_backup::VERIFY_USAGE);
        println!("{}", identity_backup::RESTORE_USAGE);
    }
    #[cfg(target_os = "linux")]
    println!("{}", identity_systemd::USAGE);
    #[cfg(target_os = "linux")]
    println!("{}", identity_systemd_prepare::USAGE);
    Ok(())
}
