mod dashboard;
mod economy;
mod identity;
mod host_offer_store;
mod manifest;
mod p2p;
mod placement;
mod replica_scheduler;
mod replica_set_store;
mod runtime;
mod telemetry;
mod tee;
mod tee_provider;
mod tenant_identity;
mod tenant_recovery;
mod workload;
mod workload_envelope;
mod workload_keys;

use identity::NodeIdentity;
use libp2p::identity::Keypair;
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
        let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(9000);
        let bootstrap = args.get(3).cloned();
        let action = match args.get(4).map(|s| s.as_str()) {
            Some("host-relay") => p2p::NodeAction::HostViaRelay,
            Some("deploy") => p2p::NodeAction::DeployTestApp,
            Some("deploy-bot") => p2p::NodeAction::DeployBotWithDb,
            Some("deploy-ai") => p2p::NodeAction::DeployAiJob,
            Some("find") => p2p::NodeAction::FindTestApp,
            Some("gateway") => p2p::NodeAction::GatewayProxy,
            _ => p2p::NodeAction::ListenOnly,
        };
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
        return p2p::run_p2p_node(identity.signing_key, keypair, port, bootstrap, action).await;
    }

    println!("Usage: cargo run -- p2p <port> [bootstrap_multiaddr] [deploy|deploy-bot|deploy-ai|find|gateway|host-relay]");
    Ok(())
}
