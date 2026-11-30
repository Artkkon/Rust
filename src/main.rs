mod dashboard;
mod economy;
mod identity;
mod p2p;
mod peers;
mod protocol;
mod runtime;
mod telemetry;
mod workload;

use identity::NodeIdentity;
use libp2p::identity::Keypair;
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();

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
        let key_file = format!("node_{}.key", port);

        let identity = NodeIdentity::load_or_generate(&key_file)?;
        let keypair: Keypair = identity.to_libp2p_keypair()?;
        let hw = telemetry::NodeResources::collect();
        let gpu_label = hw
            .gpu
            .as_ref()
            .map(|g| format!("{} ({}/{} МБ VRAM)", g.model, g.available_vram_mb, g.total_vram_mb))
            .unwrap_or_else(|| "нет".to_string());
        println!(
            "[TELEMETRY] Ресурсы узла: CPU {} ядер | RAM {}/{} МБ | Диск {} МБ | GPU: {}",
            hw.cpu_cores, hw.available_ram_mb, hw.total_ram_mb, hw.available_disk_mb, gpu_label
        );
        return p2p::run_p2p_node(identity.signing_key, keypair, port, bootstrap, action).await;
    }

    println!("Использование:");
    println!("  cargo run -- p2p <port> [bootstrap_multiaddr] [deploy|deploy-bot|deploy-ai|find|gateway|host-relay]");
    Ok(())
}