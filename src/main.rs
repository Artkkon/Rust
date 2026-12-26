fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    decentralhost_core::node_cli::run_entry()
}
