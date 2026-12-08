# DecentralHost Desktop

Tauri 2 desktop shell for Windows and Linux. The accepted direction is a unified Desktop application with independently enabled tenant and host roles. The web panel accessed through the shared browser extension remains the primary tenant interface; Desktop is optional for tenants and the primary local host console.

See [PROJECT_VISION.md](../PROJECT_VISION.md) and [desktop architecture](../docs/cross-platform-desktop.md). The current implementation is a host-oriented prototype, not yet a unified role client.

## Development

Prerequisites are documented in the official [Tauri v2 setup guide](https://v2.tauri.app/start/prerequisites/). Install the Tauri CLI:

```powershell
cargo install tauri-cli --version "^2"
```

Run from the Tauri project directory:

```powershell
cd desktop/src-tauri
cargo tauri dev
```

The desktop backend reads real host CPU, memory, and disk telemetry. It starts the separate node executable using `DECENTRALHOST_NODE_BIN`, or looks for `decentralhost.exe` / `decentralhost` beside the desktop application and then in Tauri's bundled resources directory.

## Windows installer build

The Windows CI job builds the core node in release mode, stages it as a bundled resource, builds the Tauri NSIS installer, and uploads the installer as the `DecentralHost-Desktop-Windows-x64` workflow artifact. The artifact is retained for 14 days.

The installer contains both the desktop shell and the node executable. The build is currently unsigned; Windows SmartScreen may show an unknown-publisher warning until a code-signing certificate is configured.

## Current integration status

- Connected: host telemetry, OS detection, local node process start / stop.
- Pending: GPU metrics, workload lifecycle, earnings, peer/network data, TEE verification, centralized logs, settings persistence, service installation, updater.
- Planned: first-run and later role selection, tenant-only mode without a host service, tenant UI and owner-controlled backend, separate role permissions and secret custody, safe mobile device pairing and remote monitoring.

The UI deliberately labels pending modules and does not invent metrics or workload records. The node currently runs as a child process of the desktop app and is stopped when the app exits; persistent background-service lifecycle is a separate planned integration.
