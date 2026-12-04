# DecentralHost Desktop

Tauri 2 desktop shell for Windows and Linux.

## Development

Prerequisites are documented in the official [Tauri v2 setup guide](https://v2.tauri.app/start/prerequisites/). Install the Tauri CLI:

```powershell
cargo install tauri-cli --version "^2"
```

Run from the repository root:

```powershell
cargo tauri dev --manifest-path desktop/src-tauri/Cargo.toml
```

The desktop backend reads real host CPU, memory, and disk telemetry. It starts the separate node executable using `DECENTRALHOST_NODE_BIN`, or looks for `decentralhost.exe` / `decentralhost` beside the desktop application.

## Current integration status

- Connected: host telemetry, OS detection, local node process start / stop.
- Pending: GPU metrics, workload lifecycle, earnings, peer/network data, TEE verification, centralized logs, settings persistence, service installation, updater.

The UI deliberately labels pending modules and does not invent metrics or workload records.