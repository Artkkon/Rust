# DecentralHost Desktop

Tauri 2 desktop shell for Windows and Linux. The accepted direction is a unified Desktop application with independently enabled tenant and host roles. The web panel accessed through the shared browser extension remains the primary tenant interface; Desktop is optional for tenants and the primary local host console.

See [PROJECT_VISION.md](../PROJECT_VISION.md) and [desktop architecture](../docs/cross-platform-desktop.md). The current implementation is a host-oriented prototype, not yet a unified role client.

## Windows host console preview

From the repository root in PowerShell, with the Rust and Tauri Windows
build prerequisites installed, run:

```powershell
.\desktop\preview.ps1
```

The script uses Cargo directly, wraps the repository PNG in an ICO under
`target/preview`, and selects a separate Tauri identifier for WebView data.
It does not require the node executable. The preview registers only
`get_host_snapshot` and `check_draft_limits` as application commands. CPU, RAM and disk
readings are live. The app cannot start or stop a node, access its log,
poll control events or publish an offer. Other running nodes are outside
this console. Close the window to end the preview. The build cache and
preview WebView data may remain on disk.

CPU load needs two readings. Allow one five-second refresh after opening.
The console also runs a local, read-only NVIDIA query for GPU index 0
using `System32/nvidia-smi.exe` under the Windows system root or
`/usr/bin/nvidia-smi` on Linux. No driver tool is bundled. The previous
completed sample is shown during the next poll. Missing or unsupported
data does not establish that the computer has no GPU. RAM and VRAM use
GiB. The readings are for display only and do not establish device
eligibility, attestation, or available capacity for a placement.

Resources plots CPU and GPU load and the percentages of occupied RAM and
VRAM over the last minute. History stays in the window. NVIDIA temperature
and power draw are optional, independent readings. Drivers that reject the
extended query are retried with just the model and memory fields.
Volumes are sorted by free space. Only drive letters or the root label
are shown. Other mount points receive temporary numbers. Volumes may
share physical storage and are never summed.

The preview slider estimates a fraction of logical threads, free RAM,
free space on the largest available volume, and free NVIDIA VRAM. It
starts at zero, stays local, and does not reserve resources, configure
runtime limits or publish a host offer.

The preview exposes two workspaces. Host shows local resources. Tenant
offers an in-memory five-copy storage estimate in decimal GB and a replica readiness panel. Switching workspaces
does not enable a role, create keys, upload data, or place an order.
The initial language follows the browser locale (Russian fallback). The
manual Russian or English selection is saved in local storage when available.
These selectors currently apply only to preview and browser mode.

### Draft a WASM web application manifest

In Tenant preview, enter an application ID and explicitly choose Standard, Preferred or Confidential. Adjust the inbound TCP port, CPU in millicores, memory and disk. **Create manifest** renders a local v1 declaration with one TCP port, outbound traffic disabled and no persistent storage. The form starts with resource values from [web.json](../examples/manifests/web.json). Use **Download JSON** where supported or copy the generated text into a UTF-8 file. Editing the form removes the previous export. Clear, switching workspaces or leaving the page resets the draft. Previously downloaded files remain on disk.

In the native preview, select **Check host limits** after creating the draft. Choose one UTF-8 JSON file up to 64 KiB, for example [host-limits.json](../examples/manifests/host-limits.json). Only the draft and limits text reach the Rust validator. It reports a fit or the first resource shortfall with the requested amount and limit. Editing the draft or opening the picker again clears the result. These limits are supplied by the user and may differ from live capacity.

In the browser, use the [local Rust manifest check](../README.md#checking-a-workload-manifest-before-placement) with the intended host limits. A valid draft does not contain application code, authorize placement, start a listener, reserve resources, enforce network policy or attest a host. Confidential workloads still require verified hardware evidence. The replica readiness panel below is independent of the draft.

### Replica readiness in the tenant preview

Select Tenant. Use only the single JSON object from [dh-owner replica-readiness-status --json](../README.md#local-readiness-threshold-aggregation-dhrg-v1). Use the full owner command with its usual arguments in a separate trusted terminal. Keep recovery words, keys and paths out of Desktop. The panel displays the verified count, roster size, required threshold and shortfall for that rotation.

- Paste up to 1024 characters and choose **Show summary**.
- Or choose **Open JSON** and select one UTF-8 file. It is processed immediately. The 1024-byte file limit includes line endings and an optional single leading UTF-8 BOM. UTF-16, malformed UTF-8 and repeated BOMs are rejected. The picker filter is a hint. The same CLI v1 parser validates both sources.

The panel requests at most 1025 bytes to detect overflow before decoding. It never watches a directory or reopens a path in the background. Selecting the same file again reads it again. A new selection, editing or submitting text, clearing, switching workspaces or leaving the page invalidates an unfinished read. An already started browser read may finish, but its result is ignored. Changing the language keeps the current report. **Clear** or changing workspaces removes the input and result.

The preview checks the schema, counts and strict majority threshold. An error report or invalid input clears previous counts. The panel never invokes dh-owner, sends the input to the host or saves it to local storage. Both pasted and imported data are untrusted. Desktop cannot authenticate its origin, check the process exit code, verify signatures or establish freshness. No operation is authorized by this display.

### Resource units

Desktop displays RAM in GiB (2^30 bytes) and disk space in GB (10^9 bytes).
Both values originate from whole MiB in the host snapshot. The planner uses
the same GB as the disk display. These display units do not set billing rates.

Check all eight navigation items, refresh the resource readings, resize
the window and confirm Settings and Logs explain the restrictions.
Opening `ui/index.html` directly provides navigation without telemetry.
Run `node --test desktop/tests/preview.test.cjs` from the repository root
for the frontend checks with a simulated bridge.

## Responsive layout

The resizable window requests 1440×940 logical pixels, with a 640×400 minimum and a work-area margin for window decorations. On narrow screens the navigation moves above the workspace. Large monitors have additional columns for resources and tenant tools. Scrollable logs and disk lists can receive keyboard focus.

From the repository root, `node desktop/tests/layout.cjs "<absolute-browser-executable>"` measures the browser preview using an isolated headless Chromium, Chrome or Edge profile. No npm installation is required. The matrix covers 11 viewport sizes, both languages, eight host views and the tenant workspace. The runner reports widths in CSS pixels and exits unsuccessfully for incomplete runs or layout errors. Native window and DPI verification is tracked in the [shared handoff](../DecentralHost-Handoff.md#desktop-layout-26).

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

The desktop backend reads host CPU, memory and disk telemetry. An explicit `DECENTRALHOST_NODE_BIN` must be an absolute path to a file. An invalid override stops startup. Otherwise Desktop first checks the nested `resources/decentralhost.exe` shipped in the Windows installer and then supports the older adjacent and flat resource layouts. It never searches the current directory or PATH.

The normal P2P listener accepts ports 1–64535. Its WebSocket listener uses the same port plus 1000. The core checks both IPv4 bindings before opening a profile. Actual listener setup can still fail if another program binds in between. An invalid explicit CLI port stops startup before identity handling. Running instances report their own port. Changing the port selects a different identity and state directory.

| Node exit | Desktop diagnosis | Next check |
| --- | --- | --- |
| 41 | Host offer store unavailable | Inspect the local node log, ownership, file access and concurrent writers. Preserve the existing profile and keys. |
| 42 | P2P TCP port unavailable | Check that port on all local interfaces. |
| 43 | WebSocket port unavailable | Check the P2P port plus 1000 on all local interfaces. |

On Windows, new host offer files and subsequent versions receive an explicit private ACL at creation. Unreadable state still stops startup. Reinstalling the shell does not repair or reset an existing profile.

## Windows installer build

The Windows CI job builds the node using `cargo build --release --locked --bin rust --features demo-quic`, runs `scripts/prepare-windows-package.ps1`, tests the backend, builds the Tauri NSIS installer and uploads `DecentralHost-Desktop-Windows-x64` for 14 days.

The installer includes the optional pinned QUIC heartbeat. Without explicit [link settings](../README.md#automatic-lan-and-wan-selection) this component stays off. TCP and WebSocket remain the hosting transports. The installer excludes `demo-quic-fixture`. The separate release workflow retains its default features.

The installer contains both the desktop shell and the node executable. The build is currently unsigned; Windows SmartScreen may show an unknown-publisher warning until a code-signing certificate is configured.

## Disconnect a QUIC neighbour

With [one planned port change](../README.md#one-port-change-on-a-running-host) enabled at startup, the overview distinguishes WAN setup, the port check and a confirmed connection on the new or original port. Positive reports expire after ten seconds. The roles are configured outside Desktop. You can disconnect while a change is pending.

On the overview, select **Отключить связь QUIC** and confirm with **Отключить**. The button appears only for a managed node that advertises [neighbour control](../README.md#suspend-the-pinned-neighbour-until-restart). The preview and browser have no control over a node. **Отключено до перезапуска узла** appears only after confirmation from the process. If confirmation times out, check the current status before retrying.

The host stays running. Contact files remain on disk and can enable the connection again after a restart. A pending action from an earlier process cannot disconnect the replacement node, even on the same port.

CI checks the ordinary Linux host and the node staged for the Windows installer. To repeat locally, build `cargo build --locked --bin rust --features demo-quic` and set `DH_TEST_BIN` to the absolute path of that executable. Run `cargo test --manifest-path desktop/src-tauri/Cargo.toml desktop_suspends_only -- --ignored`. This opens the ordinary TCP and WebSocket listeners on temporary ports with disposable profiles and no bootstrap or approved contact. It checks control through the child process pipes, including an offer change and a restart. It does not launch a WebView.

## Current integration status

- Connected: CPU model and usage, NVIDIA GPU 0 model, VRAM, load, temperature and power draw, host telemetry, OS detection, local node process start / stop.
- Pending: other GPU vendors, multi-GPU selection, workload lifecycle, earnings, peer/network data, TEE verification, centralized logs, settings persistence, service installation, updater.
- Planned: first-run and later role selection, tenant-only mode without a host service, tenant UI and owner-controlled backend, separate role permissions and secret custody, safe mobile device pairing and remote monitoring.

The UI deliberately labels pending modules and does not invent metrics or workload records. The node currently runs as a child process of the desktop app and is stopped when the app exits; persistent background-service lifecycle is a separate planned integration.
