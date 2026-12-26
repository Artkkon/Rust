# DecentralHost

DecentralHost is a decentralized workload-hosting platform written in Rust. It combines a
libp2p node, Wasmtime-based execution, tenant key and recovery tooling, and experimental
replication and storage primitives.

> **Status (2026-12-26): research prototype, not a production hosting release.** Some
> production paths are deliberately disabled, confidential execution has no verifier yet,
> and many capabilities are available only as isolated laboratory commands. See
> [docs/STATUS.md](docs/STATUS.md) for the authoritative status matrix.

## What is implemented

- A libp2p node with peer identity, discovery, bootstrap reconnection, telemetry, and
  local host-offer state.
- Tenant identity creation and recovery, encrypted workload envelopes, owner-vault and
  rotation primitives, and Windows/Linux private-filesystem checks.
- A bounded Wasm execution primitive and signed storage/replication primitives exercised
  by unit and laboratory tests.
- An experimental QUIC, relay, and signed-session laboratory behind the `demo-quic` and
  `demo-quic-fixture` features.
- A Tauri 2 desktop preview with live host telemetry and node start/stop controls.

The normal node deliberately rejects legacy production deployment and state-sync writes:
those messages do not authenticate workload authority or a fencing token. See the
[status matrix](docs/STATUS.md) for the boundary between implemented, experimental, and
planned functionality.

## Repository layout

- `src/` — shared `decentralhost_core` library and thin `rust` / `dh-owner` binaries.
- `desktop/` — Tauri 2 desktop preview (separate Cargo manifest).
- `tools/relay-lab/` — standalone relay laboratory, a workspace member.
- `docs/` — architecture decisions, status, development guide, and experimental archives.

## Development

From the repository root:

```sh
cargo check --locked --all-targets
cargo test --locked --all-targets --no-fail-fast
cargo test --locked --all-targets --features demo-quic-fixture --no-fail-fast
cargo check --locked --all-targets --features demo-quic
cargo fmt --all -- --check
```

Run the local manifest check:

```sh
cargo run --locked --bin rust -- check-manifest examples/manifests/web.json \
  --limits examples/manifests/host-limits.json
```

Run the node:

```sh
cargo run --locked -- p2p 9001
```

Feature-gated commands such as `demo-quic-session` require a build with
`--features demo-quic-fixture`. See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the
Windows private-test-root requirement, CI coverage, and workspace details.

Desktop development requires the Tauri v2 prerequisites and a separate build from
`desktop/src-tauri`:

```sh
cargo tauri dev
```

## Safety and privacy boundaries

- `DECENTRALHOST_TEE_POLICY=required` rejects admission until verified evidence exists.
  The production verifier is unavailable; evidence collection is not attestation.
- `confidential` workloads are not admitted by the current runtime.
- The fenced-writer log, multi-replica, consensus, and transport laboratories are not
  connected to an automatic production control plane.
- Keep mnemonics, private keys, recovery codes, decrypted payloads, and private state
  outside this repository and outside tickets or chats.
- The repository has no license file. Do not assume redistribution or commercial-use
  rights without the owner's permission.

## Documentation

- [Project vision and architecture principles](PROJECT_VISION.md)
- [Status matrix](docs/STATUS.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Architecture decision records](docs/)
- [Archived detailed README](docs/readme-archive-2026-12-26.md) — historical experimental
  commands and evidence; not the authoritative status source.
- [Archived handoff log](docs/handoff-archive-2026-12-26.md) — detailed physical
  experiment history up to 2026-12-26.
