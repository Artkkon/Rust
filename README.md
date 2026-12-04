# DecentralHost

Decentralized workload hosting built with Rust, libp2p and Wasmtime.

## Current capabilities

- P2P node discovery and workload placement.
- Encrypted workload payloads and encrypted state snapshots.
- Wasmtime-based sandbox execution.
- Host resource telemetry and signed service receipts.
- CPU TEE admission policy foundation (see below).

## Running a node

```bash
cargo run -- p2p 9001
```

A bootstrap multiaddress can be supplied as the next argument, or through
`DECENTRALHOST_BOOTSTRAP`.

## CPU TEE admission policy

Configure the node with `DECENTRALHOST_TEE_POLICY`:

| Value | Behavior |
| --- | --- |
| `disabled` | Do not require TEE evidence. |
| `preferred` | Prefer verified TEE evidence, but allow a node without it. This is the default. |
| `required` | Reject workload admission unless evidence is successfully verified. |

Example:

```bash
DECENTRALHOST_TEE_POLICY=preferred cargo run -- p2p 9001
```

The current TEE module defines the policy, evidence model, verifier interface. On Linux, a configfs TSM collector can request raw SEV-SNP or TDX evidence and bind it to the live challenge; it does not verify that evidence. The current P2P probe returns collected evidence when the kernel provider is available. The current TEE module defines the policy, evidence model, verifier interface,
and admission tests. It does **not** yet collect or cryptographically verify
hardware quotes. The configured verifier is intentionally unavailable, so
`required` rejects admission until a real platform provider is integrated.
Do not describe a node as hardware-attested based only on this policy setting.

Planned providers include Intel SGX/TDX, AMD SEV-SNP and Arm CCA. A production
verifier must validate vendor signatures and certificate chains, revocation
and TCB status, bind report data to the node identity and workload measurement,
and enforce an explicit trust policy.

## Development

Run the test suite and compile all targets:

```bash
cargo test --locked
cargo check --locked --all-targets
```

GitHub Actions runs these checks for pull requests and pushes to development
branches.
