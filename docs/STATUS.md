# DecentralHost status matrix

Snapshot: **2026-12-26**, based on the `feat/multi-replica-foundation` work carried into
`fix/review-followups`. This file is the authoritative summary of what is usable,
experimental, or planned. It must be updated when a boundary changes.

Statuses:

- **Implemented** — has a product-facing path and is expected to work within its stated
  trust boundary.
- **Experimental** — code and tests exist, but access is through explicit laboratory
  commands, feature flags, or local primitives rather than the normal hosted-service path.
- **Foundation only** — interfaces, policy, or collection exist; the security-critical
  enforcement mechanism is absent or disabled.
- **Planned** — architecture only; do not rely on it.

| Area | Status | Practical boundary |
| --- | --- | --- |
| Node identity and local state | Implemented | Protected private files; Windows uses DPAPI, Linux supports raw private state, systemd credentials, and portable encrypted backups. Existing unsafe permissions fail closed rather than being silently repaired. |
| P2P node and local host offers | Implemented, limited | libp2p identity, discovery/bootstrap reconnection, telemetry, and local offers. Transport tests and small laboratory runs do not prove global reachability. |
| Desktop host preview | Implemented preview | Real CPU/RAM/disk/OS telemetry and start/stop of the separate node process. Workloads, earnings, peer monitoring, TEE, GPU telemetry, and centralized logs are not wired to its backend. Stop uses a force-kill path, not graceful workload draining. |
| Legacy production deployment and state sync | Intentionally rejected | `DeploySealed` and `SyncEncryptedState` lack workload authority and fencing and are demo-only. Production writes must wait for an authenticated fenced transaction path. |
| Tenant identity and recovery | Experimental product boundary | BIP-39/SLIP-0010/DHTI v2, recovery verification, owner-vault commands, and device custody exist. Owner CLI is local and interactive; it is not exposed to the node, Desktop UI, or a web API. |
| Owner key registration and rotation | Experimental, local | Epoch-1 registry/freshness journals, prepared key packages, staging, signed inventories, and selection records exist. No automatic successor activation, re-encryption of a live dataset, revocation, or DEK release is enabled. Rollback of both local stores is out of scope. |
| Wasm execution | Implemented primitive, narrow ABI | Local bounded Wasmtime execution (`handle_http(i32) -> i64`, one memory, one table, single instance). StoreLimits now bound memory, tables, table elements, memories, and instances. Not a general container runtime and not wired into production deployment. |
| TEE / confidential workloads | Foundation only | Policy, challenge/evidence types, and Linux configfs-TSM collection exist. The production verifier is unavailable; `required` rejects admission and `confidential` is not admitted. Collection is not attestation. |
| Replication, repair, and readiness | Experimental laboratory | Signed grants, rosters, operations, receipts, journals, readiness aggregation, repair drafts/votes, and multi-replica ticket formats have unit/loopback and some physical lab evidence. There is no automatic failover, live admission, distributed freshness, or production storage service. |
| Fenced writer log | Experimental primitive | Local append-only ciphertext log with unit tests. Evidence commitment is not verified as a quorum, and the log is not connected to the P2P/DB write boundary. |
| Consensus / ABCI / validator work | Experimental laboratory | Checkpoint, preview, and execution experiments are compiled and tested separately; no production financial or membership consensus is enabled. |
| QUIC, relay, and signed WAN sessions | Experimental, feature-gated | Require `demo-quic` / `demo-quic-fixture`; explicit demo/lab commands only. Not part of the default node listener, Desktop control plane, or production admission. |
| Desktop tenant features | Preview / planned | Manifest drafting, readiness display, and local previews are partial. Full tenant deployment, payments, replica management, and role isolation are not complete. |
| GitHub Actions | Partially verified | CI covers default features, `demo-quic-fixture` tests, `demo-quic` checks, and all JS syntax. The last public run before this branch had a failing Windows core-test step. This branch fixes a missing `FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY` right on the checked Windows parent handle and adds test diagnostics; a new CI run is required to confirm it. Run results, not this table, are authoritative. |
| License | Absent | No license file. Redistribution rights are not granted by default. |

## Important non-claims

- Passing tests do not establish production retention, availability, TEE attestation,
  independent operators, or consensus.
- Physical laboratory reports in the archive describe specific revisions and conditions;
  they do not transfer automatically to this branch or to new networks.
- No repository file may be treated as a secret store. Never commit recovery words, keys,
  private envelopes, raw logs containing private addresses, or decrypted payloads.

## History

The detailed pre-consolidation feature notes are preserved in
[readme-archive-2026-12-26.md](readme-archive-2026-12-26.md). The chronological experiment
log is in [handoff-archive-2026-12-26.md](handoff-archive-2026-12-26.md). Those archives
may contain statements such as “compilation pending” from an earlier stage; where they
conflict with this file, this file wins.
