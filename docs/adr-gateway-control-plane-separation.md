# ADR: Gateway Data-Plane and Management-Plane Separation

Status: accepted; public management routes are closed, local command acknowledgements and first-pass per-peer policy outcome correlation are implemented. Durable audit and service-grade IPC remain incomplete.

Date: 2026-12-05

## Context

The current gateway in `src/p2p.rs` binds a single plain-HTTP listener to `0.0.0.0:8080`. That listener previously served workload HTTP and exposed legacy management routes. The management dashboard and state-changing routes have since been removed from the public listener and reserved paths return 404.

The public listener still uses a minimal HTTP parser and remains a prototype; route removal is not a claim that the complete gateway is production-secure.

## Decision

Separate the public workload data plane from the local management control plane.

### Public workload data plane

- The public listener serves only workload/application traffic.
- It must not render host, owner, tenant, billing, node, or administrative dashboards.
- It must not expose policy mutation, workload deployment, node configuration, or other management actions.
- Management paths are reserved and return a non-revealing response; they must never fall through to workload execution.
- Preserve configured workload ingress. Do not solve this issue by binding a shared workload listener to loopback.

### Management control plane

- Management operations use an authenticated local control channel, preferably Tauri-to-node IPC with OS-protected local permissions.
- A loopback TCP bind by itself is not authentication. Browser-originated requests, DNS rebinding, CSRF, local untrusted processes, and shared-user environments must be considered.
- Sensitive management operations fail closed until authenticated IPC is present.
- Tauri validates fields, but the node independently validates and authorizes every operation. The UI is not a security boundary.

## Implemented first increment

- The public Gateway reserves `/dashboard`, `/api/update-policy`, and `/api/deploy`; these paths return 404 and do not reach workload execution.
- The Desktop process starts the node with an inherited stdin pipe. This creates no TCP listener and exposes no new network port.
- The node reads newline-delimited, size-bounded JSON control messages from stdin. The enabled command is `update_host_offer`.
- Both Tauri and the node validate the host-offer query. The node updates only its local HostOffer and publishes a distinct HostOffer message to currently connected peers. The receiving peer scopes the offer to the authenticated libp2p PeerId; the offer payload contains no asserted publisher identity.
- The Desktop UI distinguishes command submission from the node's local acknowledgement. It does not claim that remote peers accepted the update.
- Workload deployment remains disabled. The legacy query builder creates a demo WASM workload and uses a hard-coded test tenant key; it is not suitable for production deployment.

The inherited pipe is a parent-child prototype, not final IPC for a persistent service. It has no separate ACL-protected Windows named pipe / Unix domain socket, cross-user access policy, durable audit log, or service lifecycle independent of the GUI.

### Implemented acknowledgement increment

- Desktop sends protocol version 1 envelopes with a UUID command ID and the allow-listed `update_host_offer` command.
- The node validates the envelope, command ID, protocol version, command name, and host-offer price fields independently.
- The node emits a framed `DH_CONTROL_RESPONSE:` JSON line on stdout only after local host-offer application or rejection. Ordinary stdout diagnostics are collected into the node log; stderr remains directed to the same log.
- Desktop reads stdout on a dedicated background thread, correlates responses by command ID, and exposes a bounded in-memory event queue to the UI.
- The UI distinguishes command sent from node acknowledgement. On local application it displays the host-offer version and number of peers targeted, and explicitly states that remote peer acceptance has not yet been confirmed.
- The node keeps a bounded 256-entry in-memory idempotency cache. A repeated ID with the same protocol version, command, and query returns the previous response; reuse with different content is rejected. This cache is lost on restart and is not sufficient for irreversible operations.
- The response queue is bounded to 1024 events and is in-memory only. Desktop reads it without destructive dequeue so an acknowledgement arriving just before the UI registers its pending command is not lost. Events are deduplicated in the UI; queue eviction or process restart can still remove an event, and absence of an acknowledgement must not be interpreted as success.
- Per-peer host-offer propagation now correlates each libp2p outbound request ID with the originating command ID, authenticated peer ID, and offer version.
- Each peer produces a separate outcome event: accepted (only when the acknowledged version matches), rejected, timed out, disconnected, or transport failure. Connection closure and outbound failure remove the pending correlation entry, preventing duplicate outcomes.
- The node expires pending peer requests after a bounded deadline and emits a timeout outcome. The Desktop UI deduplicates events by command/peer/outcome, displays per-peer aggregate counts, and keeps local application distinct from remote acceptance.
- These events are in-memory and diagnostic; they are not durable audit evidence. A Desktop restart, bounded event-queue eviction, or lost stdout event can still make a result unavailable. The UI explicitly reports missing outcomes rather than treating them as acceptance.
- `peers_targeted` continues to mean only that requests were submitted to currently connected peers; it is not itself proof of delivery or acceptance.
- The legacy `BroadcastEconomicPolicy` message and combined `EconomicPolicy` model have been removed. `HostOffer` and `ProtocolEconomicPolicy` are now separate types; billing combines them only when calculating a receipt. The host-offer transport uses the authenticated libp2p sender PeerId for publisher scoping. The offer store is in-memory, not restart-safe, and not yet connected to placement. Protocol policy remains startup configuration only; protocol-authority governance is not implemented. See `docs/adr-host-offer-and-protocol-policy-separation.md`.
- No deployment command was added. Workload deployment remains disabled pending tenant authorization and signed manifests.

## Required acknowledged command protocol

The next control-channel increment must distinguish transport delivery from execution and remote propagation. A successful write to stdin is not proof that the node applied a command.

### Request envelope

Every command must carry:
- `protocol_version`: explicit integer version.
- `command_id`: cryptographically random, globally unique identifier generated by the Desktop client.
- `command`: allow-listed command name.
- `payload`: command-specific, strictly validated object.

The node must reject unknown fields, unsupported protocol versions, malformed IDs, oversized frames, and unknown commands. The ID is an idempotency key, not an authorization credential.

### Response envelope

The node returns one bounded, newline-delimited response for each syntactically valid request:
- `command_id`: exact request identifier.
- `status`: one of `rejected`, `applied_locally`, or `accepted_for_propagation`.
- `result`: minimal command-specific result, such as the resulting host-offer version and number of connected peers targeted.
- `error_code`: stable machine-readable code on rejection; do not expose secrets or stack traces.

A response must be emitted only after the stated state transition has actually occurred. Parse/validation failures with a recoverable command ID should receive a rejection response; malformed frames without a trustworthy ID are logged as protocol errors and must not mutate state.

### Idempotency and replay handling

- Keep a bounded, time-limited cache of recently completed command IDs and their response envelopes.
- A repeated ID with the same canonical request returns the prior result without reapplying the operation.
- Reuse of an ID with a different request is rejected.
- Cache eviction must be bounded and deterministic. The protocol must document that the initial in-memory cache does not survive process restart; durable deduplication is required before commands with irreversible financial or deployment effects are enabled.
- Never treat command IDs as proof of owner identity or tenant authorization.

### Remote peer outcomes

For a host-offer publication, report the following as distinct facts:
1. The local host offer was applied.
2. A request was sent to each specific connected peer.
3. Each peer returned `HostOfferAccepted`, returned `Rejected`, timed out, or disconnected before a response.

The aggregate result must not imply unanimous acceptance when some peers are pending, unreachable, or rejected. Correlate each libp2p outbound request ID with the originating command ID and peer ID. Remove pending entries on response, timeout, and connection closure. A late response must not be attributed to a different command.

The current first increment reports per-peer outcomes in memory. Those outcomes are diagnostic only and are not durable audit evidence.

### Audit events and UI

- Record command submitted, node accepted/rejected, local application result, and peer outcomes as separate events.
- Include timestamp, command ID, actor context available from the trusted Desktop process, result code, and host-offer / protocol-policy versions where relevant.
- Do not log private payloads, credentials, signing keys, tenant content, or unnecessary peer metadata.
- The UI must label a successful pipe write as `sent`, not `applied`; it must display node acknowledgement separately.
- A local audit log is diagnostic evidence, not tamper-proof non-repudiation. Protect file permissions and define retention before production.

## HTTP and request-handling requirements

- Replace the current one-read, 2048-byte first-line parser with a maintained HTTP implementation before production exposure.
- Enforce methods and content types. State-changing operations must never use GET.
- Bound request bodies, reject malformed or ambiguous requests, and apply request timeouts and concurrency limits.
- Do not trust query parameters, Host, Origin, Referer, or client-supplied identity as authentication.
- Keep workload routes isolated from reserved management paths.

## Authorization model

- Separate operator/host-owner permissions from tenant deployment permissions.
- Policy changes require an authorized owner context.
- Workload deployment requires an authorized tenant context and, once payments are implemented, a valid deployment authorization.
- Authorization decisions are enforced in the node/control plane, not only in the Desktop frontend.
- Financial/payment state is not exposed to DHON relays.

## Migration plan

1. Keep regression tests proving public workload routing cannot reach management handlers.
2. Implement request IDs, response framing, local acknowledgements, and bounded idempotency.
3. ~~Add per-peer request correlation and explicit accepted/rejected/timeout outcomes.~~ Implemented as an in-memory first increment; add durable outcome retention and recovery before production.
4. Add a protected audit event stream and UI presentation that distinguishes sent, applied, and propagated.
5. Add OS-specific ACL-protected IPC for the future Windows service/Linux daemon; do not reuse inherited stdin as a cross-user service endpoint.
6. Implement production workload deployment only after tenant identity, signed manifests, authorization, and placement enforcement are connected.
7. Add security tests for IPC access boundaries, malformed/oversized frames, replay, command authorization, route confusion, and privilege separation.

## Acceptance criteria

- An unauthenticated remote client cannot read management dashboards or invoke management actions through the public workload listener.
- Public workload routes continue to function as configured.
- Reserved management paths cannot fall through to workload execution.
- A pipe write is never presented as proof of command application.
- Every valid command receives a correlated acknowledgement, and duplicate IDs cannot repeat a mutation.
- Remote peer outcomes are reported individually; partial propagation is not reported as unanimous success.
- Windows and Linux IPC permission tests pass before service-grade IPC is declared ready.
- The minimal HTTP parser and inherited pipe are not described as production-ready.

## Explicit non-goals

- This ADR does not claim that the Gateway is production-secure.
- This ADR does not claim that current Tauri IPC is suitable for a persistent cross-user service.
- This ADR does not authorize exposing a management dashboard on a public interface.
- This ADR does not imply that all hosted workloads should have private ingress.
