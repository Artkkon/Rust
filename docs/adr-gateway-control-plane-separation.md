# ADR: Gateway Data-Plane and Management-Plane Separation

Status: accepted; first parent-child control-pipe increment implemented, full management IPC and authorization remain incomplete.

Date: 2026-12-05

## Context

The current gateway in `src/p2p.rs` binds a single plain-HTTP listener to `0.0.0.0:8080`. That listener both serves workload HTTP and exposes the legacy management dashboard and state-changing routes:

- `/dashboard` renders host/owner/tenant information.
- `/api/update-policy` mutates and signs the economic policy, then broadcasts it to peers.
- `/api/deploy` constructs and dispatches a workload.

The current handler parses only the first request line, does not enforce HTTP methods, does not authenticate management callers, and accepts state changes through GET query parameters. The dashboard forms submit GET requests. The listener's effective public reachability depends on firewall, NAT, and routing, but binding to all interfaces makes exposure possible.

The Desktop Tauri application is a separate host console. Its current commands cover host telemetry, logs, and node start/stop; it does not yet provide an authenticated management IPC path for policy changes or workload deployment. It must not be described as an existing replacement for the Gateway dashboard.

## Decision

Separate the public workload data plane from the local management control plane.

### Public workload data plane

- The public listener serves only workload/application traffic.
- It must not render host, owner, tenant, billing, node, or administrative dashboards.
- It must not expose policy mutation, workload deployment, node configuration, or other management actions.
- Management paths are reserved and return a non-revealing response (for example, 404 or 405); they must never fall through to workload execution.
- The listener must continue to support the configured workload ingress behavior. Do not solve this issue by binding the shared public workload listener to loopback.

### Management control plane

- Management operations must use an authenticated local control channel, preferably Tauri-to-node IPC with OS-protected local permissions.
- A loopback TCP bind by itself is not authentication. Browser-originated requests, DNS rebinding, CSRF, local untrusted processes, and shared-user environments must be considered.
- Until authenticated IPC is implemented and tested, sensitive management operations must fail closed rather than remain exposed through the public listener.
- If a temporary local HTTP management surface is introduced, it requires strong per-process credentials, strict Host and Origin validation, CSRF protection, restrictive CORS, POST-only state changes, bounded request parsing, and explicit local-user threat analysis. Loopback-only binding alone is insufficient.
- Tauri UI commands must be narrowly scoped and validate all inputs in the Rust backend. The node must independently authorize each operation; the UI is not a security boundary.

## Implementation update — 2026-12-05

The first remediation increment is now present in the working branch:

- The public Gateway reserves `/dashboard`, `/api/update-policy`, and `/api/deploy`; these paths return 404 and do not reach workload execution.
- The Desktop process starts the node with an inherited stdin pipe. This creates no TCP listener and exposes no new network port; only the parent process retains the writable pipe handle.
- The node reads newline-delimited, size-bounded JSON control messages from stdin. The initial command set contains only `update_policy`.
- The Tauri backend validates the allowed policy keys, duplicate keys, numeric values, and fee ceiling before writing a command. The node independently validates the message shape and policy parameters, then signs the updated policy using its local node signing key.
- The Desktop Settings view now exposes the tariff policy fields and reports that the command was handed to the node; it does not claim that remote peers accepted the update.
- Workload deployment is deliberately not exposed through this control channel yet. The existing query builder creates a demo WASM workload and uses a hard-coded test tenant key; wiring that into a production host UI would be misleading and unsafe.

This inherited-pipe transport is a first parent-child IPC step, not the final IPC design for a persistent daemon/service. It relies on the OS process handle boundary and the trusted bundled Tauri frontend. It does not yet provide a separately ACL-protected named pipe / Unix domain socket, cross-user access policy, a response/acknowledgement protocol, or service lifecycle independent of the GUI. Those are required before the node is converted into a persistent service.

## HTTP and request-handling requirements

- Use a maintained HTTP implementation rather than extending the current one-read, 2048-byte first-line parser.
- Enforce request methods and content types. State-changing operations must never use GET.
- Parse bounded request bodies, reject malformed or ambiguous requests, and apply request timeouts and concurrency limits.
- Add security headers appropriate to the served content.
- Do not trust query parameters, Host, Origin, Referer, or client-supplied identity as authentication.
- Escape/encode redirects and dashboard notices; do not interpolate untrusted values into HTML.
- Keep workload routes isolated from reserved management paths.

## Authorization model

- Separate operator/host-owner permissions from tenant deployment permissions.
- Policy changes require an authorized owner context.
- Workload deployment requires an authorized tenant context and, once payments are implemented, a valid deployment authorization.
- Every management action must be auditable without logging secrets, raw credentials, or unnecessary tenant metadata.
- Authorization decisions must be enforced in the node/control plane, not only in the Desktop frontend.

## Migration plan

1. Add regression tests that prove public workload routing cannot reach management handlers.
2. Remove dashboard and management route handling from the public listener; reserve those paths.
3. Preserve public workload HTTP on its configured interface and verify it still works.
4. Extend the parent-child control pipe with explicit acknowledgements, command IDs, replay/idempotency handling, and bounded request/response framing.
5. Add OS-specific ACL-protected IPC for the future Windows service/Linux daemon lifecycle; do not reuse the inherited pipe as a cross-user service endpoint.
6. Implement production workload deployment only after tenant identity, signed manifests, authorization, and placement policy are connected; do not expose the demo workload builder.
7. Add security tests for IPC access boundaries, malformed/oversized requests, command authorization, route confusion, and privilege separation.

## Acceptance criteria

- An unauthenticated remote client cannot read management dashboards or invoke management actions through the public workload listener.
- Public workload routes continue to function as configured.
- Reserved management paths cannot fall through to workload execution.
- Management actions are unavailable until an authenticated local control channel is present.
- Windows and Linux IPC permission tests pass.
- State-changing management operations are authorized server-side and are not triggered by GET.
- The legacy management dashboard is not claimed to be protected merely because it binds to loopback.
- CI includes route-isolation and authorization regression tests.

## Explicit non-goals

- This ADR does not claim that the Gateway has been fixed.
- This ADR does not claim that the current Tauri application already has secure management IPC.
- This ADR does not authorize exposing a management dashboard on a public interface.
- This ADR does not change the workload's public ingress policy or imply that all hosted workloads should be private.
