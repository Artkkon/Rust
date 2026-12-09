# DecentralHost Network Privacy Audit — Baseline

Status: initial source audit; findings are based on the current `feat/tee-node-admission-foundation` branch. This is not a penetration test and does not establish that the network is anonymous or secure against traffic analysis.

Scope reviewed:
- `src/p2p.rs`
- `src/main.rs`
- `src/identity.rs`
- `Cargo.toml`

## Executive summary

The current network is a conventional libp2p P2P node using TCP/WebSocket, Noise, Yamux, Identify, Kademlia, AutoNAT, DCUtR, and libp2p Circuit Relay. Noise protects the transport between directly connected peers, but the current design is not onion routing and does not conceal peer network addresses from adjacent peers or necessarily from the control plane.

The most important privacy work before DHON implementation is to reduce unnecessary address/identity disclosure, define what is published to DHT, remove sensitive values from routine logs, and separate private-service access from direct P2P connectivity.

## Findings

### P0 — No DHON privacy boundary exists yet

Evidence:
- Current `HostingBehaviour` combines Identify, Kademlia, direct RPC, AutoNAT, DCUtR, and libp2p relay behaviours.
- The current relay behaviour is libp2p Circuit Relay, not a layered multi-hop onion protocol.
- Bootstrap and peer-dial paths can connect directly.

Impact:
- Existing P2P connections expose network metadata to connected peers and infrastructure.
- A tenant cannot currently require that a workload's traffic use a DHON circuit because DHON does not exist.

Required action:
- Keep the existing P2P transport labelled as ordinary connectivity.
- Do not expose a privacy mode that claims onion-routing guarantees until a DHON client, circuit protocol, and fail-closed routing enforcement exist.

### P1 — Public listen addresses and peer identity are disclosed

Evidence:
- The node listens on `/ip4/0.0.0.0/tcp/<port>` and `/ip4/0.0.0.0/tcp/<port>/ws`.
- On `NewListenAddr`, the code logs the listen multiaddress and local PeerId.
- On `ConnectionEstablished`, the code logs the remote PeerId and remote multiaddress.
- The startup path logs the stable local PeerId.
- Identify sends listen-address information to connected peers; received addresses are added to Kademlia subject to the current helper.

Impact:
- Peer network addresses and stable peer identifiers are observable by connected peers and can be exposed through logs.
- The current identity is long-lived unless the key file is replaced; stable identifiers enable cross-session correlation.

Required action:
- Define separate identities for host operator, node transport, workload/service, and DHON circuit contexts.
- Avoid printing raw peer IDs and public/remote multiaddresses in normal production logs.
- Make address advertisement an explicit policy; distinguish private, public, relay-only, and disabled advertisement.
- Evaluate per-purpose or rotating DHON identities without breaking authenticated node enrollment.

### P1 — Address filtering is incomplete

Evidence:
- `is_local_only_addr` checks IPv4 loopback and IPv4 link-local only.
- It does not explicitly classify IPv6 loopback, IPv6 link-local, IPv6 unique-local, IPv4-mapped IPv6, private IPv4, or unspecified addresses.
- Identify listen addresses are added to Kademlia when the helper returns false, or in debug builds.

Impact:
- The filter's name suggests a broader guarantee than it provides.
- Some non-public or otherwise unsuitable addresses may be advertised/retained; private RFC1918 addresses are not rejected by the current helper.
- Debug builds deliberately bypass this filtering.

Required action:
- Replace the boolean helper with a tested address classification policy (public-routable, private, loopback, link-local, unspecified, multicast, documentation/reserved, relay-circuit, DNS name, unknown).
- Define whether each class may be advertised, stored, dialed, or only used on a local network.
- Add IPv4 and IPv6 test vectors, including mapped addresses and DNS multiaddresses.
- Do not equate "not loopback/link-local" with "publicly reachable".

### P1 — DHT provider records reveal service-presence relationships

Evidence:
- The node calls Kademlia `start_providing` with `workload.rendezvous_key`.
- The gateway queries providers for a rendezvous key.
- The code logs a shortened rendezvous tag and logs the provider PeerIds returned by DHT.

Impact:
- DHT participants can learn that a peer advertises a particular opaque provider key.
- Even if the key is derived from secret material, stable or reused tags can enable correlation and availability tracking.
- Provider PeerIds can link a workload/service tag to a stable node identity.

Required action:
- Define a DHON service-discovery design that avoids a global public mapping from stable service tags to stable host PeerIds.
- Use purpose-specific, rotating, time-bounded discovery tokens and authenticated descriptors.
- Minimize query and response logging.
- Evaluate private information retrieval or rendezvous designs only after the threat model is explicit; do not assume hashing a service identifier makes it anonymous.

### P1 — Raw node identity key is persisted without an explicit protection layer

Evidence:
- `src/main.rs` stores node identity in `node_<port>.key`.
- `src/identity.rs` writes the raw 32-byte Ed25519 signing key using `fs::write` and reads it back directly.
- No explicit restrictive file permissions, OS credential store, DPAPI, Keychain, or secret-service integration is visible in this code.

Impact:
- Filesystem access by another local account, malware, backups, or accidental file sharing may expose a long-lived node identity key.
- A compromised key can impersonate the node and undermine reputation/certification.

Required action:
- Design OS-specific protected key storage for Windows and Linux.
- Define key rotation, recovery, revocation, backup, and identity migration.
- Keep node signing identity separate from DHON ephemeral circuit keys.
- Add permission and storage tests for supported platforms.

### P1 — Routine logs contain network and relationship metadata

Evidence:
- Logs include local PeerId, listen addresses, remote PeerId and remote address, provider lists, workload slot prefixes, and relay events.
- Some logs include workload and billing state.

Impact:
- Local log readers or support bundles may correlate nodes, workload activity, and connection timing.
- Centralized log collection would amplify this exposure if introduced without redaction.

Required action:
- Establish structured logging with privacy classes and redaction by default.
- Do not log full addresses, stable peer IDs, service discovery tokens, or circuit mappings in production.
- Define local retention, export consent, access controls, and support-bundle scrubbing.
- Keep security event logging purpose-limited and separate from traffic history.

### P1 — The HTTP dashboard binds to all interfaces

Evidence:
- The gateway code binds an HTTP listener to `0.0.0.0:8080`.
- The current handler serves the dashboard and accepts policy/deployment actions without an evident authentication layer in the reviewed section.
- The listener uses plain HTTP.

Impact:
- Depending on firewall/NAT configuration, the dashboard may be reachable from other machines or networks.
- This is a host-control-plane exposure, not merely a privacy metadata issue.

Required action:
- Treat this as a separate security fix before production: bind to loopback by default, add authenticated local access, CSRF/request-origin protections as appropriate, and use a protected local IPC design for Desktop.
- Do not expose this listener as a public service or through DHON until authentication and authorization are designed and tested.

### P2 — Direct connection and fallback semantics are not privacy-aware

Evidence:
- The bootstrap multiaddress is dialed directly.
- In the gateway path, the code dials a constructed relay circuit when a bootstrap address exists, but otherwise directly dials the provider PeerId.
- The node supports direct TCP and WebSocket listeners and AutoNAT/DCUtR.

Impact:
- A future privacy mode could be silently bypassed if existing direct paths remain available.
- Direct connections can reveal client/host IP addresses to peers and network observers.

Required action:
- Add a central routing policy with explicit modes: direct, private-service-only, DHON-required.
- When DHON is required, direct dial, direct DNS resolution, and direct application egress must be blocked by enforcement—not just avoided by convention.
- Failure must be visible and fail closed; no automatic direct fallback.

### P2 — Transport encryption is not end-to-end application anonymity

Evidence:
- libp2p uses Noise for peer transport encryption.
- No onion circuit layer, DHON service connector, rendezvous, or application-level identity isolation is present.

Impact:
- Noise protects a connection hop but does not hide endpoint addresses from the connected peer or prevent traffic correlation across hops.
- Encrypted transport must not be marketed as anonymous routing.

Required action:
- Preserve end-to-end TLS/application authentication for services.
- Specify DHON's cryptographic handshake and layered encryption separately, with external review before production.

## Important implementation caveats found during review

- `NodeIdentity::load_or_generate` currently persists an unprotected raw key file. The same Ed25519 signing key is used to derive the libp2p identity.
- Demo paths in `src/p2p.rs` contain hard-coded tenant keys. They must never be treated as production identity/key-management design.
- The code's Kademlia provider mechanism is a discovery prototype, not a privacy-preserving service directory.
- A peer identity is not a network-anonymous identity; PeerId stability and IP/address metadata are separate concerns.
- A relay circuit in libp2p is not equivalent to a multi-hop onion circuit.
- The current audit has not inspected all dependencies, OS firewall behavior, packet captures, DNS resolver behavior, or deployed network topology.

## Recommended next work items

1. Add unit tests for complete IPv4/IPv6 multiaddress classification before changing address-advertisement behavior.
2. Produce a metadata-flow matrix for registration, node discovery, bootstrap, peer connection, workload deployment, DHT publication, gateway access, billing, telemetry, and support.
3. Define DHON service discovery and rendezvous without stable public service-to-host mappings.
4. Design protected node identity storage for Windows and Linux.
5. Address the unauthenticated all-interface HTTP dashboard as a separate high-priority host-security task.
6. Write the DHON protocol specification only after the observer model and metadata minimization requirements are agreed.

## Explicit non-claims

This audit does not claim that current DecentralHost traffic is anonymous, that the existing relay is onion routing, that peer IP addresses are concealed, or that censorship resistance is implemented. DHON remains a proposed architecture until implemented, tested, and independently reviewed.


## Follow-up finding: public HTTP gateway also exposes management actions

A targeted re-read of the current branch's gateway handler in `src/p2p.rs` confirms that the listener bound to `0.0.0.0:8080` is not merely a dashboard page. The same listener multiplexes the hosted workload and management routes.

Confirmed route behavior in the reviewed handler:
- `GET /dashboard` renders the management dashboard.
- `GET /api/update-policy` invokes `apply_policy_query`, signs/updates the economic policy when the query is accepted, and broadcasts it to peers.
- `GET /api/deploy` parses query parameters into a workload and submits `InternalCommand::DeployWorkload`.
- Other paths are forwarded to `execute_workload_in_sandbox` for the currently selected workload bundle.
- The reviewed handler does not perform an authentication or authorization check before these management route actions.
- The state-changing actions are triggered through GET routes, which also creates browser-driven request/CSRF risks if the service is reachable from a user's browser context.

**Severity: P1 / high priority, subject to deployment reachability.** The listener binds all IPv4 interfaces. Actual internet reachability still depends on host firewall, NAT, routing, and port exposure. Do not claim that every installation is externally reachable; do treat this as a dangerous default because the code itself does not restrict the bind address.

### Why a one-line localhost bind is not a safe complete fix

The listener also serves the tenant's hosted HTTP workload. Changing the entire listener to loopback would likely break the current public workload-serving path. Conversely, keeping one public listener while hiding only the dashboard link does not protect the management routes.

### Required remediation design

1. Split the **public workload data plane** from the **host management control plane**.
2. Keep the public workload listener limited to workload HTTP routing and strict request/resource limits. It must not expose host-management routes.
3. Move owner/host management actions to a separate local-only management endpoint or authenticated desktop IPC. Bind any local HTTP management listener to loopback explicitly and add strong authentication/CSRF protections if browser access is retained.
4. Replace state-changing GET routes with authenticated POST operations, anti-CSRF protections for browser sessions, strict input validation, and authorization checks.
5. Ensure the tenant workload cannot shadow or intercept reserved management paths.
6. Add tests proving that unauthenticated remote requests cannot update economic policy, deploy workloads, read management data, or invoke host operations.
7. Test Windows and Linux firewall/bind behavior, IPv4 and IPv6 loopback, and confirm the public workload endpoint still works after separation.

No code change is made in this audit update. The route separation must be implemented as a focused security change after mapping the full public workload routing contract and adding regression tests.

## Remediation decision record

The required remediation direction is now specified in [Gateway Data-Plane and Management-Plane Separation ADR](adr-gateway-control-plane-separation.md). It supersedes any interpretation that changing the shared listener to loopback alone is a sufficient fix: the public workload endpoint must remain available according to workload policy, while management actions move behind authenticated local IPC. Until that control channel exists, management operations must fail closed and must not remain exposed through the public listener.

This is a design decision only. No gateway code has been changed by this documentation update.


## Gateway remediation implementation update — 2026-12-05

The earlier statement above that no Gateway code change had been made is superseded by the following branch update:

- The public HTTP handler now reserves `/dashboard`, `/api/update-policy`, and `/api/deploy` and returns 404 for those paths before workload execution.
- The legacy dashboard and state-changing management handlers were removed from the public listener.
- The Desktop-launched node now receives a private inherited stdin control pipe. The first implemented operation is a locally signed tariff-policy update; both the Tauri backend and node validate the bounded command payload.
- No new network listener was introduced for management.
- Production workload deployment is still intentionally unavailable through Desktop IPC because the existing helper is a demo path using a hard-coded test tenant key.
- The inherited stdin pipe is a parent-child control channel only. It is not yet a persistent-service IPC endpoint with independent Windows named-pipe ACLs / Linux socket permissions, acknowledgements, or cross-user policy.

The public listener remains a prototype HTTP server with a minimal request parser. This remediation removes the identified public management actions; it does not make the listener a production-grade HTTP server or establish full Gateway security. CI must validate the current implementation before this increment is considered complete.
