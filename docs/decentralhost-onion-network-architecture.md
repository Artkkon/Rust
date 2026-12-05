# DecentralHost Onion Network (DHON)

Status: proposed architecture decision. This document records the intended direction; it does not claim that DHON or onion routing is implemented.

## Product decision

DecentralHost will design and operate its own distributed privacy-routing infrastructure, named **DecentralHost Onion Network (DHON)**.

DHON may adopt established onion-routing concepts: layered encryption, multi-hop circuits, separation of relay knowledge, rendezvous-based service access, and independent relay operators. It will be an independent DecentralHost network.

**DHON must not depend on, join, route through, interoperate with, or require infrastructure operated by the public Tor network.** Tor is not a runtime dependency, bootstrap dependency, relay pool, directory authority, or fallback transport for DHON. DecentralHost must not imply Tor affiliation, endorsement, compatibility, or certification.

This is an architectural direction, not permission to copy third-party implementation code or protocol specifications without license and security review. Cryptographic primitives and constructions must come from mature, reviewed standards and libraries. DecentralHost must not invent its own cryptographic algorithms.

## Goals

- Conceal the client's network address from the destination service where the selected DHON mode supports it.
- Conceal the destination from the client's first relay, to the extent provided by the circuit design.
- Prevent any single relay from learning both the client network identity and the final destination under the intended threat model.
- Offer private access to workloads hosted on DecentralHost without requiring those workloads to expose public inbound IP addresses.
- Provide multiple independent paths for discovery, bootstrap, transport, and service access so that one blocked endpoint or protocol does not disable the entire platform.
- Make relay participation measurable, reputation-based, technically qualified, and voluntary for the machine owner.
- Keep network privacy separate from execution confidentiality (TEE), workload isolation, and tenant identity verification.

## Non-goals and limits

- No claim of perfect anonymity or resistance to every global/passive observer.
- No guarantee of connectivity under complete network isolation or universal blocking of all available transports.
- No assumption that decentralization alone prevents collusion, traffic correlation, Sybil attacks, or metadata collection.
- No mandatory relay participation by every host.
- No public-internet exit service in the initial DHON release.
- No dependence on the public Tor network or its directory, relay, bridge, authority, or governance infrastructure.

## Logical components and roles

The names below are proposed DecentralHost roles, not Tor roles or Tor status flags.

- **DH Client:** creates circuits, performs layered encryption, validates signed network information, and enforces the tenant's selected network-privacy policy.
- **DH Guard:** a stable first hop. It can observe the connecting client's network address, but should not learn the final destination from circuit contents.
- **DH Middle Relay:** forwards circuit traffic. It should not learn both the original client address and final destination.
- **DH Service Connector:** an outbound-only connector run alongside a hosted workload. It establishes authenticated rendezvous connectivity without requiring public inbound access to the host.
- **DH Rendezvous:** coordinates an introduction between a client circuit and a service connector without becoming a plaintext proxy or learning unnecessary identity relationships.
- **DH Gateway:** a separately governed egress component for explicitly supported external destinations. This role is deferred and is not part of the initial private-service milestone.
- **DH Directory / Discovery:** distributes authenticated, signed, time-bounded relay descriptors and network parameters. It must not become a single source of truth or a central record of user-to-service relationships.
- **DH Bridge / Transport Adapter:** provides alternative ways to reach DHON when ordinary network paths are blocked. It must not silently weaken the requested privacy mode.

A relay's role is explicit and scoped. A node must not become an exit gateway merely because it is certified for an internal relay role.

## Circuit and service-access principles

1. The client obtains authenticated, freshness-checked relay descriptors from more than one discovery path.
2. The client selects a circuit using operator diversity, network/ASN diversity, geographic diversity where appropriate, capacity, uptime, and policy constraints—not reputation score alone.
3. Each hop receives only the routing information required for its next step and a cryptographic layer intended for that hop.
4. Circuit keys are ephemeral, forward-secret, scoped to a circuit, and rotated according to a reviewed protocol.
5. The client and service connector establish an authenticated rendezvous path. The hosted service does not need to publish its host IP as a direct inbound endpoint.
6. Application-layer end-to-end encryption remains necessary. Onion routing does not replace HTTPS or application authentication.
7. Circuit failure must not silently fall back to direct connectivity when the tenant selected a privacy mode that forbids it.
8. The implementation must account for stream isolation, circuit reuse, congestion, replay, circuit teardown, and resource exhaustion.

The precise handshake, cell framing, cryptographic transcript, key schedule, replay protections, congestion control, and directory protocol require a dedicated protocol specification and independent cryptographic review before implementation.

## Relay certification and reputation

Relay certification is a privilege earned through both platform reputation and technical qualification. It is not automatically granted by a high star rating.

Maintain separate scores and evidence:

- **Host Reputation:** tenant feedback, fulfilment, uptime, support quality, and substantiated policy violations.
- **Relay Qualification:** measured reachability, sustained bandwidth, latency, stability, software integrity/update status, resource headroom, configuration compliance, and incident history.
- **Operator Diversity Contribution:** whether the relay adds meaningful diversity across owners, networks, autonomous systems, regions, and providers.

Requirements:

- Relay participation is opt-in and requires explicit, informed consent from the machine owner.
- The owner sets bandwidth, traffic, schedule, and resource limits and can pause participation.
- Qualification is role-specific: bridge, middle, guard-eligible, service connector, and future gateway have different requirements.
- New relays enter a probationary stage with conservative limits.
- Certification is renewable, continuously evaluated, and revocable with an appeal process.
- Reputation must not be purchasable and must not be based solely on self-reported metrics or easily manipulated reviews.
- Sybil resistance must not require indiscriminate collection of identity or browsing data.
- The path builder must avoid selecting multiple relays controlled by the same operator or concentrated in the same network where feasible.
- No public exit/gateway privilege is included in the initial certification program.

A DecentralHost certification describes DecentralHost's own qualification only. It does not imply a status, flag, approval, or recognition in any external network.

## Threat model and metadata boundaries

The design must explicitly document what each participant can observe:

- Client: selected relays and the destination service it intends to reach.
- Guard: client network address and next-hop information, but not the final service identity from circuit payload.
- Middle relay: adjacent circuit hops and traffic timing/volume, but not the full source-to-destination relationship.
- Service connector: incoming rendezvous path and the local workload it serves; it must not receive the client's direct network address by default.
- Rendezvous: the two circuit-side rendezvous handles and timing; it must not receive unnecessary account identity or plaintext application data.
- Directory/discovery: published relay descriptors and query metadata; it must not learn which tenant accesses which service.
- Platform control plane: only the minimum state needed for authorization, billing, abuse handling, and operations; it must not receive a global browsing or circuit history.

The architecture must consider malicious relays, colluding operators, Sybil identities, compromised hosts, malicious directory responses, traffic confirmation/correlation, timing and volume analysis, DNS leaks, IPv4/IPv6 bypasses, application-layer identifiers, and compelled or excessive log retention.

No relay should log destination histories or full circuit mappings by default. Operational security events require purpose limitation, access control, minimal retention, and documented exceptions. The system must not promise that logs are impossible or that a relay can never observe metadata.

## Censorship resistance and transport independence

DHON must not depend on a single port, protocol fingerprint, bootstrap endpoint, DNS provider, rendezvous service, or control-plane region.

The transport layer should support pluggable, independently deployable adapters and multiple authenticated discovery/bootstrap paths. Candidate transports require realistic testing against blocking, active probing, fingerprinting, and throttling. Transport obfuscation is not itself anonymity and must not be marketed as such.

DecentralHost's ordinary hosting and account-management functions must remain usable without DHON where policy permits. Conversely, a workload configured to require DHON must fail closed rather than silently use a direct route.

No design can guarantee operation during complete network isolation, power loss, or universal blocking of every available path.

## Delivery plan

### Phase 0 — design and inventory

- Inventory current libp2p connectivity, peer IDs, advertised addresses, bootstrap sources, DNS use, and metadata flows.
- Define trust boundaries and an observer matrix for clients, hosts, relays, rendezvous, directory services, gateways, ISPs, and state-level observers.
- Separate network-privacy policy from existing Standard / Preferred / Confidential execution profiles.
- Define abuse controls, operator consent, retention, incident response, and certification governance.

### Phase 1 — private service connectivity

- Specify authenticated service connectors and rendezvous for DecentralHost-hosted workloads.
- Prototype private access without public inbound host ports.
- Use established, reviewed cryptographic libraries and a narrowly scoped protocol.
- Add Windows and Linux integration tests, failure tests, DNS/IP/IPv6 leak tests, and route-enforcement tests.
- Do not provide public internet exit functionality.

### Phase 2 — multi-hop relay prototype

- Publish signed, expiring relay descriptors through multiple discovery paths.
- Implement a small, controlled multi-hop prototype with independent test operators.
- Test relay collusion assumptions, Sybil resistance, circuit isolation, failure handling, and traffic leakage.
- Commission external protocol and cryptographic review before production claims.

### Phase 3 — certified relay ecosystem

- Implement Host Reputation and Relay Qualification as separate systems.
- Add opt-in onboarding, resource limits, probation, monitoring, certification renewal, revocation, and appeals.
- Measure operator, ASN, provider, and geographic concentration.
- Reward verified useful contribution without incentivizing fake identities or unhealthy concentration.

### Phase 4 — censorship-resistant transports

- Add and evaluate alternative transport adapters and bootstrap methods.
- Test under realistic network restrictions and document which scenarios remain unsupported.
- Preserve explicit no-downgrade semantics.

### Phase 5 — optional external gateways

- Only after a separate abuse, legal, privacy, and operational review, evaluate gateways to the public internet.
- Treat gateway operators as a distinct high-risk role with separate consent, controls, monitoring, and liability review.
- Do not make external egress a prerequisite for private service connectivity.

## Required validation before production

- Independent cryptographic and protocol review.
- Threat-model review including colluding relays and broad traffic observers.
- Sybil and operator-concentration testing.
- DNS, IPv4, IPv6, UDP, WebRTC (where applicable), and direct-route leak tests.
- Windows and Linux route-enforcement and process-isolation tests.
- Circuit isolation, replay, key rotation, revocation, failure, and downgrade tests.
- Load, congestion, denial-of-service, and resource-exhaustion tests.
- Privacy-preserving telemetry and log-retention review.
- Clear user-facing guarantees and limitations.

Until these conditions are met, DHON remains a proposed architecture and must not be advertised as implemented, anonymous, or censorship-resistant.


## Initial review of the existing P2P implementation

A first-pass source review of `src/p2p.rs` found the following baseline. These are observations about the current code, not DHON capabilities:

- The node builds libp2p TCP and WebSocket transports with Noise and Yamux, and enables libp2p relay client/server behaviours, DCUtR, AutoNAT, Identify, Ping, and Kademlia.
- It listens on wildcard IPv4 addresses (`0.0.0.0`) for TCP and WebSocket. The effective externally reachable addresses therefore depend on host firewall, NAT, and libp2p address discovery.
- Identify-reported listen addresses are added to the Kademlia routing table unless the current IPv4-only local-address helper rejects them. That helper checks IPv4 loopback and link-local addresses; IPv6 loopback/link-local handling is not covered by that check.
- On connection establishment, the remote multiaddress is printed to the node log. New listen addresses are also printed. These logs should be included in the future metadata inventory and retention review.
- Kademlia is configured in server mode with an in-memory store. The code publishes provider records for workload rendezvous keys and queries providers.
- The current relay behaviour is libp2p Circuit Relay functionality. It is not onion routing: it does not implement DHON layered multi-hop encryption, DHON circuit selection, or DHON service rendezvous semantics.
- The current code can dial a bootstrap multiaddress directly and includes a direct peer-dial fallback in the gateway path. These behaviours must be reviewed before any strict network-privacy mode is introduced.
- The current peer identity is derived from a libp2p keypair and is printed at startup. Stable peer identity and address advertisement are therefore part of the current observable metadata surface.

### Immediate implications

1. Do not describe the current P2P network as anonymous or as implementing onion routing.
2. Keep the existing libp2p relay path separate from DHON protocol design; it may remain useful for ordinary connectivity, but it is not a substitute for DHON.
3. Before adding a privacy mode, define address-advertisement policy, IPv4/IPv6 filtering, log redaction, bootstrap privacy, peer-identity scoping/rotation, and explicit direct-route fallback semantics.
4. Add regression tests for IPv4 and IPv6 local/private address classification and for any future policy that prevents direct dialing when a workload requires DHON.
5. Review the exact libp2p version and transport behaviours before deciding whether any current component can safely be reused behind a DHON adapter.


## Related source audit

The initial source-level metadata and network-exposure findings for the existing libp2p implementation are tracked in [Network Privacy Audit](network-privacy-audit.md). The audit identifies current address/PeerId disclosure, incomplete address classification, DHT provider metadata, plaintext node-key storage, routine log metadata, direct-route fallback, and an all-interface HTTP dashboard listener. These are current-code observations and are not DHON functionality.


## First private-service protocol design brief

The first DHON milestone's actors, trust boundaries, conceptual client/service-connector flow, intended information exposure, required security properties, open protocol decisions, threat tests, and prototype acceptance criteria are tracked in [DHON Protocol Design Brief](dhon-protocol-design-brief.md). The brief intentionally does not select a wire format or cryptographic handshake; those require a dedicated reviewed protocol specification.


## Service discovery and rendezvous

The detailed service discovery and rendezvous information model is recorded in [DHON Service Discovery and Rendezvous ADR](dhon-service-discovery-rendezvous-adr.md). It defines identity separation, rotating opaque introduction material, directory responsibilities, failure behavior, metadata limits, and required tests. It does not select a wire protocol or authorize implementation.

## Related platform architecture decisions

The cross-platform payment direction is recorded in [Cryptocurrency-First Payments ADR](adr-cryptocurrency-first-payments.md). It establishes cryptocurrency-first payments for the initial release while leaving assets, networks, custody, and settlement model open.

The shared interface language requirements are recorded in [Standardized Localization ADR](adr-standardized-localization.md). It establishes BCP 47 locale identifiers and a common localization architecture across first-party interfaces.
