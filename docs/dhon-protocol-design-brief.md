# DHON Protocol Design Brief — Private Service Access v0

Status: design brief only. This is not a wire-protocol specification and must not be implemented as a production protocol without a separate cryptographic design and independent review.

## Scope of the first prototype

The first DHON milestone is private access to a workload hosted on DecentralHost without requiring the host to accept public inbound connections.

In scope:
- A tenant client connects to a named private service.
- A host-side Service Connector establishes outbound connectivity.
- Traffic is forwarded through independently operated DHON relays.
- The service receives application traffic without learning the client's direct network address by default.
- The host's public address is not published as the service's direct inbound endpoint.
- Windows and Linux are first-class supported host platforms.

Out of scope:
- General-purpose anonymous browsing of the public internet.
- Public exit gateways.
- Compatibility or routing through the public Tor network.
- A claim of protection against a global passive observer.
- A production anonymity guarantee before independent review.

## Actors and trust boundaries

- **Tenant Client:** authenticates to the tenant's service and creates the client-side circuit.
- **DH Guard:** first relay on the client-side circuit; can observe the client's network address.
- **DH Middle Relay(s):** forward opaque circuit traffic and know only adjacent hops.
- **DH Rendezvous:** joins the client-side and service-side circuit legs using short-lived opaque rendezvous material.
- **DH Service Connector:** runs on the host, opens an outbound circuit, and forwards authorized streams to a local workload endpoint.
- **Workload:** application process/container; should receive a local stream or socket and must not receive relay control-plane credentials.
- **DH Directory:** distributes signed, expiring relay descriptors and service introduction metadata. It must not maintain a browsable account-to-service-to-IP graph.
- **Control Plane:** handles account authorization, billing, abuse response, and certification. It must not receive plaintext application payloads or routine circuit histories.

Each actor is a separate trust boundary. A host operator, relay operator, directory operator, and platform operator may be different entities. The system must assume that some may be malicious or compelled.

## Proposed connection flow

This is a conceptual flow; the handshake and packet format remain unspecified.

1. The tenant client authenticates to the DecentralHost control plane using a scoped credential. The credential authorizes access to a service but must not be a reusable global identity token exposed to relays.
2. The client obtains a short-lived, signed service descriptor and a set of eligible relay descriptors through an authenticated discovery path.
3. The client selects a client-side circuit using operator and network diversity constraints. The selection must not expose the requested service name to every relay.
4. The Service Connector independently obtains a short-lived service authorization and establishes an outbound service-side circuit. It must not advertise a directly dialable public host address as the service endpoint.
5. The client and Service Connector establish an authenticated end-to-end session key through a reviewed handshake. Relays and rendezvous must not terminate application encryption.
6. Client-side and service-side circuit legs meet at a rendezvous function using short-lived, single-use or tightly scoped opaque rendezvous material.
7. The Service Connector forwards only authorized streams to a configured local workload endpoint. It applies per-service access controls, resource limits, and backpressure.
8. Circuit teardown, key erasure, descriptor expiry, and authorization revocation are explicit protocol events.
9. If any required DHON hop or verification step fails, the client reports failure. A service configured as DHON-required must not fall back to direct host access.

## Intended information exposure

| Actor | May need to know | Must not receive by design |
|---|---|---|
| Tenant Client | Service identity, its selected circuit, its own credentials | Other tenants' service mappings |
| Client-side Guard | Client network address, next hop | Final service identity, application plaintext |
| Middle Relay | Adjacent hop and circuit-local forwarding state | Both client identity and service identity |
| Rendezvous | Opaque circuit handles, timing/volume | Account identity, service plaintext, direct client IP |
| Service-side Guard | Service connector's network address, next hop | Client address, tenant account identity |
| Service Connector | Local workload mapping and authorized stream | Client direct IP, unrelated tenant metadata |
| Workload | Application payload and its own authorization context | Relay topology, node identity keys, other services' credentials |
| Directory | Signed relay/service descriptors and expiry | Per-user access history or stable account-to-service graph |
| Control Plane | Minimum authorization, billing, abuse and certification state | Plaintext payloads and complete circuit history |

This table describes intended minimization, not a guarantee. Timing and volume correlation can still link circuit legs, especially when an observer controls or monitors multiple network locations.

## Protocol properties required before implementation

### Authentication and authorization
- Mutual authentication between the client and the intended service, independent of relay authentication.
- Short-lived, audience-restricted credentials.
- Explicit service-level authorization and revocation.
- Replay protection and request binding.
- No relay should be able to mint or broaden tenant authorization.

### Circuit security
- Reviewed layered-encryption construction; no home-grown cryptographic primitive.
- Ephemeral, forward-secret circuit keys and authenticated transcript binding.
- Per-circuit key separation and explicit key erasure.
- Replay, reordering, truncation, and cross-circuit injection defenses.
- Circuit IDs and rendezvous handles must be unguessable, short-lived, and scoped.
- Relays must not be able to alter the destination or downgrade the selected privacy policy without detection.

### Metadata minimization
- Avoid stable client-to-service identifiers in relay-visible protocol fields.
- Rotate service introduction material and descriptors.
- Avoid publishing stable service-to-host PeerId mappings in a public DHT.
- Redact raw addresses, peer IDs, service identifiers, and circuit handles from ordinary logs.
- Define retention and access controls before central telemetry is added.

### Transport and availability
- Multiple authenticated bootstrap and descriptor distribution paths.
- Transport adapters are replaceable and do not alter end-to-end authorization.
- No single directory or rendezvous operator should be able to disable all private service access.
- Direct fallback is forbidden when DHON is required.
- The system must clearly distinguish "DHON unavailable" from "connected privately".
- Full network isolation remains outside the guarantee.

### Workload isolation
- The Service Connector runs outside the workload sandbox and exposes only a narrow local interface.
- The workload cannot read relay private keys, node identity keys, or other tenant connectors.
- Connector-to-workload traffic uses local authenticated IPC or a restricted local socket.
- Windows and Linux service lifecycle, permissions, firewall behavior, and shutdown semantics require separate tests.

## Threats to test

- Malicious or colluding relays.
- Sybil relay identities and operator concentration.
- Compromised host and malicious workload.
- Malicious directory responses, stale descriptors, and descriptor replay.
- Rendezvous enumeration and token guessing.
- Circuit replay, cross-circuit confusion, and stream mix-up.
- Timing/volume correlation between client and service-side circuits.
- DNS, IPv4, IPv6, UDP, and direct-route leaks.
- Host firewall, NAT, proxy, and resolver differences on Windows and Linux.
- Relay denial of service, resource exhaustion, and congestion attacks.
- Credential theft, replay, revocation delay, and tenant cross-access.
- Logging, crash dumps, support bundles, and backups leaking metadata or keys.

## Decisions intentionally left open

These choices require threat-model analysis and protocol review; this brief does not preselect them:

- Exact onion packet format and cryptographic handshake.
- Fixed versus variable-size cells and padding strategy.
- Number of relay hops and whether the client and service sides use distinct relay sets.
- Whether rendezvous is a relay role, a replicated service, or a protocol distributed across relays.
- How signed descriptors are distributed without a central service map.
- Circuit construction, congestion control, flow control, and failure recovery.
- How to prove operator independence without collecting excessive identity data.
- How to handle malicious or compromised relay software and attestation, if any.
- Which transports can be safely supported under restrictive networks.

## Prototype acceptance criteria

A prototype is not acceptable merely because a client can open a socket to a workload.

It must demonstrate:
- The workload cannot observe the client's direct network address by default.
- The client cannot connect directly to the host when DHON-required mode is enabled.
- No single relay receives both endpoint network identities and the service identity from protocol fields.
- The service connector uses outbound-only connectivity for the supported deployment topology.
- Credentials and rendezvous tokens are short-lived, scoped, replay-resistant, and revocable.
- Logs and telemetry do not create a stable user-to-service-to-relay graph.
- DNS, IPv4, IPv6, and direct-route leak tests pass on Windows and Linux.
- Malicious-relay and collusion tests match the explicitly documented threat model.
- Independent protocol and cryptographic review is completed before production deployment.

## Relationship to the current P2P code

The current libp2p Noise transport and Circuit Relay behaviours may remain useful for ordinary P2P connectivity or as transport building blocks after review. They do not implement this design. Existing Kademlia provider records, stable PeerIds, direct dialing, and address advertisement must not be reused as DHON discovery or routing semantics without privacy redesign.

See [Network Privacy Audit](network-privacy-audit.md) for the current-code findings, [DHON Architecture](decentralhost-onion-network-architecture.md) for the overall system direction, and [DHON Service Discovery and Rendezvous ADR](dhon-service-discovery-rendezvous-adr.md) for the discovery/rendezvous information model.
