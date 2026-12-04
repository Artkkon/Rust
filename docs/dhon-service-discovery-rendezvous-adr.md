# DHON Service Discovery and Rendezvous Design — ADR 0002

Status: proposed design for review. This document does not define a wire protocol and does not authorize production implementation.

## 1. Decision context

DHON's first milestone is private access to a DecentralHost-hosted workload without requiring public inbound connectivity to the host. The existing libp2p/Kademlia provider model must not be reused unchanged: publishing a stable workload rendezvous key as a provider record creates a link between a service tag and a stable PeerId, and lookup activity may expose additional metadata.

This ADR defines the information model and responsibilities for service discovery and rendezvous while leaving cryptographic construction, directory transport, and wire encoding open for independent review.

## 2. Goals and non-goals

Goals:

- A tenant can discover and access an authorized private service.
- A public directory or ordinary relay cannot enumerate a stable service-to-host-PeerId map.
- Service discovery is separated from account authentication, host identity, relay selection, and application traffic.
- Descriptors and rendezvous capabilities are short-lived, scoped, revocable, and replay-resistant.
- The Service Connector initiates outbound connectivity; the host need not expose a public inbound service port.
- Discovery and rendezvous failures never silently downgrade a DHON-required workload to direct access.
- Windows and Linux implementations have equivalent privacy and lifecycle requirements.

Non-goals:

- Public internet exit or arbitrary destination routing.
- Guaranteed unlinkability against a global observer or colluding operators.
- A claim that a decentralized directory is automatically private or Sybil-resistant.
- Selection of an onion packet format, handshake, cipher suite, or rendezvous cryptographic protocol.

## 3. Identity and identifier separation

The implementation must not reuse one identifier across these domains:

| Domain | Identifier purpose | Required property |
|---|---|---|
| Account | Billing and tenant administration | Never sent to relays or public discovery |
| Service | Tenant-facing service selection | Stable only inside the tenant's authorized control context |
| Workload instance | Deployment and health management | Not a public routing identifier |
| Host node | P2P identity and node admission | Not published as a service locator |
| Relay | Relay descriptor and qualification | Role-scoped; not an account or service identifier |
| Discovery epoch | Rotating lookup namespace | Time-bounded and unlinkable across epochs to the extent reviewed construction allows |
| Rendezvous capability | Join one authorized introduction | Unpredictable, short-lived, scoped, single-use where feasible |
| Circuit | Forwarding state | Ephemeral and isolated from account/service identifiers |

A service's stable tenant-facing name may exist in the tenant control plane, but it must not be copied into relay-visible fields, directory keys, metrics labels, or ordinary logs.

## 4. Proposed control/data separation

### 4.1 Authorization plane

1. The tenant authenticates to the DecentralHost control plane.
2. The control plane checks tenant-to-service authorization and privacy policy.
3. It issues a narrowly scoped, short-lived authorization artifact for discovery. The artifact must not be a reusable global account token.
4. The artifact is audience-bound and must not grant access to other services, workloads, or control-plane operations.
5. Revocation and expiry are checked at defined protocol boundaries; exact propagation guarantees remain an open decision.

The control plane may know the account and stable service identity for billing and authorization. It must not routinely receive circuit histories or application plaintext.

### 4.2 Service publication

1. The Service Connector authenticates as an enrolled host-side component.
2. It obtains authorization to publish an introduction for a specific service instance.
3. It creates fresh, short-lived introduction material using a reviewed protocol construction.
4. It publishes only a signed, expiring descriptor or opaque registration object through an approved discovery path.
5. The descriptor must not contain a stable host PeerId, public inbound address, tenant account ID, stable service name, or reusable join token.
6. Renewal rotates introduction material. Expired records are removed or become cryptographically unusable; deletion behavior must be tested rather than assumed.

The host identity remains an enrollment/control-plane concern. It is not the public service locator.

### 4.3 Client discovery

1. The client authenticates and receives service-scoped discovery authorization.
2. The client obtains fresh relay descriptors and the service's current opaque introduction information.
3. Discovery queries must avoid stable account and service identifiers.
4. The client verifies signatures, validity windows, policy version, and freshness before using descriptors.
5. The client selects a path subject to operator, network/ASN, and capacity diversity constraints.
6. The client builds its circuit and proceeds to rendezvous using the protocol's opaque capability.
7. The service identity is disclosed only to the client and the intended service endpoint to the extent required for end-to-end authentication.

The exact privacy mechanism for lookups (for example, blinded capabilities, private information retrieval, or another reviewed construction) is intentionally undecided. Plain hashing of a low-entropy service name is not an acceptable privacy mechanism.

## 5. Rendezvous responsibilities

Rendezvous is a short-lived introduction function, not an application proxy and not an authority that grants tenant access.

Required properties:

- Accept only authenticated, scoped introduction registrations.
- Match the client-side and service-side circuit legs using opaque, unpredictable, short-lived material.
- Enforce expiry, replay prevention, one-time use or a tightly bounded reuse policy, and resource quotas.
- Avoid receiving tenant account identity or stable service names.
- Avoid storing a durable record that joins client identity, service identity, host identity, and both circuit legs.
- Keep application payload end-to-end encrypted between the client and service.
- Expose only the minimum circuit-local state required to coordinate the introduction.
- Support revocation/teardown and bounded cleanup of stale state.
- Apply abuse controls that do not become routine per-user browsing histories.

Rendezvous may observe timing and volume for the two legs. This design does not claim that such observations cannot be correlated.

## 6. Directory and discovery deployment options

No single option is selected by this ADR. The implementation proposal must compare at least:

1. **Replicated signed descriptor directories** — operationally straightforward, but query source and timing may be visible to directory operators.
2. **Blinded capability lookup** — may reduce direct service-name exposure, but requires careful analysis of token entropy, issuance, replay, and query linkability.
3. **Private information retrieval or equivalent privacy-preserving lookup** — may reduce what an individual directory learns, but adds complexity, availability costs, and implementation risk.
4. **Hybrid discovery** — signed public relay descriptors plus a separate privacy-preserving service-introduction lookup.

All options must address malicious directory responses, stale data, equivocation, censorship, availability, Sybil attacks, key rotation, and independent operator control. Replication alone does not provide privacy or correctness.

A directory must not be able to silently substitute a direct host endpoint for a DHON descriptor.

## 7. Metadata exposure requirements

| Component | Minimum necessary visibility | Explicitly avoid |
|---|---|---|
| Control plane | Account, authorization decision, service policy | Circuit path, routine access history, plaintext |
| Directory | Signed rotating descriptors, bounded query metadata | Stable account/service/host graph |
| Client guard | Client network address and next hop | Final service identity in relay-visible fields |
| Middle relay | Adjacent hops and circuit-local forwarding state | Both endpoint identities and service identity |
| Rendezvous | Opaque join handles and short-lived leg state | Account identity, stable service name, plaintext |
| Service-side relay | Connector-side network address and next hop | Client source address and tenant account |
| Service Connector | Local workload mapping and authorized stream | Client direct address, unrelated tenant data |
| Workload | Application data and application auth context | Relay keys, host identity key, other service credentials |
| Telemetry | Aggregated health/capacity/error metrics | Account, service, peer, IP, circuit, or capability labels |

The metadata-flow matrix remains the authoritative cross-lifecycle inventory and must be updated when concrete schemas are proposed.

## 8. Failure and downgrade behavior

- If authorization is missing, expired, revoked, or invalid: fail closed.
- If discovery data is stale, unsigned, inconsistent, or cannot be validated: fail closed or retry an independent discovery path.
- If rendezvous fails: report DHON unavailable; do not dial the host directly.
- If a required relay role is unavailable: do not substitute an unqualified role without an explicit policy permitting it.
- If a tenant selected standard/non-DHON connectivity, that is a separate explicit mode and must be visible to the tenant.
- Error messages and telemetry must not disclose stable service names or account identifiers to relays.

## 9. Abuse resistance and operational controls

- Rate-limit authorization issuance, descriptor publication, lookup, rendezvous allocation, and circuit creation independently.
- Use bounded descriptor sizes, TTLs, per-operator quotas, and memory limits.
- Prevent capability enumeration with high-entropy reviewed tokens; do not rely on obscurity of service names.
- Separate relay qualification from host reputation and from workload authorization.
- Require explicit operator consent for relay roles; internal relay certification does not grant gateway/exit authority.
- Make revocation statements signed, scoped, and time-bounded.
- Define abuse evidence collection and retention before enabling public relay participation.
- Do not use payload inspection as the default abuse-control mechanism.

## 10. Required tests before prototype acceptance

1. No public directory response contains a stable service-to-PeerId mapping.
2. Discovery query and response schemas contain no tenant account ID or stable service name.
3. Cross-epoch analysis checks whether rotating descriptors are linkable.
4. Expired and replayed introduction capabilities are rejected.
5. Unauthorized tenants cannot register, discover, or join another tenant's service.
6. Directory equivocation, stale records, malicious descriptors, and unavailable replicas are tested.
7. Rendezvous state is bounded and cleaned up after success, timeout, cancellation, and restart.
8. No routine log, metric, trace, crash dump, or support bundle joins account, service, host, relay, and circuit identifiers.
9. DHON-required mode has no direct route on discovery, circuit, or rendezvous failure.
10. Windows and Linux tests cover process restart, clock skew, network changes, DNS, IPv4, IPv6, UDP, proxy settings, and connector shutdown.
11. Colluding-directory, colluding-relay, and timing-correlation limits are documented.
12. Independent protocol and cryptographic review is completed before production deployment.

## 11. Open decisions

- Which privacy-preserving lookup construction is suitable and independently reviewable?
- Is rendezvous a replicated service, a relay role, or a protocol distributed across relays?
- What quorum or transparency mechanism detects directory equivocation?
- How are descriptor signing keys separated from host node identity keys?
- What are the exact expiry, rotation, revocation, and clock-skew bounds?
- How are service availability and health reported without exposing service access patterns?
- How can relay/operator diversity be enforced without collecting unnecessary personal identity data?
- What is the minimum abuse telemetry and retention schedule?

## 12. Relationship to existing code

The current Kademlia provider flow in `src/p2p.rs` publishes a workload rendezvous key and discovers provider PeerIds. That mechanism is not DHON service discovery and must not be treated as a compliant implementation of this ADR.

This ADR does not change current networking behavior. Existing direct dialing, Identify address exchange, Kademlia records, and gateway HTTP behavior remain subject to the source-level audit and separate remediation work.

## 13. Non-claims

This document is a proposed information architecture only. It does not implement private discovery, rendezvous, onion routing, traffic-analysis resistance, censorship resistance, or production anonymity. It does not establish that any particular cryptographic construction is safe. Those claims require a complete protocol specification, implementation, adversarial testing, and independent review.
