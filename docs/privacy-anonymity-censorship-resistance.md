# Privacy, anonymity, and censorship-resistance architecture

Status: architectural requirements and threat-model baseline. This document does not claim that DecentralHost currently provides anonymity, censorship resistance, or protection against a state-level/global network observer.

## Product commitment

DecentralHost must protect tenants, host operators, and platform participants not only from one another, but also from unrelated network observers, infrastructure providers, abusive intermediaries, censorship systems, and targeted data collection.

Privacy is a system property. Encryption alone is insufficient: IP addresses, peer identifiers, timing, traffic volume, DNS lookups, payment events, account metadata, public service endpoints, and operational logs can reveal relationships even when payloads are encrypted.

The platform must make precise, threat-modelled claims. It must not advertise a user as anonymous merely because a connection uses TLS, encrypted storage, a VPN, or a relay.

## Protected parties and adversaries

The design considers:
- tenant privacy from the host operator and other tenants;
- host-operator privacy from tenants, peers, and public observers;
- tenant and host privacy from platform operators and infrastructure providers;
- resistance to network censorship, blocking, and traffic analysis;
- protection against account compromise, malicious gateways, malicious peers, and compromised software supply chains.

Adversaries may observe one network link, operate infrastructure or peers, correlate multiple services, compel or obtain retained records, block known endpoints, or control a subset of relays. A global passive observer capable of observing both ends of a communication may still correlate timing and volume. No architecture can promise perfect anonymity against every such adversary.

## Security and privacy properties

These properties must be designed and tested independently:

1. Content confidentiality: application data and control messages are encrypted in transit and at rest with authenticated encryption and sound key management.
2. Metadata minimization: collect the least identity, address, timing, and usage data required for routing, billing, abuse response, and operations; define retention periods and access controls.
3. Relationship unlinkability: avoid stable identifiers that let unrelated services or observers trivially correlate a tenant, host, workload, and payment.
4. Network anonymity: where enabled, conceal the source network address from the destination and reduce direct peer-to-peer address disclosure.
5. Censorship resistance: provide multiple discovery, transport, relay, and gateway paths so blocking one endpoint or protocol does not disable the entire network.
6. Endpoint security: protect devices and workloads from compromise. Network anonymity does not protect a compromised endpoint or a user who identifies themselves inside an application.

## Architecture requirements

### Identity and account separation

- Separate account identity, node identity, workload identity, and public service identity. Do not reuse one stable identifier across all contexts.
- Use purpose-specific keys and scoped, revocable credentials. Avoid exposing account identifiers in P2P handshakes or public workload metadata.
- Design optional low-disclosure or pseudonymous account modes, but do not promise that they remove all identifying information. Abuse controls and legal obligations must be evaluated separately.
- Never put secrets, private keys, raw authentication tokens, or unnecessary personal data in logs, manifests, telemetry, or crash reports.

### Encrypted communication and key management

- Use authenticated, forward-secret transport encryption for control and peer channels; authenticate protocol peers without assuming that authentication makes them trustworthy.
- Encrypt tenant data before it reaches a host whenever the product's functionality permits. Keep tenant-controlled keys separate from host-managed infrastructure keys.
- Use envelope encryption, key rotation, revocation, and explicit recovery semantics. Do not store plaintext tenant keys on host nodes.
- Define what a host can observe for each workload type. Some workloads necessarily process plaintext in memory; ordinary encryption at rest does not protect data from a compromised host while it is executing.
- Confidential execution requires verified hardware-backed attestation and a separately reviewed key-release protocol. TEE is not a substitute for endpoint or application security.

### Network privacy and censorship resistance

- Do not expose direct host IP addresses to tenants or other peers by default. Review the current libp2p transport and address advertisement behavior before making privacy claims.
- Introduce privacy-preserving relay paths as an optional transport mode. Evaluate multi-hop routing and onion-style circuits, including the trust and collusion assumptions of each hop.
- Distinguish relay privacy from end-to-end anonymity: a relay may hide a peer's IP from the other peer while still observing metadata or both endpoints.
- Support pluggable transports and multiple bootstrap/discovery mechanisms. Evaluate censorship-resistant transports (for example obfuscation or web-compatible transports) against realistic blocking, fingerprinting, and operational constraints.
- Avoid a single mandatory bootstrap server, DNS provider, rendezvous point, certificate authority, or gateway. Provide fallback mechanisms and authenticated update channels.
- Use gateways/reverse proxies to shield host addresses for public services where feasible. Document that public DNS, domain registration, application behavior, and traffic patterns may still identify operators or tenants.
- Protect against DNS leaks, DNS rebinding, IP leaks, IPv6 bypasses, WebRTC leaks where relevant, and accidental direct connections that bypass privacy routing.
- Do not silently downgrade a workload from a requested privacy mode to direct networking. Make fallback explicit and visible.

### Traffic analysis and metadata

- Minimize stable peer identifiers and rotate or scope identifiers where protocol design allows.
- Avoid logging full IP addresses by default. Where temporary IP processing is operationally necessary, restrict access, document purpose, and apply short retention.
- Define separate retention schedules for security events, billing records, application logs, network diagnostics, and crash reports.
- Consider batching, padding, and timing obfuscation only where the performance and bandwidth costs are acceptable; document that these reduce some signals but do not defeat a global observer.
- Do not claim that decentralized storage or routing automatically prevents metadata collection.

### Workload and host isolation

- Keep the host control plane, tenant workloads, and management interfaces on separate trust boundaries.
- Enforce egress, ingress, resource quotas, and access to host/private networks outside the guest runtime.
- Treat host operators as potentially curious. Minimize what they can inspect, while acknowledging that conventional workloads may expose plaintext during execution.
- Keep the node's local IPC authenticated and permission-restricted. A desktop UI must not expose privileged node controls to arbitrary local processes.
- Preserve the tenant's privacy requirement through scheduling and execution. A privacy preference must not be silently weakened to obtain cheaper or more available capacity.

### Abuse response and balanced policy

- Balanced abuse prevention remains in force: baseline safeguards for all workloads, with additional capabilities after proportionate review.
- Do not equate anonymity with maliciousness or require public disclosure of identity by default without a clear, proportionate reason.
- Use rate limits, resource quotas, destination controls, abuse reporting, evidence minimization, and transparent appeal processes.
- Any account verification or abuse investigation data must be access-controlled, purpose-limited, and retained only as long as justified.
- Design controls to limit malicious use without creating a central database of every user's browsing, workload, peer, and network relationships.

## User-facing privacy modes

Privacy settings should describe concrete guarantees and limitations, not vague labels such as "very private".

- Standard: encrypted transport and storage where supported; ordinary routing may expose network addresses to relevant peers or infrastructure.
- Preferred: choose privacy-capable relays/gateways and hosts where available; do not silently fall back to a less private path. Explain the fallback and ask for explicit permission when it changes the stated protection.
- Confidential: require verified hardware-backed execution and an approved key-release path. This mode does not automatically provide network anonymity; network privacy is a separate selectable property.

The long-term product should expose network privacy separately from execution confidentiality, because hiding a user's IP and protecting data from a host are different protections.

## Current implementation gaps

The current project must not be described as anonymous or censorship-resistant:
- The existing P2P/libp2p node currently uses ordinary peer connectivity and advertised network addresses; no reviewed onion-routing or privacy-relay design is implemented.
- No complete metadata inventory, retention policy, or privacy-preserving telemetry pipeline exists yet.
- No end-to-end tenant key management or approved confidential-compute key-release protocol is complete.
- Existing privacy profiles primarily govern host/TEE placement behavior; they do not currently guarantee network anonymity.
- The current workload manifest describes network intent, but does not enforce routing, egress filtering, or IP concealment.

## Delivery sequence

1. Produce a data-flow and metadata inventory for registration, discovery, P2P, workload deployment, gateways, billing, telemetry, support, and abuse handling.
2. Threat-model direct peer connections, address advertisement, bootstrap/discovery, DNS, gateways, and the platform control plane. Record what each party can observe.
3. Define identity separation, scoped credentials, key lifecycle, and minimum metadata retention.
4. Design and prototype relay-based address concealment without claiming resistance to traffic correlation.
5. Evaluate multi-hop/onion routing and pluggable transports with independent security review and realistic censorship tests.
6. Implement privacy-aware public service gateways and leak tests across Windows and Linux.
7. Add user-visible network privacy controls separate from execution confidentiality, with explicit downgrade/fallback behavior.
8. Commission independent cryptographic, protocol, and operational security reviews before making strong anonymity claims.

## Non-goals and honest limitations

- No claim of perfect or universal anonymity.
- No claim that Tor-like routing, relays, VPNs, TLS, or TEE alone defeat a global observer or a compromised endpoint.
- No silent privacy downgrade.
- No collection of additional identity or traffic metadata merely because it may be useful later.
- No production claim until implementation, leak tests, adversarial tests, and independent review support it.


## Independent DecentralHost Onion Network

The proposed long-term routing direction is an independent DecentralHost network, **DHON**. DHON may adopt established onion-routing principles, but it must not depend on, join, route through, or interoperate with the public Tor network. Its relay roles, discovery, certification, rendezvous, and transport adapters are DecentralHost components.

DHON's first milestone is private connectivity to DecentralHost-hosted services without requiring public inbound host ports. Public-internet egress gateways are deferred to a separate security, abuse, legal, and operational review. Relay participation is opt-in and requires explicit host-operator consent; certification is earned through separate host-reputation and technical-qualification checks. The full proposed architecture, threat model, certification requirements, and phased delivery plan are defined in [DecentralHost Onion Network architecture](decentralhost-onion-network-architecture.md).

DHON is not implemented by this document. No anonymity or censorship-resistance claim may be made until the protocol is independently reviewed and Windows/Linux leak, downgrade, adversarial, and operational tests pass.
