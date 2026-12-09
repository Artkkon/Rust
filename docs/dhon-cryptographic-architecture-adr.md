# DHON Cryptographic Architecture Decision Record (ADR)

Status: preliminary research baseline, not a wire-protocol specification. No DHON cryptographic implementation is authorized by this document. Independent cryptographic and protocol review is required before implementation or production use.

Date: 2026-12-04

## 1. Decision summary

DHON must not invent cryptographic primitives, compose ad-hoc encryption layers, or treat the existing libp2p Noise transport as onion routing.

Separate four cryptographic jobs:

1. Adjacent-hop channel security between directly connected participants.
2. Onion packet protection that hides downstream routing instructions and protects each forwarding step.
3. End-to-end authentication and encryption between the tenant client and intended workload.
4. Signed control-plane descriptors and scoped authorization.

These layers are not interchangeable. Noise between adjacent relays does not conceal route information from those relays. Onion packet encryption does not authenticate a tenant to a workload. Application TLS does not hide endpoint metadata from network observers.

## 2. Threat model

The protocol review must consider malicious individual relays, colluding relays, malicious directory services, replay, tagging/modification, reordering, duplication, truncation, cross-circuit injection, Sybil identities, operator/ASN/provider concentration, passive observers, timing and volume correlation, active probing, censorship, endpoint compromise, stolen keys, crash dumps, and excessive logs.

The initial low-latency service-access design must explicitly state that multi-hop encryption does not by itself defeat a global passive observer or an adversary able to correlate both ends by timing and traffic volume. A mixnet-style design can add batching, reordering, and delays, but increases latency and operational complexity. Whether DHON needs a separate high-latency mode remains open.

## 3. Candidate constructions and findings

### 3.1 Noise Protocol Framework — adjacent-hop channel candidate

Noise is a framework for Diffie–Hellman handshakes and authenticated encrypted transport. Its handshake patterns, transcript hash, key schedule, and AEAD transport are preferable to a custom handshake.

Preliminary position:
- Evaluate Noise for authenticated channels between adjacent DHON participants and between a client/connector and its first hop.
- Select no handshake pattern until identity hiding, pre-known keys, mutual authentication, forward secrecy, and reconnect behavior are specified.
- Evaluate maintained implementations for both Windows and Linux; pin exact protocol names and cipher suite.
- Bind role, protocol version, network identifier, circuit identifier, and intended peer role into authenticated context/prologue where appropriate.
- Separate node administration, relay transport, directory signing, and workload authentication keys.
- Do not reuse the existing libp2p node identity as a DHON global identity without a separate privacy and key-management decision.

Noise does not itself provide multi-hop onion routing, relay selection, directory privacy, traffic-analysis resistance, or service authorization.

Reference: [Noise Protocol Framework specification](https://noiseprotocol.org/noise.html). It describes DH-based handshakes, transcript hashing, key derivation, AEAD transport, and handshake patterns, and documents operational requirements such as nonce uniqueness and protocol-name separation.

### 3.2 Sphinx — onion packet candidate requiring careful review

Sphinx is a compact packet format designed for onion routing and mix-network settings. Its packet construction uses layered routing headers and encrypted payloads, with per-hop processing and padding.

This is not a blanket endorsement:
- A 2024 PoPETs paper, “Provable Security for the Onion Routing and Mix Network Packet Format Sphinx,” reports that the previously used DDH assumption was insufficient for the earlier proof strategy and presents an adapted construction with a proof under a stronger GDH assumption.
- The paper also describes a sender-privacy attack against the earlier form in its adversary model. DHON must study the exact adapted construction and assumptions, not copy a simplified description or older implementation.
- Sphinx is commonly discussed in mix-network contexts. DHON's first milestone is low-latency interactive private service access. Fit, packet size, reply semantics, replay model, congestion behavior, and bidirectional stream suitability need explicit evaluation.
- Fixed-size packets and padding reduce some size-based leakage but do not alone hide timing, burst patterns, circuit lifetime, or volume.
- Any selected implementation needs a documented version, specification, license, security analysis, test vectors, and maintenance status.

Preliminary position: retain Sphinx as a candidate for formal comparison; do not adopt it yet. Compare the 2024 adapted construction with other reviewed onion constructions against DHON's service model and latency requirements.

References:
- [PoPETs 2024 paper landing page](https://petsymposium.org/popets/2024/popets-2024-0140.php)
- [PoPETs 2024 paper PDF](https://www.petsymposium.org/popets/2024/popets-2024-0140.pdf)
- [Katzenpost Sphinx specification](https://katzenpost.network/docs/specs/pdf/sphinx.pdf)

### 3.3 HPKE — control-plane envelope candidate, not onion routing

RFC 9180 defines Hybrid Public Key Encryption, combining a KEM, KDF, and AEAD for public-key encryption of messages.

Preliminary position:
- Evaluate HPKE for selected one-recipient control-plane envelopes, descriptor confidentiality, or key delivery where its security model fits.
- Do not use HPKE as a substitute for interactive mutual authentication, a complete circuit protocol, or layered routing.
- Specify authenticated versus base mode deliberately; bind context and protocol version; handle recipient key rotation and replay at the application layer.

Reference: [RFC 9180 — Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html).

### 3.4 AEAD, KDF, signatures, and randomness

Use primitives only through maintained, reviewed cryptographic libraries and standards-backed suites. The protocol review must select concrete algorithms and parameter sets rather than leaving ambiguous agility at runtime.

Requirements:
- AEAD for authenticated encryption; enforce nonce uniqueness and key/nonce lifecycle.
- Domain-separated KDF outputs for distinct purposes, roles, directions, hops, and epochs.
- Modern, reviewed key agreement and signature algorithms supported by selected standards/libraries.
- Cryptographically secure randomness from OS sources.
- Canonical encodings, strict length limits, constant-time handling where required, and safe invalid-input behavior.
- Explicit algorithm identifiers, version negotiation, downgrade prevention, and a deprecation plan.
- No custom hash, cipher, KEM, signature scheme, key schedule, or ad-hoc composition.

No exact cipher suite is selected in this ADR. The eventual suite must be justified against current standards, platform/library support, and independent review.

## 4. Layering and trust boundaries

### Layer A — adjacent-hop transport

Protects bytes on one network link and authenticates the adjacent peer according to role policy. The peer necessarily learns its direct network neighbor's address and traffic timing/volume. Candidate: a reviewed Noise protocol instance, or another reviewed authenticated transport if implementation constraints justify it.

### Layer B — onion packet / circuit layer

Protects downstream route instructions and per-hop packet content. Each relay learns only what is needed for its forwarding step. This layer needs its own packet format, replay policy, packet-size strategy, circuit lifecycle, and security proof/review. Candidate: Sphinx or another reviewed construction after formal comparison.

### Layer C — client-to-service application channel

Authenticates the tenant client and intended service independently of relay membership. Relays and rendezvous must not terminate this layer. The service connector authorizes the workload and forwards only to a configured local endpoint. The workload must not receive relay private keys or platform control-plane credentials.

### Layer D — control-plane signatures and authorization

Signed, expiring descriptors and scoped authorization tokens protect control-plane integrity. Signatures do not hide metadata; encryption does not prove a descriptor is fresh or authorized. Expiry, revocation, audience binding, anti-replay, and key rotation must be specified.

## 5. Identity and key separation

Separate key purposes:
- Host/node administrative identity.
- Relay transport identity, role-specific and potentially epoch-rotated.
- Directory signing identity.
- Service connector identity.
- Tenant/workload application identity.
- Ephemeral per-handshake and per-circuit secrets.

A stable public key can become a tracking identifier even when payloads are encrypted. Specify which keys are visible to which actors, rotation periods, revocation, and how relay certification can be verified without exposing tenant service histories.

Platform key storage must be reviewed separately:
- Windows: evaluate DPAPI/CNG or an appropriate OS-backed secret store, including service-account and backup semantics.
- Linux: evaluate OS keyring/secret service where available, with a permission-restricted fallback and explicit threat limitations.
- Never log private keys, raw key material, reusable credentials, or decrypted protocol state.
- Backup/export must be explicit, protected, and recoverable without silently weakening access controls.

## 6. Open protocol decisions

1. Onion construction: adapted Sphinx versus alternatives; security model, implementation maturity, license, and bidirectional stream suitability.
2. Circuit topology: number of hops; separate client-side and service-side paths; rendezvous placement; operator/ASN diversity.
3. Low-latency versus mix mode: whether a distinct high-latency mode with batching, delays, and cover traffic is required.
4. Packet framing: fixed-size cells, padding schedule, fragmentation, maximum message size, and traffic-shaping budget.
5. Replay and tagging defense: packet identifiers, replay windows, integrity at each hop, circuit binding, and failure behavior.
6. Circuit lifecycle: construction, renewal, migration, teardown, key erasure, and failure recovery.
7. Handshake pattern: concrete Noise pattern and identity-hiding requirements for every peer relationship.
8. Service authentication: tenant authorization without revealing a stable account identifier to relays.
9. Directory/rendezvous: signed descriptor format, freshness, privacy-preserving lookup, replication, and malicious-directory handling.
10. Censorship resistance: transports, bootstrap diversity, active probing, fingerprinting, and downgrade semantics.
11. Billing coupling: relay rewards without durable circuit activity records.
12. Assurance: libraries, test vectors, fuzzing, formal analysis, external review, and vulnerability response.

## 7. Mandatory review gates before code

No production wire-protocol code until:
- A complete protocol specification defines every message, field, state transition, timeout, error, and version.
- Threat model includes malicious/colluding relays, active tagging, replay, and traffic correlation.
- Independent cryptographic review approves construction and composition.
- Cross-platform library and key-storage review covers Windows and Linux.
- Test vectors, parser fuzzing, malformed-message, replay, downgrade, and key-lifecycle tests exist.
- Leak tests cover DNS, IPv4, IPv6, UDP, direct-route fallback, and process-level bypasses.
- Privacy review validates the metadata-flow matrix in [DHON Metadata Flow Matrix](dhon-metadata-flow-matrix.md).
- DHON-required access fails closed; no silent downgrade.
- User-facing claims are limited to demonstrated and reviewed properties.

## 8. Explicit non-claims

This ADR does not claim DHON is implemented, that Sphinx or Noise is the final selected DHON protocol, that encryption hides timing/volume/packet sizes/IPs from all observers, that a multi-hop circuit defeats global observers or colluding relays, or that TEE/reputation/decentralization/obfuscation provides anonymity by itself.

## 9. Research references

- Trevor Perrin, [The Noise Protocol Framework](https://noiseprotocol.org/noise.html), Revision 34.
- RFC 9180, [Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html).
- Philip Scherer, Christiane Weis, Thorsten Strufe, [Provable Security for the Onion Routing and Mix Network Packet Format Sphinx](https://petsymposium.org/popets/2024/popets-2024-0140.php), Proceedings on Privacy Enhancing Technologies, 2024.
- [Katzenpost Sphinx specification](https://katzenpost.network/docs/specs/pdf/sphinx.pdf).

These are starting points for engineering review, not proof that a particular DHON design is secure.
