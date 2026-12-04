# DHON Metadata Flow Matrix — Initial Privacy Inventory

Status: architecture and audit worksheet. This describes intended data minimization targets and known risks; it is not evidence that current product code enforces them.

Date: 2026-12-04

## 1. Purpose

DHON must be assessed across control plane, data plane, host, relay, billing, telemetry, and support workflows. Encrypting application payloads does not remove metadata exposure.

This matrix drives protocol/data-model design, threat modelling, log and telemetry policy, retention controls, Windows/Linux leak tests, and review of existing libp2p behavior.

## 2. Actors

- C: tenant client
- H: workload host / service connector
- G: client-side guard
- M: middle relay
- R: rendezvous service
- S: service-side relay/guard
- D: directory/discovery
- CP: DecentralHost control plane / account service
- B: billing/rewards
- T: telemetry/monitoring
- SUP: support and incident response
- NET: ISP, access network, hosting provider, or other network observer

## 3. Lifecycle matrix

| Flow / event | Data potentially generated | Components with visibility | Main privacy risk | DHON target / required control |
|---|---|---|---|---|
| Account registration | Account identifier, email/verification data, payment reference, signup IP, timestamp, device/session metadata | CP; payment provider conditionally; NET | Account linked to network origin and later service use | Separate account identity from data-plane circuit IDs; minimize signup IP retention; document fraud/security exceptions |
| Node enrollment | Host identity, public keys, software version, capabilities, public addresses, enrollment IP, timestamp | CP, H, NET, D conditionally | Stable node identity/address becomes cross-service tracking handle | Separate admin identity from relay transport identities; role-scoped expiring descriptors; no public host-to-workload map |
| Bootstrap | Bootstrap endpoint, source IP, timing, protocol fingerprint, network version | C, bootstrap endpoint, NET | Bootstrap correlates user IP with network participation | Multiple independent bootstrap paths; no account authentication or service-name query at bootstrap |
| Relay discovery | Relay descriptors, public keys, addresses, roles, capacity, ASN/provider metadata, query timing | C, D, NET | Directory sees query patterns; descriptors enable stable relay tracking | Signed expiring descriptors; minimize query data; cache snapshots; no account/service identifiers |
| Service discovery | Service handle, tenant authorization proof, requested capability, query timestamp | C, CP/D depending design, R conditionally | Stable service handle links tenant to workload | Rotating opaque introduction values; scoped authorization; no stable service-to-PeerId DHT record |
| Circuit construction | Selected relay keys/IDs, hop sequence, ephemeral keys, circuit ID, transcript, timestamps | C; each relay sees adjacent peers; control services conditionally | Circuit graph and stable IDs enable correlation | Per-circuit ephemeral handles; role-scoped keys; no full-path telemetry; short-lived state |
| Client-to-guard connection | Client IP, source port, guard address, connection time, transport fingerprint, bytes | G and NET directly; C | Guard/ISP know client uses DHON; timing/volume may correlate | Guard necessarily sees client address; it must not learn final service identity from protocol fields; minimize retention |
| Guard-to-middle forwarding | Previous/next hop, circuit state, packet timing/size/volume | G, M, adjacent NET operators | Colluding relays or observers correlate traffic | Operator/network diversity; packet-size policy; circuit-local opaque IDs; no stable endpoint identifiers |
| Middle relay forwarding | Adjacent relay addresses, circuit handle, timing, size, volume | M and adjacent NET | Relay can correlate flows it sees; malicious relay can tag/drop/delay | Per-hop integrity, replay defense, constrained metadata; no global-observer resistance claim |
| Rendezvous join | Two opaque handles, expiry, timing, circuit-leg metadata | R; adjacent relays conditionally | R links client-side and service-side circuits | Short-lived single-use handles; no account/service names; split knowledge where possible; minimal state |
| Service connector session | Connector address, relay endpoint, service authorization, local workload mapping, timing | H, S, R conditionally | Host infers client via forwarded headers/shared metadata | Outbound-only connector; do not forward client IP; strip untrusted forwarding headers; local allowlist; separate credentials |
| Workload deployment | Workload ID, artifact digest, resource profile, host mapping, start time, network policy | CP and H; workload sees own environment | Stable workload-to-host association reveals service ownership | Tenant-scoped IDs; hide host identity from workload; separate deployment records from relay history |
| Application session | App identity, cookies/tokens, payload, request timing/sizes | C and workload; relays should see ciphertext | App identifiers and traffic patterns re-identify users | End-to-end secure channel; scoped short-lived tokens; no relay plaintext; avoid account IDs in URLs/metadata |
| Direct fallback / failure | Failure reason, attempted direct address, DNS query, fallback timestamp | C, H, resolver, NET, possibly CP | Silent fallback defeats privacy mode | DHON-required fails closed; visible failure; test DNS, IPv4/IPv6, UDP and proxy bypasses |
| Billing / relay rewards | Account/tenant, usage units, relay contribution, invoice ID, time window | B and CP; relay operator conditionally | Billing joins account to relay/service activity | Aggregate coarse usage windows; separate payment identity from circuit IDs; no per-packet/per-request records |
| Abuse prevention | Rate-limit events, resource use, destination/service category, complaint, evidence | CP/H; relay operator for own link; SUP conditionally | Abuse controls become browsing/circuit history | Purpose-limited schema; minimum evidence; scoped access; retention schedule; no routine payload inspection |
| Telemetry / metrics | Uptime, latency, throughput, errors, relay role, region/ASN, software version | T and operators; NET conditionally | High-cardinality labels create user/path graph | Aggregate metrics; no account, client IP, service, circuit, or raw peer ID metric labels |
| Logs | Peer IDs, IPs, multiaddresses, service tags, timestamps, request IDs | H/G/M/R/D/CP depending component | Logs reconstruct who accessed what and when | Structured redaction; short-lived diagnostic IDs; access control; bounded retention |
| Crash dumps / diagnostics | Memory, keys, credentials, payload fragments, connection state | Host OS; SUP if uploaded | Secrets and circuit state leak after crash | Minimize dumps; scrub before upload; never auto-upload; secure local handling |
| Support ticket | Account, issue details, timestamps, screenshots, logs, service identifiers | SUP and ticket provider | Human workflow links account and workload | User-consented scoped diagnostics; redact identifiers; auditable access |
| Relay certification | Operator account, uptime, bandwidth, test results, abuse findings, ASN/provider diversity | CP/certification staff; operator sees own results | Certification data becomes identity/location registry | Separate Host Reputation from Relay Qualification; disclose only necessary certification claims |
| Revocation / incident response | Key ID, role, reason, timestamps, evidence | CP, D, relay operators, SUP | Revocation logs expose relationships | Minimal signed revocation statements; separate key status from account identity; time-bound evidence access |

## 4. Observer-to-data matrix

| Observer | Likely visibility | What must not be promised |
|---|---|---|
| Client-side guard | Client source IP, immediate next hop, timing/volume | Cannot promise guard cannot infer usage patterns or collude |
| Middle relay | Adjacent hop addresses, circuit-local state, timing/volume | Cannot promise resistance to colluding observers |
| Service-side relay | Service connector source address, next hop, timing/volume | Cannot hide service-side workload region/provider from all observers |
| Rendezvous | Opaque join handles and timing; potentially both circuit legs if poorly designed | Cannot promise unlinkability before protocol review |
| Directory | Relay descriptors, query timing and possibly query source | Cannot promise private discovery without a defined lookup mechanism |
| Host operator | Workload identity, local resource use, connector process, own network links | Cannot hide workload existence from the host running it |
| Control-plane operator | Account, billing, authorization and admin events | Cannot promise zero account metadata; must avoid joining it to circuit histories |
| ISP / hosting provider | IP endpoints, timing, volume, protocol fingerprints on its links | Cannot promise resistance to broad traffic analysis |
| State-level/global observer | Potentially many links and timing/volume | No global passive observer guarantee in the low-latency design |

## 5. Current implementation audit mapping

The existing source audit has identified these current-code metadata surfaces; they are not DHON features:
- P2P listen and remote multiaddresses are logged.
- Stable PeerId is logged at startup and in peer events.
- Identify-discovered addresses feed Kademlia routing state.
- Kademlia provider publication associates workload rendezvous keys with provider PeerIds.
- Gateway paths include direct dialing/fallback.
- Node identity key is written as raw bytes in the reviewed code path.
- The gateway dashboard listener binds to 0.0.0.0:8080 over HTTP in the reviewed path.

Revalidate these findings against the exact branch and all call sites before remediation. The existing public DHT provider model must not be reused for DHON service discovery as-is.

Related document: [Network Privacy Audit](network-privacy-audit.md).

## 6. Required data inventory for implementation

Every DHON data field must record:
- field name and schema version;
- purpose and legal/operational basis;
- producer and every recipient;
- stable/linkable/high-cardinality classification;
- account, service, node, IP, PeerId, circuit, or payment linkage;
- storage location and encryption-at-rest treatment;
- retention duration and deletion trigger;
- access roles and audit trail;
- user-visible disclosure and consent behavior;
- tests proving it is not emitted to unintended logs, metrics, traces, crash dumps, or support bundles.

No telemetry field should be accepted merely because it is convenient for debugging.

## 7. Mandatory privacy acceptance tests

1. Account IDs, service IDs, node admin IDs, relay IDs, and circuit IDs cannot be joined by one routine telemetry query.
2. Raw IPs, stable PeerIds, service handles, credentials, and circuit IDs are absent from ordinary logs unless a documented security event requires narrowly scoped capture.
3. No account, client IP, service, peer, or circuit identifiers appear as metric labels.
4. Directory queries contain no tenant account IDs or stable service IDs; service-to-host PeerId mappings are not publicly enumerable.
5. Rendezvous uses no long-lived join token and creates no routine record joining both sides to account identity.
6. A DHON-required service cannot open a direct connection after circuit failure.
7. Windows/Linux leak tests cover DNS, IPv4, IPv6, UDP, proxy settings, resolver behavior, process restart, and network transition.
8. Support bundles are scrubbed and require explicit user action before upload.
9. Automated tests verify expiry/deletion for descriptors, circuit state, authorization tokens, and diagnostics.
10. Protocol review documents what colluding relays and network observers can correlate.

## 8. Open questions

- Can service discovery use private information retrieval, blinded tokens, or replicated capability directories without introducing larger trust/availability problems?
- Should billing use coarse aggregated resource windows rather than per-circuit usage?
- Which abuse events justify retaining source IPs, for how long, and under what proportionality review?
- How can relay diversity be measured without over-collecting operator identity data?
- What minimum telemetry is necessary for reliable Windows/Linux operations?
- Is a separate high-latency/mix mode required where traffic-analysis resistance outweighs interactive latency?

## 9. Non-claims

This is a design target and audit plan. It does not prove current code enforces these controls, that DHON is implemented, or that participants cannot infer metadata through timing, volume, endpoint observation, collusion, or endpoint compromise.
