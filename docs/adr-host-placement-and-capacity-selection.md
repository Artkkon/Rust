# ADR: Host Placement and Capacity Selection

- Status: proposed
- Date: 2026-12-05

## Context

Host offers are now persisted and exchanged, but they describe commercial terms, not current free capacity. A price offer must never be treated as proof that a host has RAM, disk, GPU capacity, or authorization to accept a workload. Placement must combine independent inputs and be revalidated by the receiving host immediately before deployment.

## Decision

The placement policy is a deterministic, testable control-plane component with separate inputs:

1. Host offer: authenticated publisher-scoped prices, version and expiry.
2. Capacity snapshot: short-lived, self-reported free CPU/RAM/disk/GPU capacity. It is advisory and expires quickly; it is not hardware attestation.
3. Admission state: host admission decision and verified attestation state.
4. Tenant workload requirements: RAM, disk payload, VRAM, privacy profile, explicit fallback permission and optional maximum estimated cost.
5. Protocol policy: protocol fee configuration, kept separate from host pricing.

Initial selection rules:

- Reject missing/invalid peer identity, unadmitted hosts, expired offers, stale capacity, and insufficient resources.
- Standard: any otherwise eligible admitted host may qualify.
- Preferred: attested hosts rank ahead of non-attested hosts; a non-attested fallback is allowed only when the tenant explicitly permits it.
- Confidential: only attested hosts qualify; no silent downgrade.
- Rank eligible hosts by attestation preference first, then estimated total price, then stable PeerId ordering for deterministic tie-breaking.
- Enforce an optional tenant budget against the estimated price.
- The selected host must re-check real local capacity and admission at deployment time. Capacity advertisements are never reservations and can become stale immediately.
- Replica placement must additionally enforce distinct physical/administrative failure domains; the initial selector is for a single placement target and must not be used to assign a replica set.

## Security and correctness constraints

- Capacity messages are accepted only from the authenticated libp2p sender and are bounded, timestamped and short-lived.
- A peer cannot claim attestation merely by setting a field in a capacity message; attestation remains derived from the local admission/attestation state machine.
- Never route confidential workloads to a non-attested peer, even if it is cheaper or the only peer available.
- No placement decision is proof of payment, reservation, or deployment success.
- A deployment rejection must return to the scheduler for a new decision; the scheduler must not silently bypass privacy or budget constraints.
- Do not expose tenant identifiers or application names in public discovery metadata.

## Implementation staging

The first code increment introduces a pure placement evaluator and deterministic tests. Nodes now exchange authenticated, timestamped capacity snapshots over the existing Noise-authenticated libp2p request-response channel. Snapshots are validated, limited to 4096 connected publishers, retained only in memory, and pruned after 90 seconds. They remain advisory and do not reserve resources. The pure selector is not yet wired into the demo deployment path; the next increment must integrate it with peer admission and tenant scheduling, then add multi-node tests. Production scheduling also requires reservations/leases to prevent concurrent overcommit.

## Acceptance tests

- Cheapest eligible Standard host wins.
- Preferred ranks attested hosts first and only uses standard hosts with explicit tenant fallback.
- Confidential never selects a non-attested host.
- Expired offers and stale capacity are rejected.
- Insufficient RAM, disk, and VRAM are rejected.
- Budget ceilings are enforced.
- Stable tie-breaking yields deterministic results.
- Deployment-time capacity recheck rejects an overcommitted or stale candidate.
- Replica placement never co-locates replicas in the same declared failure domain.
