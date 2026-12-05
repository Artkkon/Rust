# ADR: Separate Host Offers from Protocol Economic Policy

Status: proposed; implementation is not yet authorized by this ADR alone.

Date: 2026-12-05

## Context

The current `EconomicPolicy` combines several values with different authorities and scopes:

- host-controlled resource prices (storage, bandwidth, RAM, VRAM, GPU time);
- protocol-level fee basis points;
- a protocol treasury address.

The current `BroadcastEconomicPolicy` request sends this combined object to peers. A receiving node verifies a configured root owner key and then writes the received object into its own local `policy_state`.

This conflates at least two distinct concepts:

1. A host's offer to tenants and other discovery participants.
2. Protocol-wide economic parameters governed by a designated protocol authority.

A peer must never overwrite its own host pricing configuration merely because another peer published an offer. Conversely, an individual host must not be able to change protocol-wide fee or treasury settings by signing a host offer.

## Decision direction

Separate the models and authorities before enabling multi-node economic policy propagation.

### Host offer

A host offer describes what one specific host is willing to provide and at what prices. It should contain only host-scoped fields, for example:

- host identity / authenticated PeerId binding;
- monotonically increasing offer version;
- resource price schedule;
- supported workload and execution capabilities;
- privacy / attestation capabilities;
- issue and expiry timestamps;
- optional availability and capacity hints, clearly marked as volatile.

The offer is published by its host and stored by recipients in a peer-indexed offer/discovery store. Receiving an offer must never mutate the recipient's own local host configuration.

The host's offer signing identity must be cryptographically bound to the authenticated libp2p PeerId. A free-form public-key string plus an asserted PeerId is not sufficient.

### Protocol economic policy

Protocol-wide parameters are a separate object, governed by an explicitly designated authority or governance mechanism. This object may contain:

- protocol fee basis points;
- treasury destination;
- protocol-wide fee rules and effective version;
- activation/effective time and policy expiry where applicable.

Only a signature from the configured protocol authority may update this state. Host resource prices are not part of this object.

### Trust and versioning

- Host-offer trust and protocol-governance trust are independent.
- Host offers are scoped to their authenticated publisher.
- Protocol policy is scoped to the protocol authority.
- Versions are monotonic within each publisher/authority scope; a version number from one host has no meaning for another host.
- Same-version/same-content retries may be idempotently acknowledged.
- Same-version/different-content updates must be rejected.
- Expired offers must not be treated as current capacity or pricing.
- A successful transport response means only that the receiving node accepted and stored the offer; it does not mean that the host has capacity or that a tenant deployment is authorized.

## Immediate safety requirement

The existing `BroadcastEconomicPolicy` path is a prototype and must not be treated as a production multi-host offer-distribution protocol. Before production multi-node use, replace it with distinct message types and state stores. Until then, do not rely on peer policy broadcasts as authoritative tenant pricing or protocol governance.

The existing local policy UI must also label local application separately from remote publication. A host changing its own rates must not be described as changing other hosts' rates.

## Migration plan

1. Introduce separate domain types for host offers and protocol policy.
2. Bind signed host offers to the authenticated PeerId and validate publisher ownership on receipt.
3. Store received offers in a peer-indexed, versioned store with explicit expiry.
4. Keep protocol policy updates behind a separate authority key and validation path.
5. Add multi-node tests proving that publishing an offer never changes the receiving host's own price schedule.
6. Add tests for forged publisher identity, invalid signature, stale offer, same-version conflict, expiry, duplicate delivery, and peer disconnect.
7. Update Desktop UI to show local host offer, remote peer offers, and protocol fee policy as distinct views.
8. Remove the legacy combined broadcast path only after the replacement is covered by tests and migration compatibility is defined.

## Required tests

- Publishing Host A's offer to Host B does not mutate Host B's own host offer or local pricing.
- Host B stores Host A's offer under Host A's authenticated PeerId.
- An offer signed by a key not bound to the sending PeerId is rejected.
- An invalid signature is rejected.
- A lower version is rejected; an identical same-version retry is idempotent; conflicting same-version content is rejected.
- An expired offer is not eligible for placement decisions.
- Host offer messages cannot change protocol fee or treasury configuration.
- Host signatures cannot authorize protocol-wide fee changes.
- Protocol authority signatures cannot silently rewrite a host's resource offer.

## Non-goals

- This ADR does not select a cryptocurrency, payment provider, custody model, or settlement network.
- This ADR does not authorize public relay or exit-gateway behavior.
- This ADR does not claim that current economic policy propagation is production-ready.
