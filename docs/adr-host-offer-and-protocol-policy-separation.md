# ADR: Separate Host Offers from Protocol Economic Policy

Status: proposed; a limited prototype implementation exists, but production approval is not implied.

Date: 2026-12-05

## Context

The previous `EconomicPolicy` model combined values with different authorities and scopes:

- host-controlled resource prices (storage, bandwidth, RAM, VRAM, GPU time);
- protocol-level fee basis points;
- a protocol treasury address.

The previous `BroadcastEconomicPolicy` message propagated this combined object and allowed a receiving node to overwrite its own local policy state. That conflated a host's commercial offer with protocol governance.

A peer must never overwrite its own host pricing configuration merely because another peer published an offer. An individual host must not be able to change protocol-wide fee or treasury settings through a host offer.

## Decision

Use distinct domain models, state stores, and update paths.

### Host offer

`HostOffer` contains only host-scoped fields:

- monotonically increasing offer version;
- resource price schedule;
- supported workload and execution capability labels;
- privacy / attestation capability labels;
- issue and expiry timestamps.

It contains no protocol fee, treasury address, or publisher-supplied identity field.

The publisher identity is derived from the authenticated remote `PeerId` on the libp2p request-response event. The transport is configured with Noise, so the receiving node uses the authenticated peer for publisher scoping rather than trusting an identity string inside the offer payload. This is channel authentication, not a detached signature on an offer; persisted or forwarded offers will need a defined verifiable provenance format before they can be trusted outside that authenticated session.

Recipients store offers in a peer-indexed store. The prototype store is capped at 4096 peer entries and removes expired offers. Receiving an offer must never mutate the recipient's own local host offer or pricing state.

### Protocol economic policy

`ProtocolEconomicPolicy` contains only protocol-wide parameters:

- protocol fee basis points;
- treasury destination;
- protocol policy version.

The runtime currently loads the fee from `PROTOCOL_FEE_BPS` at startup and otherwise uses the development default. There is deliberately no peer message that can update this state. A production protocol-authority key, governance process, activation rules, and signed update protocol remain future work. The current default treasury string is a development placeholder, not a production treasury configuration.

### Billing

Billing combines a host offer and protocol policy only at the point where a receipt is calculated. The resulting `BillingSplit` records both `host_offer_version` and `protocol_policy_version`; neither source object can overwrite the other.

### Trust and versioning

- Host-offer trust and protocol-governance trust are independent.
- Host offers are scoped to the authenticated publisher PeerId.
- Protocol policy is scoped to the protocol authority/configuration.
- Versions are scoped independently; a version number from one host has no meaning for another host.
- Same-version/same-content retries are idempotently acknowledged.
- Same-version/different-content updates are rejected.
- Lower versions are rejected.
- Expired offers are removed from the in-memory store and are not eligible for future placement integration.
- A successful response means only that the receiving node accepted and stored the offer; it does not mean that the host has capacity or that a tenant deployment is authorized.

## Prototype implementation status

Implemented on `feat/tee-node-admission-foundation`:

1. Added a host-only `HostOffer` type and a separate `ProtocolEconomicPolicy` type. The former contains no fee or treasury fields.
2. Removed the legacy combined `BroadcastEconomicPolicy` message and its root-owner-key receive path.
3. Added `PublishHostOffer` and `HostOfferAccepted` P2P messages.
4. The receiver keys the offer by the authenticated libp2p sender PeerId; there is no publisher identity field to spoof inside the payload.
5. Added expiry, version monotonicity, idempotent retry, and conflicting same-version checks.
6. Added a bounded capability-label validation rule.
7. Host offer changes update only local host prices. Protocol fee remains separate and cannot be changed through the Desktop host-offer command.
8. Billing receipts now carry the host-offer version and protocol-policy version separately.
9. Desktop labels the controls as the current host's offer and no longer submits a protocol fee field.
10. The current local offer is sent to a peer when its connection is established; a host-offer update is also sent to currently connected peers.
11. Added tests proving that Host A's offer is stored under A's PeerId without changing Host B's own offer, plus tests for stale/conflicting versions, duplicate delivery, expiry, store bounds, protocol fee bounds, and billing separation.

## Prototype limitations — not production-ready

- Local and remote host offers are now persisted in a bounded, versioned JSON snapshot using atomic replacement and a single-process lock. The implementation is an interim stage; SQLite remains a production-hardening decision. The remote offer catalogue is capped at 4096 publishers.
- The host offer version currently starts from the in-process default and is not durably persisted. Restart-safe monotonic versioning is required before production.
- Offers are not periodically renewed on long-lived connections yet. The current offer lifetime is one hour. The node renews and republishes it when 15 minutes or less remain, and a reconnect also republishes the current offer.
- Remote offers and short-lived capacity snapshots are not yet wired into tenant placement or resource selection. Capacity snapshots are self-reported advisory data, kept in memory only, and expire after 90 seconds.
- Capability lists are currently empty in locally generated offers; they are schema placeholders, not attested claims.
- The current channel-authentication approach does not provide detached offer signatures or verifiable provenance after export/persistence.
- Protocol governance updates are not implemented. The runtime protocol policy is local startup configuration only.
- The development treasury value must be replaced with a validated production configuration.
- No production payment, escrow, or settlement behavior is implied.

## Required next steps

1. Persist local host-offer version state and define restart-safe monotonicity.
2. Define offer renewal and republishing, including peer reconnect behavior.
3. Add a bounded, durable peer-indexed offer store and explicit expiry semantics.
4. Connect validated offers to tenant placement and capacity selection.
5. Define protocol-authority identity, governance, signed protocol-policy updates, and activation rules independently of host identity.
6. Define detached offer provenance only if offers must be trusted after leaving the authenticated P2P session.
7. Add multi-node tests for connection identity, reconnect, restart, expiry, persistence, and placement behavior.
8. Define migration handling for existing serialized billing receipts before treating the new receipt schema as durable.

## Non-goals

- This ADR does not select a cryptocurrency, payment provider, custody model, or settlement network.
- This ADR does not authorize public relay or exit-gateway behavior.
- This ADR does not claim that current host-offer propagation, protocol governance, or billing is production-ready.
