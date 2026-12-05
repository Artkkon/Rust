# ADR: Durable Replica Membership and Writer Epochs

- Status: accepted for the local metadata stage; distributed authority remains open
- Date: 2026-12-05
- Scope: per-product replica membership persistence and local writer-epoch transitions
- Related: `docs/adr-product-data-replication.md`, `docs/adr-continuous-replica-rotation-and-fair-revenue-sharing.md`, `docs/adr-durable-host-offer-storage.md`

## Context

The replica scheduler currently computes a safe handoff plan in memory. It does not persist product membership, survive a restart, or enforce a fencing token at a database write boundary. A writer epoch in a Rust struct is not, by itself, protection against split-brain.

The repository currently has a node-local durable JSON snapshot for HostOffer state. The production direction in the HostOffer ADR is SQLite, but SQLite is not currently a Cargo dependency and a local SQLite database on each peer would still not provide distributed consensus.

## Decision: first implementation stage

Implement a separate node-local `ReplicaSetStore` using the repository's existing bounded atomic-snapshot and process-lock primitives.

- Replica metadata is scoped by a stable product ID.
- Each product replica set has a non-zero monotonically increasing `writer_epoch`.
- Persisted membership must contain unique peer IDs and exactly one PRIMARY.
- A writer transition uses compare-and-swap semantics: the stored epoch must equal the caller's expected epoch and the next epoch must be exactly expected + 1.
- The PRIMARY identity must change during a writer transition.
- The new snapshot is serialized to a bounded temporary file, flushed, atomically replaced, and the containing directory is synchronized where supported.
- Corrupt, unsupported, oversized, or structurally invalid state fails closed; it is never silently reset.
- A process lock prevents two local node processes from concurrently mutating the same replica metadata directory.
- Product membership is not mixed with HostOffer state or tenant payload data.

## Explicit safety boundary

This stage is **local durable metadata only**.

It does not provide:
- cross-node compare-and-swap or a quorum;
- leader election or a distributed lease authority;
- protection against a network partition by itself;
- revocation of an old primary's database credentials;
- enforcement of a fencing token by an arbitrary tenant database;
- proof that a promoted replica has received every acknowledged transaction.

The local process lock only serializes writers that share this one state directory. Separate hosts have separate files and separate locks. A production failover authority must be backed by a mature consensus/control-plane implementation or a clearly specified quorum service; do not invent a bespoke consensus protocol.

Even with a quorum-backed authority, the database adapter must enforce fencing at the actual write boundary. A stale primary holding an old epoch must be rejected by the data plane, not merely by the coordinator. The mechanism will be engine-specific: native transaction guards, a trusted write proxy, credential/connection revocation, or another verified adapter mechanism. Do not claim universal fencing for arbitrary database engines.

## Follow-on stages

1. Integrate the local store into product lifecycle/control-plane code without enabling automatic failover.
2. Select a mature distributed authority and define lease/quorum, recovery, and failure-domain behavior.
3. Define a database-adapter contract that carries and enforces the fencing epoch on every write path.
4. Add engine-specific integration tests proving that an old epoch is rejected after promotion.
5. Only then enable automated promotion. If authority/quorum is unavailable, fail closed and preserve safety over availability.

## Acceptance tests for this stage

- Initial membership persists across store reopen.
- A valid writer epoch transition persists across reopen.
- A stale expected epoch cannot overwrite a newer epoch.
- Epoch jumps and same-writer "promotions" are rejected.
- Product IDs isolate membership records.
- Duplicate peer IDs and multiple/no PRIMARY records are rejected.
- Corrupt state fails closed.
- A second local store instance cannot open the same state directory concurrently.
- Linux and Windows CI compile and execute the unit tests.

These tests establish local persistence and local CAS only. They are not distributed partition, consensus, or database-fencing tests.
