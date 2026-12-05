# ADR: Per-Product Database Replication

- Status: proposed
- Date: 2026-12-05
- Scope: application data belonging to deployed tenant products
- Related: `docs/dhon-metadata-flow-matrix.md`, `docs/adr-durable-host-offer-storage.md`

## Context

A deployed product may own one or more databases or durable data stores. When the product is deployed with multiple replicas, its application data must be synchronized across every replica assigned to that product. This is separate from node-local HostOffer persistence, protocol policy, billing records, and DHON relay state.

A replica is not useful for stateful workloads if it receives traffic but has stale, missing, or conflicting application data. Replication must therefore be an explicit part of product placement and lifecycle management, not an assumed side effect of running multiple processes.

## Product-level data isolation

- Every product has a stable product identity and a separately scoped data namespace.
- Each database/storage volume belongs to exactly one product (and optionally a database instance within that product).
- Replicas may access only the data namespaces explicitly assigned to that product.
- Tenant data, credentials, encryption keys, and replication channels must never be shared across unrelated products.
- HostOffer and node operational databases remain node-local and are never replicated as tenant application data.

## Replication model

The platform must support more than one consistency model because workloads differ:

1. **Single-writer / primary with replicas** — initial safe default for relational and transactional databases. One elected/leased writer accepts writes; followers receive an ordered change stream or database-native replication stream.
2. **Multi-writer** — future opt-in only for data models and engines with a defined conflict-resolution strategy. It must not be implied by merely having multiple replicas.
3. **Application-managed replication** — advanced workloads may bring their own database/replication layer inside an explicitly isolated deployment, subject to resource, network, backup, and recovery policy.

The product deployment declares its state requirements. Placement must verify that the chosen database engine and topology can satisfy them before scheduling replicas.

## Correctness requirements

- Replication traffic is authenticated, encrypted, and scoped to the product and its replica membership.
- Replica membership changes are authorized by the control plane and versioned.
- Writes have durable ordering/position metadata (for example, log sequence numbers or an engine-native replication position).
- A replica is not advertised as ready for reads or failover until it has reached the required consistency point.
- Failover must prevent split-brain. The initial default is single-writer with leases/fencing; a partitioned or expired writer must not continue accepting writes.
- Conflict resolution is engine- and topology-specific. The platform must never silently use last-write-wins for arbitrary relational transactions.
- Replication lag, health, storage pressure, and recovery state are visible in host and tenant dashboards.
- Replication acknowledgements distinguish received, durably applied, and caught-up states.
- Product data encryption at rest and in transit is mandatory; key management and tenant-controlled key options require a separate ADR.
- Backups and point-in-time recovery are separate from replication. Replication alone does not protect against accidental deletion, corruption, or malicious writes.

## Lifecycle

- Provision an isolated data namespace before starting a stateful product replica.
- Register each replica with the product's authorized membership and replication epoch.
- Bootstrap a new replica from a consistent snapshot, then catch up from the engine's replication stream.
- Admit it to traffic only after health checks and the configured consistency threshold pass.
- On removal, revoke membership and credentials, stop replication, and apply the product's retention/deletion policy.
- During host loss, recover from a healthy replica or backup; do not promote a stale replica without an explicit recovery policy.
- Product deletion must separately handle all replicas, snapshots, backups, and encryption keys according to retention rules.

## Security and privacy

- Replication channels use mutually authenticated transport and per-product authorization.
- Node operators must not gain plaintext access to tenant data merely by hosting a replica; use application/database-level encryption and confidential-computing options where the selected engine supports them. Do not claim this is universally achievable on ordinary hosts.
- DHON may carry protected replication/control traffic in a future design, but replication must not depend on the public Tor network and must not expose database credentials or plaintext data to relays.
- Billing and payment systems receive only the minimum resource/usage metadata; they do not receive database contents.
- Abuse controls, quotas, rate limits, and audit events apply to replication traffic as well as application traffic.

## Initial implementation boundary

The first production-capable path should be a managed single-writer database topology with one or more read replicas, using a well-supported database engine and its native replication mechanism. The platform should expose a database adapter interface so engines can be added without inventing a universal replication protocol.

Do not implement generic multi-master replication in the first increment. Do not treat the current `SealedWorkload` state replication or failover demonstration as proof that arbitrary tenant databases are synchronized correctly.

## Acceptance tests

- Two replicas of the same product converge to the configured consistency point after writes.
- A replica of another product cannot read or subscribe to the first product's data.
- A new replica bootstraps from a consistent snapshot and catches up without missing or duplicating committed writes.
- A stale or unauthorized replica cannot become primary.
- Network partition and writer lease expiry do not permit split-brain writes.
- Failover preserves acknowledged committed transactions according to the declared durability policy.
- Replication lag and replica readiness are accurately reported.
- Removing a replica revokes its access and stops further data delivery.
- Backup restore is tested independently from replica promotion.
- Product deletion and key revocation follow the configured retention policy.
