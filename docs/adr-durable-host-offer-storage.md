# ADR: Durable HostOffer State

- Status: proposed
- Date: 2026-12-05
- Scope: host-local offer state and the remote peer offer catalogue
- Related: `docs/adr-host-offer-and-protocol-policy-separation.md`

## Context

The current node initializes its local offer with `HostOffer::default()` on every start and keeps remote offers in an in-memory `HashMap<PeerId, HostOffer>`. A restart therefore resets the local offer version and discards the remote catalogue. This is unsafe for monotonic per-host versions and prevents reliable multi-node operation.

The desktop application manages the node as a child process. The node must own its durable state; the desktop UI must not be the source of truth.

## Decision

Use a local SQLite database owned exclusively by each node process. Use the SQLite bundled build so Windows and Linux do not depend on a separately installed system SQLite library. The database lives in the node's per-user application data/state directory, not the current working directory.

The database is local operational state, not a network-wide source of truth. No private signing keys, tenant payloads, billing secrets, or workload contents are stored in the HostOffer tables.

### Schema and invariants

- A schema-version table records the storage schema version and migrations are transactional.
- A singleton local-offer row stores the complete `HostOffer` plus its current monotonic version.
- Remote offers are keyed by the authenticated libp2p `PeerId`; publisher identity is never accepted from an untrusted payload field.
- Remote records store the serialized offer and expiry. Expired records are pruned on startup and during normal operation.
- Version checks remain per authenticated publisher: lower versions are rejected; same-version/same-content is idempotent; same-version/different-content is rejected.
- The existing 4096 remote-publisher bound remains enforced when loading and inserting records.
- Database writes use transactions. A local price update or renewal is not reported as applied and is not published to peers until its transaction commits.
- The database uses a single-writer process lock. A second node process pointed at the same state directory must fail clearly rather than race versions.

### Startup and failure behavior

- Resolve a platform-appropriate per-user state directory. Create it with restrictive permissions where supported.
- On first run only, create a default local offer and persist it before the node starts networking.
- On later runs, load the persisted local offer without resetting its version.
- If the database is corrupt, has an unsupported schema version, or cannot be opened safely, fail node startup with an actionable error. Never silently recreate the database or reset the offer version.
- Migrations must preserve existing records and run transactionally.
- Remote offers that are expired at startup are removed; unexpired records are restored.

### Integration order

1. Implement and test the storage module independently, including schema migration and corruption handling.
2. Load the local offer before networking begins.
3. Persist local host-offer updates before emitting a local success response or publishing to peers.
4. Persist renewals before publishing them.
5. Persist accepted remote offers before acknowledging them to the publisher; restore and prune the catalogue on restart.
6. Only after these guarantees pass, connect the remote offer catalogue to tenant placement/resource selection.

## Security and operational considerations

- Use parameterized SQL statements; do not build SQL from peer-controlled strings.
- Bound serialized offer size and validate every restored offer before making it available to placement.
- Keep database paths under the application state directory and avoid accepting arbitrary paths from the desktop frontend.
- Apply owner-only filesystem permissions on Unix. On Windows, rely on the per-user application data directory and document that production packaging must verify inherited ACLs.
- Use SQLite transactions and a busy timeout; do not hold database locks while awaiting network operations.
- Database contents are not cryptographically authenticated against a local administrator or disk tampering. Remote offers must still be validated and authenticated by their live peer session; detached provenance is a separate future requirement.
- This storage layer does not make HostOffers signed, globally authoritative, or suitable as payment evidence.
- Backups, retention/compaction policy, and recovery tooling are future operational work. The initial implementation must fail closed rather than attempt speculative repair.


## Implementation staging note

The first code increment uses a bounded, versioned JSON snapshot rather than introducing SQLite immediately. This is an interim implementation choice for the current single-writer node process: the complete local offer and remote catalogue are committed as one atomic file replacement, with a process lock, an 8 MiB size ceiling, a 4096-publisher ceiling, Unix owner-only permissions, and fail-closed handling for corrupt or unsupported state. Windows replacement uses the native replace-and-flush file operation.

This does not change the intended production storage direction above. Before production, the implementation must either complete the SQLite migration or explicitly revise this ADR after evaluating crash consistency, migrations, backup/recovery, filesystem behavior on Windows, and operational observability. The JSON snapshot must not silently grow into a general-purpose tenant database.

## Acceptance tests

- First startup creates and persists a default offer.
- Restart preserves the exact local offer and version.
- Update commits version N+1 before local success is emitted.
- A failed transaction leaves the previous offer and version intact and sends no peer publication.
- Renewal persists the new expiry and version before publication.
- Remote offers survive restart under the same authenticated PeerId.
- Expired remote offers are pruned on startup.
- Duplicate, stale, and conflicting versions behave identically before and after restart.
- Corrupt or unsupported database state fails closed without resetting versions.
- The 4096 publisher bound is enforced across restart.
- A second process cannot concurrently write the same node state.
- Linux and Windows CI compile and run the storage tests.
