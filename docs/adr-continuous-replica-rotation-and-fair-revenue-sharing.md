# ADR: Continuous Replica Rotation and Fair Revenue Sharing

- Status: proposed
- Date: 2026-12-05
- Scope: multi-node product deployments, stateful database replicas, placement, and host settlement
- Related:
  - `docs/adr-product-data-replication.md`
  - `docs/adr-host-placement-and-capacity-selection.md`
  - `docs/adr-host-offer-and-protocol-policy-separation.md`
  - `docs/adr-cryptocurrency-first-payments.md`

## Context

A product may be deployed across multiple independent host operators. Its state must remain synchronized, failover must be safe, and the economics must not permanently reward only the node that happens to be the primary. A passive replica consumes storage, bandwidth, I/O, and operational capacity; a warm standby may also reserve CPU, RAM, GPU, and network capacity.

A fixed primary for the lifetime of a deployment can concentrate paid compute work and operational importance on one host. Conversely, rotating a primary without strict consistency and fencing can cause data loss or split-brain. Copying all data continuously between all nodes is wasteful and is not required to rotate service roles.

The design therefore separates continuous data replication from controlled role rotation and fair compensation.

## Decision principles

1. **Continuous replication, controlled rotation.** Replication streams remain active according to the selected database engine's native mechanism. Role changes are deliberate, health-gated operations; do not continuously shuffle full datasets.
2. **One authoritative writer by default.** The initial managed database topology remains single-writer with read replicas. Multi-writer is not implied and remains opt-in only for engines and data models with explicit conflict semantics.
3. **No unsafe promotion.** A replica can be promoted only after proving it is sufficiently caught up, eligible, and able to obtain a new fenced writer epoch. The previous writer must be unable to continue writing.
4. **Fairness is not a safety override.** Reliability, privacy/TEE requirements, admission, capacity, failure-domain diversity, and tenant constraints are hard eligibility gates. Fairness ranks only eligible candidates.
5. **Pay for distinct obligations.** Storage, replication traffic/I/O, warm-standby reservation, and active compute are separately measurable billable services. A host must not be paid for an obligation it did not meet.
6. **Predictable tenant pricing.** Tenant-facing resource prices use versioned regional tariff schedules and a quote/commit period. Failover or role rotation must not silently change the agreed tariff.
7. **Independent operators matter.** Five peer identities are not five independent replicas if they belong to one operator or share the same physical or administrative failure domain.

## Replication and role model

For a stateful product, each replica has a versioned membership record and an explicit role/state, such as:

- `PRIMARY`: current fenced writer for the product database;
- `FOLLOWER`: receives and durably applies the ordered replication stream;
- `WARM_STANDBY`: follower that additionally has reserved, verified resources and a tested activation path;
- `CATCHING_UP`: bootstrapping or replaying changes; not eligible for reads that require the target consistency level or for promotion;
- `DRAINING`: being removed or demoted; no new work is assigned;
- `QUARANTINED`: excluded pending integrity, security, or operational review.

The database engine's native log positions (for example, LSN or an equivalent replication position) determine freshness. A replica reports separately whether data was received, durably applied, and caught up to the required commit position. Health dashboards expose lag, last durable position, storage pressure, and readiness.

The platform does not require every replica to receive every application request. Stateless application workers may serve traffic concurrently when the application topology supports it. Database writes continue through the single-writer authority unless a future explicitly approved multi-writer design says otherwise.

## Safe rotation protocol

A planned rotation may proceed only when all required checks pass:

1. Select an eligible target from the product's authorized replica membership.
2. Confirm target health, capacity reservation, required privacy/attestation level, failure-domain policy, and replication position.
3. Stop or fence new writes at the current primary using the database adapter's supported mechanism.
4. Confirm the final required commit position is durably applied by the target.
5. Advance the product writer epoch / fencing token through the authoritative control mechanism.
6. Promote the target and verify that it accepts writes under the new epoch.
7. Route writes to the new primary; demote the previous primary to follower only after the new authority is confirmed.
8. Record a durable, auditable membership/role transition and update billing attribution.

If any step fails, abort safely or enter a defined recovery state. Do not permit both nodes to accept writes. A timeout alone is not proof that the old writer has stopped. The control plane must use a quorum/lease or equivalent authoritative mechanism appropriate to the deployment and must fence stale writers at the data plane.

Rotation cadence is policy-driven and bounded by minimum role tenure, maximum tenure where practical, cooldowns, database-engine limits, and tenant availability requirements. Do not rotate merely because a timer fired if the target is behind, overloaded, unreachable, or otherwise unsafe. Emergency failover is a separate procedure from planned fairness rotation.

## Fair placement and role allocation

Introduce a scheduler policy conceptually named **Continuous Replica Rotation and Fair Allocation**. It is a policy layer above the existing deterministic single-host selector; it must not bypass or weaken that selector's admission, privacy, capacity, offer-expiry, or budget checks.

The scheduler considers:
- hard workload and tenant constraints;
- host admission and attestation state;
- fresh capacity and explicit resource reservations;
- database replica health and catch-up position;
- physical, operator, network, and administrative failure-domain diversity;
- uptime, reliability, service history, and security posture;
- accumulated paid compute revenue and storage/replication revenue over a rolling accounting window;
- time since the host last received eligible compute work;
- role tenure and recent primary/standby assignments;
- operator-level concentration and anti-sybil constraints.

Fairness should be based on normalized, attributable service value and fulfilled obligations, not raw job counts. A host that has earned more from recent compute work may receive a lower fairness priority for the next comparable compute opportunity, all else equal. Storage fairness is tracked separately from compute fairness so storage-only participation does not falsely count as compute service and vice versa.

Fairness is a soft ranking among otherwise equivalent eligible candidates. It must never force an underqualified, stale, overcommitted, non-attested, or same-failure-domain host into a placement.

## Pricing and settlement model

### Versioned regional tariffs

Tenant-facing prices are defined by a versioned regional tariff catalogue, not independently improvised at failover time. Tariff dimensions may include CPU class/time, RAM/time, GPU class/time, storage capacity/time, and network transfer or I/O where appropriate.

A deployment quote records:
- tariff region and tariff version;
- resource quantities and service tiers;
- quote currency / accounting unit and validity window;
- agreed billing period and any usage limits;
- failover region policy and any pre-approved regional price differential;
- platform fee policy version;
- replica count and selected service obligations.

The agreed tariff remains stable for its committed period. A failover to another region must use a pre-agreed price or require tenant approval; there is no silent price increase. Cryptocurrency settlement conversion and quote expiry are handled by the payment/accounting architecture, not by the placement scheduler.

### Separate billable components

A product invoice should distinguish at least:
- primary/active compute;
- storage capacity actually occupied by each healthy replica;
- replication bandwidth and durable write/I/O costs, where metered;
- warm-standby compute reservation and readiness;
- active compute consumed after a replica is promoted;
- protocol/platform commission.

The host payout and platform fee are separate ledger entries. A host receives payment only for verified, fulfilled service obligations, using idempotent usage records and settlement. Billing must not depend on self-reported claims alone where stronger measurement or acknowledgement is available.

### Equal baseline sharing

For a replica set whose members have explicitly accepted and fulfilled identical storage, synchronization, and standby-readiness obligations, the product may define an equal baseline availability/replica-service pool divided equally among those eligible members.

This is not a blanket rule that every host receives identical total revenue regardless of cost or work. Active compute, differentiated GPU/CPU capacity, extra bandwidth, storage size, and measured exceptional work are compensated separately according to the published tariff and metering policy. A host that is not caught up, not healthy, not available for its contracted standby role, or under quarantine is ineligible for the corresponding payment component.

The exact pool weights, measurement sources, accounting windows, and dispute process remain implementation/product decisions and must be specified before production settlement.

## Security and privacy implications

Potential benefits:
- less long-term dependence on one primary host;
- periodic redistribution of the writer role;
- reduced concentration of operational authority;
- improved resilience when independent operators and failure domains are actually used.

Risks and limits:
- every full replica is another location where tenant data may be exposed;
- replication traffic and role changes create observable metadata and traffic patterns;
- rotation does not erase data already copied to a former host;
- encryption at rest does not prevent a host from observing plaintext while an ordinary workload processes it;
- rotation alone does not provide anonymity or protect against colluding operators.

Required controls:
- authenticated, encrypted, product-scoped replication channels;
- least-privilege per-product membership and credentials;
- key-management and revocation policy, with tenant-controlled options addressed separately;
- integrity checks and quarantine for suspicious replicas;
- operator/failure-domain diversity;
- minimized public discovery metadata and restricted access to placement decisions;
- durable audit events for role changes without exposing tenant payloads;
- backup and point-in-time recovery independent of replicas.

## Failure and recovery behavior

- If no safe target exists, retain the current primary if healthy; otherwise follow the product's declared outage/recovery policy. Do not promote a stale replica merely to preserve rotation fairness.
- If the current primary is unreachable, use the engine-specific fencing and quorum/recovery procedure. Never infer that it is dead solely from a network timeout.
- If a replica falls behind, mark it `CATCHING_UP` and suspend standby-readiness payment until it again meets its contract.
- If a replica is removed or quarantined, revoke membership and credentials, stop its replication stream, and apply retention/deletion policy.
- If the replica set falls below its contracted minimum, alert the tenant and apply the declared degraded-service and billing policy.
- Backups, PITR, restore testing, and key revocation remain separate from replication and role rotation.

## Implementation staging

1. Extend the existing product replication ADR with explicit replica states, health/lag reporting, and adapter requirements.
2. Define product-scoped membership epochs, writer leases/fencing tokens, and durable role-transition records.
3. Implement and test safe planned primary handoff for one supported database engine before generic rotation.
4. Add a deterministic scheduler policy that ranks only eligible replicas and tracks compute and storage fairness separately.
5. Introduce versioned regional tariff data and quote snapshots; do not hardcode production prices in the placement selector.
6. Add billing attribution for storage, replication, standby reservation, and active compute as separate ledger components.
7. Test failover, network partitions, stale writers, delayed replicas, operator concentration, fairness over time, and settlement idempotency.
8. Only then enable automated rotation behind an explicit per-product policy and operational feature flag.

The initial rollout should be opt-in and conservative. Rotation frequency and minimum replica count are configurable product policy, not universal constants.

## Acceptance tests

- A caught-up healthy replica can be promoted through a fenced handoff without losing acknowledged committed writes.
- A stale, unhealthy, unadmitted, non-attested-when-required, or unreserved replica cannot be promoted.
- Network partition and lease expiry cannot result in two active writers.
- A failed planned rotation leaves a single valid writer or enters a safe unavailable/recovery state.
- Replication remains continuous during normal operation and role changes do not require copying the entire database each time.
- Membership epochs reject messages and writes from removed or stale members.
- Replicas of one product cannot access another product's namespace.
- Placement respects independent operator and failure-domain constraints.
- Fairness changes ranking among eligible hosts over time without weakening safety constraints.
- Storage and compute fairness accounting are independent and auditable.
- Identical fulfilled replica obligations receive the configured equal baseline share; differentiated compute and resource costs are accounted for separately.
- A host that is not ready or fails its contracted obligation does not receive the corresponding full payout.
- A regional failover uses the quoted tariff or requires tenant approval; it cannot silently increase the tenant's price.
- Duplicate usage/settlement events do not produce duplicate payouts.
- Backup restore and recovery work independently of replica promotion.
