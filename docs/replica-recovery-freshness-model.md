# Recovery freshness with five independent observers

Status: proposed isolated experiment, 2026-12-13. Only the finite model
runs today. [CometBFT control plane](adr-cometbft-replica-control.md)
and [anchored recovery](abci-replica-control-lab.md) remain unchanged.

## What this can detect

Suppose four distinct operators acknowledged durable observation of a
verified application head before a new recovery challenge was generated.
Under the assumptions below, a lower head cannot collect four fresh
matching responses, even if the recovering machine lost its newer DHA1
record and restored all five databases from the same old backup.

The recovery client still requires its independently provisioned trust
configuration, a valid local anchor and all existing history checks.
Absence of the anchor still stops recovery. A local rollback matching an
old database is the extra failure this proposed gate addresses.

## Trust boundary

* Fix five equal-power operator identities for one laboratory epoch.
  Pin chain, group, validator roster, observer public keys and epoch
  independently of RPC, backups and the responding peers. Count one
  response per operator. One operator controls one slot. Five processes
  on one machine cannot demonstrate independence.
* Use dedicated observation signing keys. Never use CometBFT precommit
  keys, owner keys or replica credentials for this exchange. Keep custody
  and backups independent across operators. Halt on changed membership,
  expired trust, ambiguous identity or unknown key status. Reconfiguration
  and secure bootstrap require separate decisions.
* Across the entire observation and recovery interval, at most one fixed
  operator can behave arbitrarily. At most one additional honest operator
  can lose the stored observation. Count cumulative losses across the
  interval. Repeated restores on different machines exceed this bound.
  The client, its trust roots and fresh random source remain trusted.
* Assume the underlying fixed-set consensus and proof checks are sound.
  A vote for a block does not show that the voter learned its commit or
  durably saved the resulting proof. Storage replicas have no vote here.

## Two distinct exchanges

1. **Record an observation.** Each operator independently verifies a
   committed application head H using the signed successor at H+1 and
   the pinned roster. In the replacement lab, H is two and the successor
   is three. Verify the transition from the trusted predecessor, including
   the exact transaction commitment, under the existing rules. Store the
   full DHA1 identity and epoch durably under exclusive access. Advance
   only along a verified chain. Acknowledge only after successful readback.
   Four distinct signed storage acknowledgments for the same observation
   establish the bound above. A retry of the same identity is idempotent.
   A missing or ambiguous record blocks signing until independently repaired.
2. **Read for recovery.** After verifying local evidence, create a fresh
   32-byte random challenge per attempt, including after process restart.
   Query all five operators. Each reads its own highest verified durable
   observation under the same lock used for updates. It signs that value
   even when the candidate differs. A responder must never select an
   older matching record from its history. The client validates the full
   response set collected within one bounded local monotonic deadline.
   Invalidate the attempt after use, failure, timeout or restart.

Use distinct versioned signature domains for storage receipts and read
responses. Bind protocol version, message kind, chain digest, group,
epoch, roster hash, operator identity, height, block ID, AppHash and
successor ID. Read responses also bind challenge and candidate digest.
Require canonical bounded encodings and independently pinned signatures.
Do not transmit tenant archives, private routing data, workload keys or
transaction contents in this exchange. Keep network I/O and clocks out
of deterministic ABCI execution.

## Recovery decision

| Authenticated observations in this attempt | Decision |
| --- | --- |
| Four or five distinct exact matches, no veto | Observation gate passes only |
| Three or fewer exact matches, timeout or partition | Stop and retry with a new challenge |
| Higher reported head | Stop and obtain independently verified history |
| Same height with different identity | Stop and preserve conflicting evidence |
| Old challenge, foreign context, invalid signature or unknown key | Exclude from the count |
| Repeated identical reply | Count that operator once |

Inspect all collected replies before deciding, including a veto delivered
after the fourth match. A single authenticated false higher claim can
delay recovery. This conservative policy trades availability for review
of conflicts. A lower reply cannot contribute to an exact match.
Never lower the threshold on timeout. A remote claim cannot create,
replace or advance the anchor. Recheck the locked local anchor before
publication and on readback. The gate grants no writer authority,
replica activation, key release, payment or permission to bypass fencing.

## Why four, and where the argument ends

Any two four-member subsets of five overlap in at least three operators.
Even if one lies and another loses its record, at least one member of
that overlap remembers the newer observation and refuses to confirm
the lower candidate. Equivalently, at least two of the five retain the
newer floor, so at most three can endorse the older head.

For example, A through D acknowledge. A lies, B rolls back and E missed
the update. A, B and E can all report the old value. Losing C as well
permits four stale responses. A common backup rollback, compromised
bootstrap or enough stolen historical keys can defeat the model.

A challenge proves participation in this attempt under the stated
assumptions. It cannot prove a globally latest head. A commit may have
reached only one observer. An overlapping read may collect old replies
before the new observation completes. A later update can occur between
the read and local publication. Even an accepted result therefore
supports only offline recovery relative to a previously completed
observation. Live activation requires a separate protocol.

## Executable checks and remaining work

Run `cargo test --locked --offline --test abci_state freshness_model`.
The [symbolic tests](../tests/abci_state/freshness_model.rs) enumerate
6 acknowledgment sets, 32 response subsets, 6 choices of faulty operator
and 6 choices of record loss, including no fault and overlapping choices.
They also cover threshold counterexamples, identity deduplication,
challenge and context mismatches, and veto ordering.

The model assumes authentication. It does not implement signing, network
transport, deadlines, durable observer storage or production membership.
Next, test canonical signed messages with synthetic observation keys,
then crash recovery and partitions on independently managed machines.
Keep the experiment disconnected from live recovery until reviewed.
