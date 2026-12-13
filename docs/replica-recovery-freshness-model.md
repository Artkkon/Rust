# Recovery freshness with five independent observers

Status: isolated offline experiment, 2026-12-13. The
[stopped-engine recovery command](abci-replica-control-lab.md) verifies
historical receipts and fresh reads. Observer storage and signing remain
test fixtures. No production recovery or activation is enabled.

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

## Signed read exchange v1

The [read implementation](../src/consensus/freshness.rs) is shared by the offline
verifier and the ABCI state tests. It uses dedicated Ed25519 keys, canonical
prime-order public keys and strict verification. Independent configuration
pins one client key and five distinct operator keys in slot order.
Each observer signs its own checked local record, even when the query
asks about a lower candidate. The client treats a higher reply as a veto.

All integers are unsigned big-endian. Each digest, block ID, AppHash,
public key and challenge occupies 32 bytes. A head is 104 bytes in order
of height (8), block ID, AppHash and successor block ID. The height is
positive and leaves room for its successor in signed 64-bit engine
heights. Block IDs must be nonzero and distinct.

Use the ASCII prefix `DecentralHost/RecoveryLab/` followed by the
listed label and a single zero byte. SHA-256 over the context prefix
(label `context/v1`), chain digest, group ID, epoch (8), validator roster
hash, client key and five ordered operator keys gives the context ID.
Each signature covers its role prefix and the exact body. The signature
is the last 64 bytes. There are no length fields or optional suffixes.

| Frame | Label | Body in wire order | Total bytes |
| --- | --- | --- | --- |
| Query | `query/v1` | Context ID, OS-generated challenge, candidate head | 232 |
| Reply | `reply/v1` | SHA-256 of the entire signed query, operator slot (one byte, 0 to 4), local head | 201 |

A fresh attempt owns a monotonic deadline set from the caller's nonzero
window. Completion consumes it, including on failure. The harness limits
a batch to ten frames, allowing two per slot on average to exercise
conflicting statements. Overflow rejects the whole attempt. Encoding,
signature or binding errors exclude individual frames. The client
examines all submitted frames for vetoes and checks the deadline again
after verification. A future transport must bound input before allocation
and define when collection closes.

A captured signed query can still elicit another
reply. Its replies cannot count toward a new query. This test does not
provide responder replay suppression, rate limiting, key custody
or network delivery.

Run `cargo test --locked --offline --test abci_state freshness` for the
model and [signed tests](../tests/abci_state/freshness_signatures.rs).

## Persistent observer state v1

The [observer store](../src/consensus/freshness_store.rs) uses one
trusted private directory per operator. Provision it explicitly under a
trusted parent. Creation requires a new directory. Reopening requires
both an existing lock file and a valid record. Neither the query nor
reopening can initialize a missing record. Keep the signing key separate.

The fixed 201-byte `observation.bin` contains the 32-byte context ID,
one operator slot byte, the 104-byte head and an Ed25519 signature.
The signature uses the same prefix convention with `observer-state/v1`.
A saved record cannot serve as a signed query reply or a storage receipt.

The observer holds an exclusive OS lock on `writer.lock` for its lifetime.
It verifies the exact signed image against the open head before signing
or advancing. An identical update is a no-op. A successor must advance
one height and use the previously recorded successor as its block ID.
The caller supplies independently verified heads. The harness uses
synthetic inputs and does not check CometBFT proofs at this boundary.

Publication syncs a temporary file in the same directory, replaces the
record, syncs the file and verifies readback. Unix also syncs the
directory. An update failure consumes the handle. Preserve the directory
and verify the result independently before reopening. A process exit can
leave an unused temporary file. Only the exact named record is read.

Run `cargo test --locked --offline --test abci_state durable_observer`.
Tests exit a child process immediately before and after the rename,
reopen the record and check stale queries and retry behavior. Other
tests cover a busy writer, swapped operator, changed context, malformed
images and a five-store quorum after reopen. This covers process exit,
not power loss. An authentic older image restored while the observer is
closed can still pass local signature verification. Such rollback counts
as lost state in the finite model. External rollback detection remains separate work.

## Storage acknowledgments v1

The client starts a separate single-use storage round for one exact
observation. It uses a fresh OS challenge and the same pinned context,
framing and deadline rules as reads. The labels below use the signature
prefix and zero terminator defined above.

| Frame | Label | Body in wire order | Total bytes |
| --- | --- | --- | --- |
| Storage query | `storage-query/v1` | Context ID, challenge, exact requested head | 232 |
| Receipt | `storage-receipt/v1` | SHA-256 of the entire signed storage query, operator slot, stored head | 201 |

Provision or advance each observer separately with independently verified
inputs. A storage query cannot authorize that step. Under its exclusive
lock the observer verifies the query and requires an exact match to its
current observation. It checks the signed file, syncs it again and on
Unix syncs the directory and its parent. It then verifies the record
again before signing. This also covers a retry after an exit between
rename and directory sync. Missing, damaged, older or conflicting images
cannot satisfy the check against the open handle. A newer observation
does not issue a receipt for an older candidate.

Four distinct valid receipts for the same query produce an in-memory
result. Its five-bit signer mask is available only for that signed query.
The verifier checks the entire bounded batch, including any authenticated
higher or conflicting statement. A new round cannot reuse the previous
receipts. Reissuing the same query to an unchanged observer can reproduce
the same receipt, which counts once.

A receipt attests to an operator's statement about storage at signing
time. A dishonest operator can lie. The client must still perform a
fresh read during recovery. The result does not prove independent
hardware, continued retention or finality. The lab does not distribute
requests or release any execution authority.

Run `cargo test --locked --offline --test abci_state freshness_signatures`
for both exchanges, including the process-exit cases.

## Historical storage quorum archive v1

The [archive implementation](../src/consensus/freshness_archive.rs)
retains the signed storage query and one verified matching receipt per
distinct signer after a successful round. Conflicting authenticated
statements still veto the whole round. Rejected frames, duplicates and
private keys are excluded. Treat the archive as private metadata.

| Field | Bytes |
| --- | ---: |
| ASCII `DHQ1` | 4 |
| Complete signed storage query | 232 |
| Four or five complete receipts in strictly increasing slot order | 804 or 1005 |

Only lengths 1040 and 1241 are valid. The signer mask is reconstructed
from the verified receipts. There is no separate count or trailing data.

1. Before publishing, keep the SHA-256 digest returned by
   `archive_digest()` in independent trusted storage. Retain the expected
   observation and trust configuration separately. Never derive the
   expected digest from the candidate file during recovery.
2. Use `save()` with a new filename in a trusted private directory. The
   writer syncs a same-directory temporary file, publishes without
   replacing an existing name, syncs the file and on Unix the directory,
   then checks the exact bytes. Following an uncertain exit, verify the
   named file before retrying. Ignore temporary files.
3. In a fresh process, `Trust::reopen_archive()` checks the pinned digest,
   client signature, context and expected head. It then verifies every
   receipt under its pinned operator key, including any fifth signature.
   All receipts must bind the exact signed request and observation.
   A truncated five-receipt set could still have four valid signatures.
   The independently retained digest detects that omission.

This is evidence of past signatures only. It cannot reconstruct the
original deadline, establish delivery time, demonstrate that no veto
was withheld or prove that this is the latest round. It never restores
a live attempt. Rolling back both archive and pins defeats local rollback
detection. Recovery still needs a fresh read and independent history checks.

Run `cargo test --locked --offline --test abci_state quorum_archive`.
The child-exit test models a process crash immediately before and after
publication. Its separate pin file is a test fixture in the same temporary
directory. It does not simulate independent custody or power loss.

Keep the offline experiment isolated from running nodes and production recovery.
