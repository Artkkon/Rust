# Stage 1 draft — deterministic replica control experiment

The node CLI shares the lab codec, role checks, deterministic machine and
AppHash implementation and local checkpoint store with the tests.
The explicit CLI Info, InitChain, CheckTx and proposal endpoints are read-only. The one-block serving and resume modes can publish to a supplied DHAC store. The validator lab uses only disposable stores. No production
authorization or change to [project policy](../PROJECT_VISION.md).
See the [control plane ADR](adr-cometbft-replica-control.md) and
[engine observations](cometbft-smoke-results.md).

## Offline signature verification in the node binary

Run `cargo run --locked --offline --bin rust -- demo-dhax-verify trusted-pins.txt operation.dhax`
using synthetic local fixtures. The [command](../src/consensus/mod.rs)
returns before identity or P2P initialization. It reads two regular files.
The second is a single raw DHAX v1 transaction, at most 743 bytes.
Use a trusted private directory. The CLI rejects direct symlinks but does
not protect against local path races or a malicious provider of both files.

Obtain the first file independently of the transaction. It contains
public metadata, with a maximum size of 512 bytes, UTF-8 without BOM,
LF or CRLF and an optional final newline. Use these exact names in order,
one field per line, with no spaces. Replace the angle-bracketed values.

```text
chain=<1-32 ASCII letters, digits or hyphens>
group=<64 hex digits>
slot=<64 hex digits>
owner=<64 hex digits>
current=<64 hex digits>
next=<64 hex digits>
cancel=<64 hex digits>
```

The last four values are distinct Ed25519 public keys. Never use private
keys here. Exit zero means the transaction structure, scope and required
signatures matched the supplied pins. A failure returns exit one.
The command neither checks the current state, height or consensus proof
nor grants rights. It prints no identifiers and writes no files.

Run `cargo test --locked --offline --test abci_auth dhax_cli` to exercise
the compiled node command with disposable fixtures.

## Offline first-block preview

```
cargo run --locked --offline --bin rust -- demo-dhax-preview trusted-pins.txt trusted-genesis.txt operation.dhax
```

The [preview](../src/consensus/preview.rs) uses the same pins and raw
transaction format as the verifier above. Supply a separate trusted
lab file for the initial validator set and replica labels. This file is
specific to the CLI and does not replace CometBFT genesis.json.

- Use exactly five lines of `validator=<64 hex digits>` followed by
  five lines of `label=<64 hex digits>`. Each line contains one value.
  Use LF or CRLF, no spaces or BOM and at most 768 bytes in total.
- Supply distinct public Ed25519 validator keys separate from all role
  keys. Use strictly increasing nonzero 32-byte storage labels.
- The model starts with one open slot at genesis and all epochs at one.
  It checks the proposal for height one, then independently executes it
  in memory. An invalid proposal exits with code one and no hash.

Success prints the simulated outcome and uncommitted DHAS AppHash.
The hash binds this exact single-slot fixture. It cannot be compared
directly to a chain with additional slots. The command does not read
live state, publish a checkpoint, start networking or change replicas.

Run `cargo test --locked --offline --test abci_auth cli::preview` for the
two independent Go hash vectors and rejection cases.

## Question and trust boundary

Can independent executions starting with the same trusted fixture and
ordered blocks select at most one exact successor per predecessor,
including after restart and when mempool checks are skipped?

Use a fresh private test chain with synthetic keys only. One group serves
multiple independent slots. Each slot represents one synthetic workload
and permits one replacement or a terminal cancellation. This deliberate
limit makes replay history bounded. Five storage labels carry storage-only
semantics. They are unrelated to the five equal-power lab validators.
No validator updates, money, grants, workload execution or network reads.

The existing [private proposal](../src/replica_batch/authorization/transition_intent/proposal.rs)
retains historical evidence. DHPA, DHPI, DHPQ, DHVA, DHVB, DHVV, DHRM,
DHMT and DHFW are never valid input here. Do not export them, their
private contents, real workload IDs, PeerIds, routes, DEKs or recovery
material. A successful owner audit cannot be converted into a signature
for this experiment. [Local transitions](../src/replica_transition.rs)
motivate the epoch and dual-signature checks only.

## Trusted fixture

Each participant independently pins the exact genesis digest and checks
the chain ID, initial validator keys and powers, protocol version and
initial application fixture before starting. Reject mismatches and
duplicate entries. Never learn these pins from a transaction or RPC.
Use initial height 1, unique chain ID (1–32 ASCII letters, digits or
hyphens) and a fresh random 32-byte group ID. Never reuse this namespace.

Genesis contains 1–64 slots sorted by unique random 32-byte handle.
For each slot pin the following values.

- Key epoch K, replica epoch R, authorization epoch A, all initially 1.
- Five strictly increasing, distinct random 32-byte storage labels.
- Four distinct synthetic Ed25519 public keys for owner approval,
  current replication authority, allowed next replication authority and
  emergency cancellation. Disallow role key reuse across slots and with
  validators. Reject malformed or weak keys and zero handles or labels.
- Status OPEN and no terminal operation. No registration after genesis.

The owner approval key represents a scoped lab role, never a tenant root.
Pinning the next key in advance avoids accepting self-appointed successors.
Real delegation, device revocation and key rotation remain unsolved.
Observers can correlate repeated handles, roster overlap, timing and keys.
Random labels provide no anonymity guarantee. Real data stays excluded.

## Candidate wire format v1

Concatenate fields in the listed order. Integers are unsigned big-endian.
All identifiers, labels and public keys are exactly 32 bytes. No optional
fields, padding, alternate encodings or trailing bytes. Reject wrong
lengths before allocating or verifying signatures.

| Common body field | Bytes |
| --- | ---: |
| ASCII DHAX, version 1, kind (1 replace, 2 cancel) | 6 |
| Chain length u8 and exact chain bytes | 1 + n |
| Group ID, slot handle | 64 |
| K, R, A as three u32 (each 1 through 2^31 - 1 in this lab) | 12 |
| Exact current sorted labels and current authority | 192 |
| Nonzero operation ID | 32 |
| First and last valid heights as two u64 | 16 |

REPLACE appends next R as u32, five sorted successor labels and next
authority (196 bytes). CANCEL adds nothing. No signature count field.
Sign the ASCII prefix `DecentralHost/ABCI/lab/v1/`, the ASCII role
below, one zero byte and the complete unsigned body including kind.

- REPLACE carries three 64-byte Ed25519 signatures in order, with
  roles `owner`, `current`, `next`.
- CANCEL carries one 64-byte signature with role `cancel`.

Use strict verification against the corresponding pinned keys. Reject
noncanonical encodings, weak points and invalid signatures. Total bytes
are 711 + n for REPLACE and 387 + n for CANCEL. Operation identity is
(group, chain, slot, A, operation ID). Reusing an ID on a different
slot conveys no authority. All replacements bind both complete rosters.
Every validator gets the data required to verify this synthetic change.
It establishes no possession, readiness or continued storage of data.

## One deterministic transition function

Evaluate against the working state in block order at execution height H.
Start with the last committed snapshot. Perform all checks before mutation.

1. Require the exact domain, chain, group and an existing OPEN slot.
   Compare K, R, A, all predecessor labels and the authority byte for byte.
2. Require 1 <= first <= H <= last <= 2^63 - 1 and last - first < 32.
   Use checked arithmetic. Heights express no wall-clock expiry during
   a stall. Local time, files, RNG, private archives and network responses
   never determine transaction validity.
3. For REPLACE require next R = R + 1 within 1..2^31 - 1, unchanged K,
   the pinned next authority and exactly four common labels between
   canonical five-member sets. Reject zero or duplicate labels.
4. Verify every required signature. Record the operation ID and kind.
   REPLACE installs the successor labels, authority and next R, marking
   the slot REPLACED. CANCEL preserves the roster and R, increments A
   with overflow checking and marks the slot CANCELLED. Both are terminal.
5. A rejected operation changes nothing. A second use, even identical,
   fails on a terminal slot. In a race the first valid operation wins.
   Cancellation has no retroactive effect or priority over a replacement
   already ordered first. Censorship can delay cancellation. This rule
   is unsuitable as a promise of immediate real-world revocation.

## Execution and recovery contract

Target the [v0.38.27 ABCI messages](https://github.com/cometbft/cometbft/blob/v0.38.27/proto/tendermint/abci/types.proto).
Cap proposals at 64 transactions and 48 KiB of aggregate transaction
bytes, with at most 743 bytes each. Enforce engine and transport limits
before decoding and use checked sums. At most 192 signature checks per
block. Reject oversize proposals. Stop on an impossible committed
envelope violation without truncating or publishing partial state.

- CheckTx is advisory and has no persistent effects. PrepareProposal
  filters in order on a scratch copy within these and engine byte limits.
- ProcessProposal simulates on a fresh copy. Reject a proposal containing
  any failed transition. Discard speculative state even on success.
- FinalizeBlock independently executes from committed state, including
  when called without prior checks. For an in-bounds block return one
  result per transaction in order (0 success, 1 invalid with no mutation).
  Stage the resulting state and its app hash even for empty blocks.
  Never reuse speculative mutations or emit identifying log fields.
- Commit atomically persists state, height, app hash and last block ID
  before acknowledgement. Info exposes only the durable height and hash.
  Discard an uncommitted stage on restart. Replay missing blocks in order.
  Never apply an already durable block twice. Halt on gaps, conflicting
  block IDs, corrupt state or a hash mismatch. Never reset to genesis
  on failure. Local consistency alone cannot detect complete rollback.

Before wiring ABCI, freeze canonical genesis and snapshot bytes, hash
domain, proof format, recovery handshake and retention limits for engine
history and logs. Fixed slot count bounds application records only.
Consumers must independently bootstrap a trusted light client, verify
the header binding the resulting app hash, then verify the exact slot,
operation, status and successor against that root. Reject stale or missing
proofs. No trusted proof implementation exists in this stage. RPC success,
a transaction result or a block height cannot enable activation.

## Acceptance cases for the first Rust tests

Use two independent synthetic slots X and Y. At height 10 let P and Q
be valid different replacements of X from the same predecessor, C a
valid cancellation of X, and T a valid replacement of Y. Each row
starts from the same OPEN fixture. These are execution tests even when
ProcessProposal would reject the input.

| Ordered input | Result codes | X | Y |
| --- | --- | --- | --- |
| P, P, Q, T | 0, 1, 1, 0 | P | T |
| Q, P | 0, 1 | Q | OPEN |
| C, P | 0, 1 | CANCELLED | OPEN |
| P, C | 0, 1 | P | OPEN |
| P with bad next signature, Q | 1, 0 | Q | OPEN |

Also test every truncation, extra bytes, wrong chain/group/role, swapped
keys, stale epochs, changed predecessor, two replacements in one roster,
height boundaries, 32 vs 33 valid heights, overflow and block limits.
Compare identical results and canonical state bytes on Windows and Linux.
Inject crashes before and after durable publication, replay and compare
against uninterrupted execution. Test corrupt snapshots and stale proofs
separately before claiming recovery or finality.

## Implemented scope

The [test target](../tests/abci_codec.rs) includes a standalone
[wire codec](../src/consensus/wire.rs). Run it with
`cargo test --locked --offline --test abci_codec` with dependencies cached.
Alternatively, from the repository root, compile just this target with
`rustc --edition 2021 --test tests/abci_codec.rs -o abci-codec-tests`
and run the resulting executable outside production.

The decoder checks framing, roster shape, epoch bounds and height window
shape without heap allocation. It returns only Unverified data. Key and
signature bytes remain opaque. Even a successful round trip says nothing
about authenticity, trusted pins, freshness at execution height or
authorization.

Run `cargo test --locked --offline --test abci_auth` for the
[synthetic signature tests](../tests/abci_auth.rs). The
[role verifier](../src/consensus/roles.rs) accepts independently
supplied pins for one slot. It rejects duplicate role keys within that
slot, noncanonical point encodings, weak keys and keys outside the
prime-order subgroup. It matches chain, group, slot and embedded
authorities against the fixture, then verifies each role over the exact
unsigned input bytes with Ed25519 strict verification. The cancellation
role signs alone. All test signing keys are disposable public fixtures.

Signature verification authenticates the bytes only.

Run `cargo test --locked --offline --test abci_state` for the
[ordered execution cases](../tests/abci_state.rs). The
[in-memory model](../src/consensus/machine.rs) accepts an independently
supplied synthetic fixture and checks slot ordering, labels, and key
separation across roles, slots and the five validator keys. It enforces
successive heights and block bounds before evaluating transactions.
A preview discards its working copy. Execution starts afresh and
publishes the new in-memory state only after processing all transactions.
A malformed in-bounds transaction returns code 1 without consuming the
slot. An invalid envelope or height leaves the entire model unchanged.

The tests exercise the five orderings above, including replays and races
between cancellation and replacement. A terminal slot has no next
transition in this experiment. No authenticated genesis loader, ABCI
server, independent state proof or live node integration.
Even verified membership would still require readiness,
exact data catch-up and [fencing at the write boundary](adr-durable-replica-membership-and-fencing.md).

## Experimental DHAS v1 state commitment

The [in-memory encoder](../src/consensus/commitment.rs) uses SHA-256
with distinct prefixes. All integers are unsigned big-endian. Each
domain ends with exactly one zero byte. Concatenate raw bytes without
padding or implicit lengths. All keys, IDs and labels are 32 bytes.

1. Hash the ASCII domain `DecentralHost/ABCI/lab/fixture/v1\0`,
   chain length (u8), chain bytes, group ID, five equal-power validator
   public keys sorted lexicographically by unsigned bytes, slot count
   (u8), then the original slots in ascending handle order. Each contributes
   handle, five sorted initial labels, then owner, current, next and
   cancellation public keys in that role order. Initial epochs are fixed
   at one by this version. This digest binds the lab configuration only.
   The complete CometBFT genesis still needs independent authentication.
2. Encode ASCII `DHAS`, version byte 1, the fixture digest, height (u64),
   slot count (u8), then each current slot in ascending handle order.
   Each record contains handle, K/R/A (three u32), five sorted labels,
   current authority, status byte and operation ID. OPEN uses 0 and
   32 zero bytes. REPLACED uses 1 and CANCELLED uses 2, both followed
   by the accepted operation ID. Size is 46 + 269 bytes per slot
   (315 bytes for one slot, 17,262 bytes for 64).
3. AppHash is SHA-256 over ASCII `DecentralHost/ABCI/lab/app-hash/v1\0`
   followed by the full DHAS encoding. Height zero is the initial model.
   Empty blocks advance height. Equal states at the same height under
   the same fixture hash identically regardless of rejected transactions
   or independent operation ordering. This does not commit transaction
   history, prove freshness or provide a compact membership proof.

Run `cargo test --locked --offline --test abci_state hash_tests`.
The [reference case](../tests/abci_state/hash_tests.rs) at height 10
replaces X with operation 6 and cancels Y with operation 9.
The 584-byte state must produce AppHash
`bf06b550b04ea90447219e3595f63014795d5d2ac2cba7a098b7f41bfdef4847`.

## Offline first-block checkpoint command

The [node command](../src/consensus/durable.rs) uses the single-slot pins,
genesis and transaction files described above. Run in a private, trusted
directory outside the repository. Use synthetic data only.

```text
demo-dhax-checkpoint save <pins.txt> <genesis.txt> <new-directory> <block-id-hex> <apphash-hex> <transaction.dhax>
demo-dhax-checkpoint check <pins.txt> <genesis.txt> <existing-directory> <block-id-hex> <apphash-hex>
```

Both hashes must be exactly 64 hexadecimal digits. Use an independently
retained nonzero synthetic block ID and the expected first-block AppHash
from the preview. Neither hash establishes consensus finality. The block
ID is supplied by the caller and is outside the transaction signature.

Save validates the operation and expected AppHash before creating a new
directory. It writes genesis and then atomically replaces the checkpoint
with height one. It never reuses a directory. An interrupted save may
leave a directory with no checkpoint, genesis or height one. Preserve it
for inspection. Check requires the original trusted inputs and compares
the entire reconstructed height-one checkpoint without the transaction.
It does not initialize, repair or reset a directory. Both commands keep
the live replica store untouched. Keep the writer lock marker in place.

Run `cargo test --locked --offline --test abci_auth cli::checkpoint` for
the separate-process CLI tests.

## Sequential offline checkpoints

Use one private lab directory and the same trusted pins and genesis files
throughout. The earlier save and check commands still target height one.
The sequential commands accept these positional arguments.

```text
demo-dhax-checkpoint init <pins> <genesis> <new-directory>
demo-dhax-checkpoint check-at <pins> <genesis> <directory> <height> <block> <apphash>
demo-dhax-checkpoint preview-next <pins> <genesis> <directory> <height> <block> <apphash> <new-block> <payload>
demo-dhax-checkpoint advance <pins> <genesis> <directory> <height> <block> <apphash> <new-height> <new-block> <new-apphash> <payload>
```

- Init creates height zero. Retain the printed AppHash separately.
  The genesis block ID is 64 zeros. Every other block ID is nonzero
  and must differ from its immediate predecessor. IDs and AppHashes
  are 64 hexadecimal digits. Heights use canonical unsigned decimal.
- Supply the independently retained current height, block ID and AppHash
  on every subsequent call. Check-at validates that head against disk.
  Replacing both the external reference and the checkpoint with a
  consistent older pair cannot be detected by this lab.
- Payload is either the literal `--empty` or one raw transaction file.
  Preview-next computes the candidate AppHash without publishing.
  Advance reopens the current head under lock and executes the same
  inputs again. It requires the exact next height, successful transaction
  codes and the expected new AppHash before publication. A rejected
  operation cannot silently become an empty block.
- The one-slot model is terminal after replacement or cancellation.
  Empty blocks may continue. These commands do not track all historical
  block IDs, prove consensus finality or activate live replica changes.

Run `cargo test --locked --offline --test abci_auth --test abci_state dhac_sequence`
to check the new process and store paths. The CLI tests pin SHA-256
vectors calculated separately in Go for genesis, an empty first block,
a replacement at height two and an empty third block.

## Experimental DHAC v1 local checkpoints

The [checkpoint store](../src/consensus/machine/checkpoint.rs) is a lab
wrapper for a single synthetic group in a trusted private directory.
The application creates a fresh directory exclusively. Existing stores
require explicit reopen. Cooperating writers hold an exclusive OS lock on
a persistent marker that must never be unlinked during use.

The only accepted snapshot is `state.dhac`. Concatenate ASCII DHAC,
version byte 1, the 32-byte synthetic last block ID (zero at height zero),
32-byte AppHash and complete DHAS v1 bytes including height. Exact size
is 115 + 269 times the trusted slot count, at most 17,331 bytes.
The block ID is an independent caller input, outside the AppHash.

Reopen requires the original fixture and an independently trusted tuple
of height, block ID and AppHash. Rebuild only reachable slot shapes from
that fixture, then compare the recomputed head and every re-encoded byte.
No fallback to temporary files or automatic reset. A full rollback of
both the file and external tuple is undetectable. This mechanism neither
supplies a trusted tuple nor proves the signed history.

Each commit checks the old file, executes one consecutive block, syncs
a temporary file in the same directory, replaces the snapshot, syncs
the file and (on Unix) the directory, and checks the published bytes.
An error consumes the handle. If publication was ambiguous, reconcile
against independent evidence before reopening. Never guess which head
won or automatically retry a write. Process exit may leave ignored
temporary files. No hostile filesystem or power-loss guarantee is made.

Run `cargo test --locked --offline --test abci_state checkpoint_tests`.
The [tests](../tests/abci_state/checkpoint_tests.rs) exit child processes
immediately before and after replacement, check the expected old or new
head, resume execution and reject replay. This does not implement the
CometBFT restart handshake, history synchronization or automatic failover.

## Restart decision model for CometBFT v0.38.27

The [offline planner](../src/consensus/recovery.rs) models a fresh
chain with initial height 1. CometBFT owns replay. The model describes
the expected calls and never sends transactions, reads a live node
database or instructs an application to replay on its own.

Use A for the independently reopened application height, S for CometBFT's
persisted state height, B for its last stored block and L for its oldest
retained block. Heights are nonnegative signed 64-bit values. The empty
store uses B = L = 0. Otherwise require 1 <= L <= B, A <= B,
A >= L - 1 and B equal to S or S + 1. The model rejects inconsistent
inputs before selecting work. When A = 0 expect InitChain first, including
after restart at genesis. Check the original fixture and return its
initial AppHash without reinitializing an existing store.

| Condition | Application replay through S | Extra block B |
| --- | --- | --- |
| B = S, A = S | None | None |
| B = S, A < S | A + 1 through S | None |
| B = S + 1, A <= S | A + 1 through S if behind | Real application |
| B = S + 1, A = B | None | Engine uses saved FinalizeBlock response |

The final row covers a crash after application commit but before the
engine saved its state. Verify the tip block hash against the DHAC block
field. For this fresh lab require a matching retained response height
and AppHash. Do not model the legacy upgrade fallback for absent hashes.
The response summary here cannot validate transaction results or
substitute for the complete retained response required by CometBFT.
When A = S compare block hash and AppHash independently. When A < S
the historical application pin is an external prerequisite. A range
alone cannot establish availability or authenticity of intermediate
blocks. An actual integration must check each block and reconcile the
resulting state before declaring success.

The ABCI Info response carries durable application height and AppHash.
The extra block hash, retained history and engine state in this model
are fixture inputs, unavailable from Info alone. FinalizeBlock supplies
the decided block hash and height. Commit has an empty request, so a
local session binds it to a single pending execution and exposes the
new height via Info only after successful publication. An ambiguous I/O
failure must halt that session and require reconciliation.

References at the pinned release:
[handshaker](https://github.com/cometbft/cometbft/blob/v0.38.27/consensus/replay.go),
[block execution](https://github.com/cometbft/cometbft/blob/v0.38.27/state/execution.go),
[ABCI messages](https://github.com/cometbft/cometbft/blob/v0.38.27/proto/tendermint/abci/types.proto).

Run `cargo test --locked --offline --test abci_state recovery_tests`.
The [tests](../tests/abci_state/recovery_tests.rs) cover replay ranges,
pruning, conflicting inputs and a reopened synthetic checkpoint. No
automatic restoration or live handshake is implemented by the planner.

## Local ABCI lifecycle model

The [session](../src/consensus/session.rs) owns a newly provisioned
or independently reopened DHAC store. Calls are serialized. These are
Rust methods on synthetic inputs. The read-only subset, InitChain, CheckTx and
proposal and execution methods have separate socket tests. There is no running CometBFT instance.

- Info returns the last published height and AppHash, including while
  another block is pending. A halted session returns an error.
- At height zero InitChain must succeed before execution. It accepts
  initial height 1, the pinned chain, five distinct equal-power keys
  (power 1 each) and matching decoded fixture entries. Repeating a
  matching request at zero is safe. A positive-height reopen skips init.
  The local method accepts decoded inputs. The separate wire handler
  below pins the time and consensus parameters for one test profile.
- FinalizeBlock accepts one consecutive height, a nonzero 32-byte block
  hash distinct from the previous one and a bounded transaction list.
  It runs the state machine once on private in-memory state, returning
  ordered codes and the candidate AppHash. The previous disk image stays
  authoritative. Dropping this session discards the candidate.
- Commit takes no block arguments. It checks the prior image, publishes
  the pending state through DHAC, then advances Info and returns retain
  height zero. No transaction is re-executed during Commit.

Errors during InitChain, FinalizeBlock or Commit halt the session. Drop it to release
the lock and reconcile externally before reopening. In-bounds invalid
transactions instead return code 1. Publication can precede a lost
acknowledgement. Never assume that a missing reply means the write failed.

Run `cargo test --locked --offline --test abci_state session_tests`.
The [tests](../tests/abci_state/session_tests.rs) include a subprocess
exit after replacement before acknowledgement. The parent supplies an
independently computed expected head. Real trust bootstrap, crash
reconciliation with CometBFT and power-loss durability remain open.

## Advisory admission and proposal simulation

The [local proposal methods](../tests/abci_state/proposals.rs) do not
publish state. Wrong-phase preview calls return an error without altering
a pending commit. This experiment serializes calls and assumes already
decoded input. It has no network allocation limits or concurrent mempool.

- CheckTx uses the same policy for new transactions and rechecks. Validate
  independently at the next durable height. While FinalizeBlock is pending,
  use the saved durable slots and immutable role pins. Return code 0 or 1
  without reserving a slot. A future-height operation may need resubmission.
- PrepareProposal considers only the first 64 candidates in input order,
  limiting verification work to 192 signatures. Skip malformed, conflicting
  and over-budget transactions without consuming space or changing the
  scratch roster. Keep the original bytes. The bounded prefix can starve
  later candidates if a caller repeatedly supplies an invalid prefix.
  This lab does not implement fair selection or mempool eviction.
- Count raw payload against 48 KiB. Separately charge MaxTxBytes for each
  selected transaction including the protobuf field tag and length varint
  used by [CometBFT v0.38.27](https://github.com/cometbft/cometbft/blob/v0.38.27/types/tx.go).
  For the current DHAX sizes that adds three bytes per valid transaction.
  A negative budget is an input error. A zero budget yields an empty list.
- ProcessProposal checks the complete supplied list at the next height.
  Reject any invalid transaction or envelope without truncation. The
  engine checks its own block budget. Its ProcessProposal request carries
  no MaxTxBytes parameter. Neither preview is available during a pending
  commit. FinalizeBlock always re-executes from committed state.

Run `cargo test --locked --offline --test abci_state proposal_tests`
for the [proposal tests](../tests/abci_state/proposal_tests.rs).

## One-shot ABCI Info against a saved checkpoint

```text
demo-dhax-checkpoint abci-info <pins> <genesis> <directory> <height> <block> <apphash>
```

Use the same trusted lab inputs and external head as check-at. The
[node endpoint](../src/consensus/info.rs) opens the existing store under
its exclusive lock before printing `ABCI_INFO 127.0.0.1:<port>`. Run on a
trusted host only. Any local process could claim this unauthenticated
connection. The ephemeral listener accepts one client and closes. The
accept and request reads share a ten-second deadline.

Send one canonical CometBFT v0.38.27 Info followed by Flush on the same
socket. Each request is limited to 4096 bytes. Both replies are buffered
until the pair passes validation and the checkpoint is rechecked against
the locked snapshot. The endpoint sends the durable height, AppHash and
application version 1, then allows up to one second for peer disconnect.
It cannot initialize a chain, admit transactions or commit blocks.
Do not start a full engine against this single-connection endpoint.

Run `cargo test --locked --offline --test abci_auth abci_info`. A separate
one-off Go socket client using proxy.RequestInfo also checked a height-one
response. The Rust suite does not require that client or a Go installation.

## One-shot InitChain against a pinned genesis

```text
demo-dhax-checkpoint abci-init <pins> <genesis> <directory> 0 <zero-block> <genesis-apphash>
```

Use the checkpoint created by init, 64 zero digits for the block ID and
the separately retained genesis AppHash. The command refuses later
heights before listening. It announces `ABCI_INIT 127.0.0.1:<port>` for
a single InitChain and Flush batch with the same trusted-host requirement
and bounds as abci-info. Never send live tenant data.

The [shared decoder](../src/consensus/init_chain.rs) checks the canonical
request, initial height one, fixed lab time and consensus parameters,
exact compact DHAS app state and five Ed25519 validators with unit power.
The CLI checks the chain ID and compares the sorted keys to the local
validator set. The checkpoint must still match before either reply is
sent. InitChain returns the pinned genesis hash. It cannot create a
store, replace pins or persist a session. The full validator handshake
still runs only in the multi-connection test harness.

Run `cargo test --locked --offline --test abci_auth abci_init`. The tests
include a Go-generated request vector. A separate local CometBFT v0.38.27
Go socket client checked the response without starting a validator.

## One-shot transaction admission and proposal decisions

```text
demo-dhax-checkpoint abci-check <pins> <genesis> <directory> <height> <block> <apphash>
demo-dhax-checkpoint abci-proposal <pins> <genesis> <directory> <height> <block> <apphash>
```

Both commands require the independently pinned head of an existing
checkpoint at a positive height with a representable successor.
They share the local-only, unauthenticated single-client limits of
abci-info. The first stdout line starts with ABCI_CHECK or ABCI_PROPOSAL.
Send one request and Flush. Each invocation verifies the saved state
again before releasing either reply. Neither command reserves a slot,
enqueues transactions, commits a block or starts a validator.

- [CheckTx](../src/consensus/check_tx.rs) evaluates NEW and RECHECK
  against the next height. An invalid transaction receives code one.
  Invalid framing or an unknown mode closes the connection without a
  decision. The request cap is 4096 bytes.
- [PrepareProposal and ProcessProposal](../src/consensus/proposal_wire.rs)
  accept frames up to 65536 bytes. Prepare selects valid transactions in
  order under the supplied budget. Process evaluates the entire proposal
  against the original state. A conflict rejects that proposal even when
  Prepare could have selected a valid subset.

Run `cargo test --locked --offline --test abci_auth abci_admission`
for the grouped CLI checks. A separate local CometBFT v0.38.27 Go socket
client also exercised all three methods. No Go installation is required
for the grouped Rust tests.

## One pinned ABCI block in the node CLI

```text
demo-dhax-checkpoint abci-serve <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash>
```

Use a disposable synthetic checkpoint on a trusted machine. Supply both
heads independently. The server verifies the current checkpoint before
printing `ABCI_SERVER 127.0.0.1:<port>`. Connect four sockets within ten
seconds and close all four after the exchange. Each has a 35-second
per-I/O timeout and a limit of 256 frames. One socket can remain idle.
At height zero send InitChain on the consensus connection first.

FinalizeBlock requires the declared successor height and block ID, all
successful transaction results and the exact computed AppHash. The ID
is supplied by the caller. The application cannot reconstruct the full
block or verify validator votes. Local clients are unauthenticated.
This mode does not start validators or activate replicas.

Until Commit, Info and CheckTx still see the previous checkpoint.
Commit publishes once. A successful process exit requires the expected
next head on disk. A lost reply or another socket error can occur after
publication. Preserve the directory and reconcile before deciding what to do.

### Inspect an uncertain Commit

After the server exits, pass the same two independent pins used at startup.

```text
demo-dhax-checkpoint reconcile <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash>
```

The command holds the writer lock while verifying one image against the
two alternatives. It never writes the checkpoint or resubmits a block.
Both matches exit successfully. Read the label before acting.

- `matches-next` means the pinned successor is on disk. Do not replay it.
- `matches-prior` means the previous image is on disk. Check independent
  engine history before any retry. A restored older file can also match.
- A nonzero exit leaves the outcome unresolved. Preserve the files and
  investigate lock contention, mismatched pins or damage.

Only the matched head is verified. This cannot prove history, quorum
or the absence of rollback. Use check-at when exactly one head is valid.

Run `cargo test --locked --offline --test abci_auth --test abci_state dhac_reconcile`.

Run the admission and one-block CLI tests together with
`cargo test --locked --offline --test abci_auth --test abci_state -- abci_admission abci_server`.

### Export a stopped engine summary

The optional [Go helper](../tools/dhre-export/main.go) targets the
CometBFT v0.38.27 GoLevelDB layout. It uses a separate module with
Go 1.25 or newer. Only abci-resume-db invokes it from the Rust node.
Build from the repository root in PowerShell with a trusted Go toolchain.

```powershell
$env:DH_DHRE_EXPORT = Join-Path $env:TEMP ("dhre-" + [guid]::NewGuid() + ".exe")
go -C tools/dhre-export test -mod=readonly ./...
go -C tools/dhre-export build -mod=readonly -o $env:DH_DHRE_EXPORT .
```

Use a trusted private directory from a stopped, disposable lab node.
Keep the engine stopped throughout export. Pass the data directory
containing both blockstore.db and state.db, plus the independently known
chain ID. Use a fresh output path outside the data directory. For example,
with the lab data directory in $data and output path in $summary:

```powershell
$lines = & $env:DH_DHRE_EXPORT $data dh-state
if ($LASTEXITCODE -ne 0) { throw "Engine export failed" }
[IO.File]::WriteAllLines($summary, [string[]]$lines, [Text.UTF8Encoding]::new($false))
```

The exporter opens existing stores read-only, checks the tip header hash
and matches the engine state to that tip or its direct predecessor.
A retained result at the previous state height produces response=none
when the tip is one block ahead. Only a response for the tip can supply
its AppHash. The summary contains no transactions or keys. It does not
verify signatures, block parts, quorum, freshness or the authenticity of
the source directory. Keep both application pins independent of this file.

The opt-in test below uses five fresh engines on one host. Set DH_COMETBFT
to the trusted executable as in the validator lab. The test stops all
engines and checks each export against independently reopened DHAC state.

```powershell
cargo test --locked --offline --test abci_state network_engine_summary -- --ignored --nocapture
```

### Verify one historical head with a fixed validator set

Build the helper as above. This separate mode reads only the stopped
lab blockstore. Provide the expected chain ID, positive decimal height H,
block hash and AppHash at H, and five distinct trusted Ed25519 public keys.
Use 64 hex digits for each hash and key. Use the original validator keys,
not replica labels, peer IDs or keys from the database under inspection.

```text
dhre-export --verify-head DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4
```

All five validators must have unit voting power. Key order is immaterial.
The helper checks the header hash at H+1, the link to BLOCK, APP in that
header, both validator hashes, and the seen commit for the complete H+1
block ID using CometBFT v0.38.27 VerifyCommit. At least four validators
must sign that block. Every present signature must verify. Missing or
pruned H+1 metadata or seen commit fails closed, even if the state store
reports H as committed. A two-block run can therefore authenticate height
one only. To check a replacement executed at height two, a lab must also
produce a signed third block.

Success emits one DHHEAD1 line. Errors emit no report. This is a historical
quorum check under an externally trusted static set. It does not establish
freshness, validate a changing roster of validators, prove an individual
slot without a separate state check, or authorize writer activation.
Keep the database local and trusted as a file format. No remote database
ingestion is supported. The DHRE1 recovery path does not consume DHHEAD1.

### Signed tip checks for supervised runs

Rebuild the helper and pin its new digest before using the managed proof
modes. They require a separate report format and never fall back to a
historical report.

```text
dhre-export --verify-tip-head DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT
dhre-export --verify-offline-tip-head DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT
```

The supervisor supplies the common final block hash and height observed
by the participating applications. SIGNED_HEIGHT must be canonical decimal
H+1. The blockstore index must have a valid retained range ending exactly
there. Under the same read lock the helper checks the signed block ID
against SUCCESSOR and performs the usual quorum checks. The offline mode
additionally requires the absence of KEY4 and commit votes from every
other key. DHTIP1 and DHFOURTIP1 echo the signed height and hash.

A later tip makes an otherwise valid old proof ineligible for these runs.
Historical checks remain available through `--verify-head` and
`--verify-offline-head` (the latter takes SUCCESSOR without SIGNED_HEIGHT).
The tip check is relative to independent local observations. It cannot
detect simultaneous rollback of the trusted pins and stores, determine
network-wide freshness or prevent reuse of the same proof at the same tip.

```text
go -C tools/dhre-export test -mod=readonly -run TestPinnedTip -count=1
go -C tools/dhre-export test -mod=readonly -run TestVerifyHead -count=1
```

### Persistent observation of consecutive signed tips

The optional standalone helper can retain an independently verified
application height across process exits. Use the same absolute ANCHOR
directory on each run, under a private trusted parent outside all engine
homes. DATA points to a stopped database. The inputs following ANCHOR
are exactly those of `--verify-tip-head`.

```text
dhre-export --init-tip-anchor ANCHOR DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT
dhre-export --advance-tip-anchor ANCHOR DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT
dhre-export --check-tip-anchor ANCHOR DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT
```

* Initialize once at an independently chosen trusted tip. Initialization
  requires a new directory. Never initialize automatically after failure.
* Advance only from H to H+1 under the same chain and fixed validator set.
  The new BLOCK must equal the previously signed SUCCESSOR. Each call
  requires a newly verified signed header one height beyond the application.
  No skipping, duplicate advancement, historical fallback or implicit reset.
* Check re-verifies the proof and requires exact equality with the saved
  observation. Use it after an uncertain acknowledgment. Successful checks
  emit DHACHECK1. Successful writes emit DHASAVE1 after reopening the file.

The fixed-size DHA1 record in head.bin binds the chain digest, validator
hash, application height, block ID, AppHash and successor hash. A SHA-256
checksum detects accidental damage. Writers use an exclusive writer.lock
directory and sync a temporary file before same-directory replacement.
A crash can leave a lock or incomplete initialization. Preserve the
directory and investigate independently. No automatic unlocking or
power-loss guarantee is provided. Directory sync is skipped on Windows.

This guards against rollback of engine data while the separate local
record remains trusted. An attacker who can replace that record or roll
back both locations defeats this protection. The managed labs generate
new validator keys on each run and do not share an anchor. The helper
does not authorize a writer or activate a replica.

```text
go -C tools/dhre-export test -mod=readonly -run '^TestAnchorRestart

```text
demo-dhax-checkpoint abci-resume-db <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash> <absolute-helper-path> <stopped-data-directory>
```

Use the matching helper built from this revision. The executable runs
with the caller's permissions. Supply a trusted absolute path to the
binary, with the .exe extension on Windows. Do not use a wrapper.
The node does not verify the binary's provenance. Keep the engine
stopped until the command exits or the ABCI listener is announced.

The node sends the data path, chain ID from the pins, previous block ID
and previous AppHash as arguments. The helper also checks the previous
head against the tip header when engine state is already at the tip.
The node waits up to 15 seconds for the helper process to exit and reads
at most 513 bytes to enforce the 512-byte limit. A failed export,
malformed summary or conflicting pin stops startup without a listener.
There is no intermediate file or fallback to an old summary.
The same one-block recovery decisions below apply. This command does
not start CometBFT, repair databases or establish quorum.

To run the grouped recovery checks from the repository root:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --nocapture dhac_reconcile dhac_restart
```

The opt-in combined_db_recovery test builds the helper in a temporary
directory and passes both executable paths to Go. The Go tests use
synthetic LevelDB records and real ABCI frames. Cargo offline mode
does not control Go downloads. Provide Go 1.25+ on PATH and cached
modules or Go proxy access. No running engine or existing node data
is needed.

### Restart a one-block session

```text
demo-dhax-checkpoint abci-resume <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash> <engine-summary>
```

This opt-in lab command uses the same pins as abci-serve and a trusted
summary from a stopped engine. It does not read or repair CometBFT databases.
Use a private synthetic fixture and a consistent snapshot. The application
cannot authenticate the summary or detect a coordinated rollback.

Supply at most 512 bytes of UTF-8 in this order. Heights are canonical
unsigned decimal values within the signed 64-bit range. IDs and hashes
contain exactly 64 hexadecimal digits.

```text
DHRE1
base=<oldest retained height>
stored=<last stored height>
tip=<last stored block ID>
state-height=<persisted engine state height>
state-block=<persisted engine state block ID>
state-apphash=<persisted engine state AppHash>
response=none
```

For a retained tip response replace the final line with
`response=<height>,<AppHash>`. The stored tip must match the pinned next
height and ID. Engine state must match one complete supplied head. The
summary only describes a retained response for this tip. Any supplied
response must match the target height and AppHash.

| Application | Engine state | Result |
| --- | --- | --- |
| Prior | Prior or next | Keep the lock and serve one missing block over ABCI |
| Next | Next | Print `already-aligned` without binding |
| Next | Prior | Require matching response metadata and print `engine-needs-saved-response` without binding |

On the serving path the engine still drives replay, including InitChain at
height zero. Use the same four connections and limits as abci-serve.
Neither no-listener result executes transactions. The saved-response
result indicates outstanding engine work even on exit code zero. CometBFT
needs its complete retained response to finish recovery. The summary
cannot replace it. Missing required data or contradictions fail before
opening the port. Never fall back to a fresh store after failure.

Run `cargo test --locked --offline --test abci_auth --test abci_state -- dhac_reconcile dhac_restart`
for both recovery stages.

## Isolated socket transport probe

The [Cargo example](../examples/dh_abci_probe.rs) is a first wire
compatibility check, separate from the stateful session. The shared transport uses the already
locked prost 0.14.6 as a regular dependency. The default node command
does not start an ABCI listener.

```text
cargo test --locked --offline --example dh_abci_probe
cargo run --locked --offline --example dh_abci_probe
```

The example binds an ephemeral IPv4 loopback port, connects its own
client, checks the peer endpoint and closes the listener. It exchanges
a fixed Echo and Flush batch, checks both replies and exits. No validator
credentials, existing DH state or CometBFT process are required.

The v0.38.27 [ABCI messages](https://github.com/cometbft/cometbft/blob/v0.38.27/proto/tendermint/abci/types.proto)
use different field numbers for requests and replies. The
[Go writer](https://github.com/cometbft/cometbft/blob/v0.38.27/libs/protoio/writer.go)
prefixes each protobuf payload with its unsigned varint length. The probe
requires minimal lengths, a 1–4096 byte payload and exact re-encoding
for this limited message subset. Its tests use Go WriteMessage vectors
including UTF-8 and a multi-byte length. Unsupported requests fail
closed. No listening service or general protobuf compatibility is implied.

This limit is for the probe only. Before a live engine test, define bounded
decoding for the larger ABCI envelopes, map the other methods, coordinate
multiple connections and keep uncommitted state private. Never pass this
self-test executable to CometBFT as a working proxy application.

## Session-backed Info over loopback

The [shared frame handler](../src/consensus/transport.rs) provides
Echo, Flush and an optional Info callback. The standalone Cargo example
still rejects Info because it has no session. The test target wires the
callback to the durable view of [Session](../src/consensus/session.rs).
It borrows the session immutably. State-changing requests are rejected.

This v0.38.27 lab expects ABCI 2.0.0, block protocol 11 and P2P protocol
8. The engine version string is informational. These fields do not
authenticate a peer. An empty RequestInfo or incompatible version fails
the probe policy. The client must discard a failed connection. The
session itself is unchanged by malformed read-only requests.

The response carries synthetic application version 1, the committed
height and the 32-byte DHAS AppHash. The lab version is a test constant
and does not authorize an upgrade. Height zero uses protobuf's omitted
default. A halted session cannot serve Info. No pending state, block ID,
private keys or slot metadata are included in the response.

Run `cargo test --locked --offline --test abci_state info_tests`.
The [tests](../tests/abci_state/info_tests.rs) use a v0.38.27
`proxy.RequestInfo` request and a reference response serialized with
Go `abci/types.WriteMessage`. They exercise Info followed by Flush on
an ephemeral loopback socket, fragmented reads and reopening a committed
checkpoint. There is no persistent server or live validator handshake.

## Pinned InitChain exchange over loopback

The [consensus handler](../src/consensus/init_chain.rs) accepts one
bounded InitChain frame on an explicitly selected path. The read-only
handler continues to reject it. A caller must supply independently trusted
slot entries. Neither the message nor the peer can enroll role keys.

This synthetic profile uses initial height 1, chain `dh-state` in the
reference test, Unix time 1700000000 UTC and the exact encoded default
consensus parameters from CometBFT v0.38.27. Compare the embedded time
and parameter bytes directly without applying local defaults. Require
five Ed25519 keys with unit power. Rebuild the fixture with the local
entries and compare its initial AppHash against the durable genesis view.
Validator order is immaterial. The exact application state bytes must
be compact ASCII JSON of the form `{"dhas_v1":"<64 lowercase hex digits>"}`
using that independently derived height-zero hash. Other formatting is
rejected. This profile does not parse or authenticate a full genesis file.

The response contains only the initial AppHash, without validator or
consensus parameter updates. Flush is separate. A failed initialization
exchange, including a failed response write, halts this session and
requires explicit reopen. Initialization never rewrites the checkpoint.

Run `cargo test --locked --offline --test abci_state init_chain_tests`.
The [reference vectors](../tests/abci_state/init_chain_tests.rs) use
CometBFT v0.38.27 Go validator ordering and message serialization. They
test a local socket pair, not a live consensus connection. Fresh generated
genesis files are not automatically compatible. A future configuration
loader must independently verify the expected profile before accepting it.

## CheckTx on the laboratory mempool connection

The [CheckTx handler](../src/consensus/check_tx.rs) accepts one
bounded frame at a time. Request tags 8 and 2 select CheckTx and Flush.
Response tags 9 and 3 carry their replies. The shared 4096-byte frame
limit still applies. Flush drains buffered responses in request order.
There is no persistent listener, concurrent dispatch or local queue.

Both NEW (0, omitted on the wire) and RECHECK (1) call the same read-only
admission method. A well-framed invalid transaction returns code 1 with
no diagnostic fields. Success returns code 0. No result reserves a slot.
While a block is pending, admission still uses the last published slots
and the following height. After Commit, rechecking a consumed slot fails.

An unknown mode, noncanonical envelope, unexpected method, incomplete
frame, unavailable session or I/O error fails the exchange. Discard the
connection on error. A failed reply cannot change application state.
This strict subset targets the pinned Go encoder. It does not claim
compatibility with arbitrary protobuf encodings.

Run `cargo test --locked --offline --test abci_state check_tx_tests`.
The [tests](../tests/abci_state/check_tx_tests.rs) compare SHA-256
digests of four complete frames against independently signed Go fixtures.
The fixtures use synthetic slot X, first height 1, last height 11,
operation 6 for REPLACE and 9 for CANCEL. Go crypto/ed25519 signs each
role and CometBFT v0.38.27 abci.WriteMessage serializes both modes.
A separate loopback test sends several requests followed by Flush.

## Proposal exchanges on the lab consensus connection

The [proposal handler](../src/consensus/proposal_wire.rs) decodes
PrepareProposal and ProcessProposal from the pinned v0.38.27 schema.
The caller selects this path and handles Flush separately. There is no
persistent server, method dispatcher or live engine connection here.

The unsigned length prefix permits 1–65,536 payload bytes on this path,
including all protobuf overhead and engine metadata. Execution uses the same limit.
Read-only, InitChain and CheckTx retain their 4096-byte cap. Reject invalid lengths before
allocating the frame. Prost decodes repeated fields within that bound
before application limits are applied. Decoded memory may exceed the
frame size. This profile cannot carry arbitrary engine evidence volumes.

PrepareProposal evaluates only the first 64 candidates, respects the
engine's encoded transaction budget and returns original selected bytes.
ProcessProposal never accepts a truncated prefix. A 65th transaction
is sufficient to reject the list. A validly framed but inadmissible
proposal returns REJECT (2). All transactions must pass for ACCEPT (1).
Malformed envelopes and unavailable phases fail the exchange without
a decision. Discard the connection on error.

Commit metadata, time and evidence are opaque embedded bytes.
The lab checks presence of commit and time, address and hash lengths,
and exact outer protobuf re-encoding. It does not validate nested engine
data, authenticate proposers or verify block hashes. Neither call changes
the durable or pending state. FinalizeBlock must still verify execution.

Run `cargo test --locked --offline --test abci_state proposal_wire_tests`.
The [tests](../tests/abci_state/proposal_wire_tests.rs) include signed
Go reference vectors for competing REPLACE and CANCEL requests, a TCP
PrepareProposal to ProcessProposal exchange, encoded budget boundaries,
a three-byte frame length and rejection without state changes.

## FinalizeBlock and Commit on the lab consensus connection

The [execution handler](../src/consensus/execution_wire.rs) accepts
one bounded v0.38.27 frame on a dedicated, serialized path. It requires
an initialized session. The caller still selects the handler and handles
ABCI Flush separately. There is no live validator connection or persistent
listener in this increment.

- FinalizeBlock (request 20, response 21) runs independent execution at
  the next height. Every transaction has an ordered result, including
  empty protobuf messages for successful code-zero results. Field 5
  carries the candidate AppHash. No validator or consensus parameter
  updates are emitted. Info and the checkpoint retain the prior state.
- Commit (request 11, response 12) requires an empty nested message and
  exactly one pending block. The response is written only after DHAC
  publication and readback. Retain height zero is omitted on the wire.
- The 65,536-byte frame limit is separate from application block limits.
  Re-encoding checks the outer envelope. Embedded commit metadata, time
  and evidence stay opaque. A supplied block hash is not a verified
  consensus proof. This path assumes an independently trusted engine.

Each execution reply drains its writer immediately. A decoding, lifecycle,
storage, write or drain failure halts the session. Drop the handle and
reconcile independently before reopening. Losing a FinalizeBlock reply
before Commit leaves the prior checkpoint. Losing the Commit reply can
leave a new durable checkpoint. Even a successful local flush cannot prove
peer receipt. Do not retry Commit on the basis of a missing response.

Run `cargo test --locked --offline --test abci_state execution_wire_tests`.
The [tests](../tests/abci_state/execution_wire_tests.rs) cover TCP and
Flush, invalid ordering and framing, a full 64-transaction block, and
injected output failures. Go reference vectors use height 10, replacement
X twice and cancellation Y. The result codes are 0, 1, 0 with the same
AppHash as the independent DHAS reference case.

## Shared session on loopback

The [shared server](../src/consensus/server.rs) binds 127.0.0.1 on an
ephemeral port. It accepts a configured one to four connections with a
ten-second accept deadline, then drops the listener. The small test harness uses
ten-second socket timeouts and stops at 256 frames. These are per-I/O
limits, not a total session deadline. Each frame is read before locking
the session and the reply is sent after unlocking it.

Echo and Flush leave the connection role open. The first other request
selects query (Info), mempool (CheckTx) or consensus (InitChain, proposal
and execution). One connection owns consensus for the entire run. A
consensus error or disconnect with a pending block halts the session.
Reconcile from durable storage before starting a new run.

Use synthetic fixtures on a trusted host only. Any local process could
claim a connection. There is no client authentication, snapshot support,
reconnection or production listener. A separate one-off CometBFT v0.38.27
Go socket client exercised four connections through height one, with Echo
on the spare connection. That client is outside the Rust suite. This check
did not start a validator or establish consensus.

Run `cargo test --locked --offline --test abci_state server_tests`.

## Node-managed five-validator lab

```text
demo-dhax-checkpoint abci-validator-lab <pins.txt> <labels.txt> <absolute-cometbft-path> <executable-sha256> [replacement.dhax | (--prove-replace | --prove-offline-replace | --prove-replay-replace | --prove-rejoin-replace) replacement.dhax <absolute-dhre-export> <helper-sha256> | --catch-up-replace replacement.dhax cancellation-probe.dhax | --checked-rejoin replacement.dhax cancellation-probe.dhax <absolute-dhre-export> <helper-sha256> | (--cancel | --offline-cancel | --catch-up-cancel) cancellation.dhax [probe.dhax]]
```

This opt-in experiment creates five temporary engine homes on one trusted
host. Use only public synthetic pins, a private temporary directory and a
trusted, immutable CometBFT v0.38.27 executable. Supply its independently
verified SHA-256 digest in hex. The labels file contains exactly the five
ordered `label=` lines from the one-slot genesis format. Do not include
validator keys. The command accepts no existing engine home or DHAC path.

Each engine generates a fresh identity. The node collects public keys and
peer IDs, builds one genesis with unit voting power and reserves separate
loopback endpoints. Peer exchange, UPnP and RPC are disabled. The validator
set changes on every run, so the resulting AppHash can also change.
Without a transaction the run stops at the first empty block.

With a signed synthetic DHAX replacement the supervisor first verifies
the three role signatures, previous roster, epochs and validity at height
two. It reads the file once before starting any engine. Each application
receives the same bytes. PrepareProposal selects an empty first block
and then the replacement within the engine's byte budget. ProcessProposal
and FinalizeBlock require the exact planned transaction list at each
height. This exercises an application-supplied proposal, without RPC
submission or mempool propagation. The positional replacement mode stops at height two.

The `--prove-replace` mode extends the plan by exactly one empty third
block. Supply a trusted immutable absolute path and SHA-256 digest for
the Go helper built above. The supervisor checks the digest before
starting the lab and again before verification. Each application reports
the head it published at height two before processing the successor.
All five reports must agree and match the AppHash from independent local
execution of the signed replacement. The successor changes the height-bound
AppHash while preserving the replacement slot. No fourth block is allowed.

Once the engines have stopped and the five height-three checkpoints
have reopened successfully, the supervisor invokes `--verify-tip-head` on
each blockstore with the original five validator keys and the agreed
height-two block hash and AppHash plus the common third block hash and height. Each call has a 15-second deadline
and a 512-byte output limit. All five DHTIP1 reports must match the
requested head and agree on the validator hash. Any failure suppresses
the success report. The output names the authenticated height **two**.
The signed third header authenticates the preceding state. Its own
post-execution state would need a further signed successor.

This checks a historical state under fixed local trust. Five copies of
the evidence describe one quorum. The experiment provides no freshness
guarantee, standalone slot proof, physical host separation or writer rights.

Use the explicit `--cancel` form for a cancellation signed by the pinned
cancellation authority. A positional replacement file still requires
the three replacement signatures. The same empty first block and exact
height-two proposal rules apply. Cancellation advances the authorization
epoch to two and leaves the roster, replica epoch and authority unchanged.
The slot becomes terminal only at Commit.

The optional probe must be a signed replacement for the same initial
slot, valid at height three. The supervisor checks admission on a separate
control machine after two empty blocks. After cancellation it checks
that each reopened store with a committed cancellation rejects the same bytes at height three.
An invalid control fails the experiment. No engine proposes the probe,
and neither the control nor the reopened stores commit a third block.

For a one-engine failure use `--offline-cancel` instead of `--cancel`.
All five start with the same validator set. Only nodes 0 through 3 receive
the cancellation plan. After persisting the first block, these four
applications hold their Commit acknowledgements for up to 30 seconds.
The supervisor compares the four heads, waits for node4 to report the
first commit, terminates that child and waits for its exit. Its server
must return the same verified first head before the supervisor releases
the four replies. If the supervisor channel closes or times out, the
affected session halts with its published first checkpoint intact.

This mode requires the four remaining validators to agree at height two
without changing voting power. The supervisor reopens node4 against the
first head and verifies the unchanged slot still accepts that cancellation
in a height-two preview. It checks the other four against the second head,
including the optional replacement probe. Node4 stays offline. This test
does not exercise catch-up or a failure of a separate physical host.

Use `--catch-up-cancel` to restart node4 after the other four have
committed the cancellation. Each reports its durable second head. All
four must agree on height, block ID and AppHash, and the AppHash must
match local execution. The supervisor reopens node4 at the first head
and changes only its ABCI endpoint in the existing engine configuration.
It keeps the engine database, WAL, keys and signing state. Never run two
engines with the same signing state.

The returning application gets the expected second head without the
cancellation plan. Its engine must recover the missing block from peers.
All five stores must reopen at that head with the terminal slot and reject
replay and any supplied probe. This covers a single missing block on
loopback. It does not cover snapshot sync or a physical host outage.

Use `--catch-up-replace` for the complementary case. The four online
validators commit a signed replacement at height two. The fifth starts
again with its original keys, first checkpoint and engine state. It gets
the same second-head pins as in the cancellation experiment, without
the transaction plan. Each reopened checkpoint must match the new roster,
successor authority, operation ID and replica epoch two. The validator
set itself stays fixed.

This mode requires a separate signed cancellation against the old roster
with a different operation ID. Both the replacement and cancellation must
be valid individually at height three on a control machine that executed
two empty blocks. The replacement must also be valid at height two. All
five reopened stores must reject both the replay and stale cancellation
at height three. Neither probe commits a third block. No workload is copied
and no writer is activated.

The `--prove-offline-replace` variant keeps the original five equal-power
validators. Four applications hold their first commit replies until node4
has stopped at the common height one. Those four apply the replacement at
height two and commit an empty block at height three. After shutdown the
supervisor reopens node4 at height one and checks that it can still accept
the operation. The other four checkpoints must agree at height three,
match the reference slot and reject replay.

Rebuild the pinned helper for this mode. For each of the four stopped
blockstores the supervisor calls
`--verify-offline-tip-head DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT`.
The last key identifies node4 regardless of the order in CometBFT.
In addition to the ordinary signed-header checks, the successor block hash
must match the common height-three block. The commit must contain four
commit votes and an absent entry for node4. This stricter condition tests
the planned outage. All four DHFOURTIP1 reports must agree. The authenticated
AppHash is still for height two. The offline checkpoint remains behind.

With the same trusted executables as below, run just this scenario and its
failure cases from the repository root.

```
go -C tools/dhre-export test -mod=readonly -run TestOfflineHead -count=1
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_four_proof
```

The optional `--prove-replay-replace` experiment adds a recovery step to
`--prove-offline-replace`. Only after all four reports pass, the supervisor
reopens node4's original application checkpoint at height one and executes
the supplied signed replacement locally in a session pinned to the verified
height-two block ID and AppHash. A different valid operation cannot publish
a mismatching state. After commit, the supervisor reopens the checkpoint,
checks the exact replacement slot and verifies that replay is rejected.

This is application-only recovery in a disposable home. The fifth engine
stays stopped at height one and lacks block two. Never restart it against
the advanced application or reuse this home. The experiment neither
synchronizes the engine nor activates any replica. Run the new cases with
the same executable settings as the previous scenario.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_verified_replay
```

Use `--checked-rejoin` for a fresh network catch-up with the same signed
inputs as `--catch-up-replace`. The supervisor checks the pinned exporter
before setup and before each read of node4's stopped databases. Before
rebinding ABCI it requires a reopened height-one application, matching
engine state and blockstore tip, and a first header linked to genesis.
A pending block, a conflicting retained result or any recovery work
prevents restart. The fifth engine then obtains block two from its peers.
The application is pinned to the four matching reports and local reference
execution. After shutdown the supervisor checks the reopened applications
and re-exports node4's databases at height two, binding the second header
to the original first block and AppHash. Failure suppresses success.

This checks local consistency across an actual loopback restart. It does
not independently authenticate the height-two AppHash with a third header
or repair a home from the application-only replay experiment. Use the same
trusted executables as above.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_aligned_rejoin
```

The `--prove-rejoin-replace` experiment combines network recovery with
independent verification after shutdown. It uses the same inputs as
`--prove-replace`. Four validators commit the signed replacement while
node4 is stopped at height one. Before restart, the supervisor checks
node4's engine and application against the original first head. The four
height-two reports must agree and match the local execution hash.

The returning application receives the exact expected height-two head.
Its engine obtains the missing block from peers. Only a successful commit
of one replacement matching the pinned head enables an empty third block.
The supervisor compares node4's durable height-two report with the other
four, waits for all five engines to reach height three and reopens every
application. For each stopped engine, DHRE1 must show the common third
head linked to the agreed second head. The helper also verifies the signed
third header in each blockstore against the original five keys.

This proves the historical height-two AppHash under the lab's fixed
validator set. Five copies of a quorum commit do not imply five signatures
or a vote from node4. Verification occurs after catch-up and cannot
authorize activation. A failed check suppresses success and the temporary
homes are discarded. Use the same executable settings for this test.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_rejoin_proof
```

In the fully online modes, after all five engines report the target commit,
the supervisor stops
and waits for the processes. Each server verifies its durable head. All
five heads must agree on height, block ID and AppHash. The application hash
must also match local execution of the planned blocks. The command reopens
all five stores against the common head before removing the temporary
homes. For a replacement, every reopened slot must match the reference at
replica epoch two with the successor authority and reject a replay at
the next height. Only the proof modes independently verify vote signatures.
No mode activates replicas or reuses signing state across experiments. Forced termination of the parent may leave child
processes or private temporary keys behind.

The setup commands have individual ten-second limits. The supervisor
allows 65 seconds for catch-up modes and 45 seconds otherwise. Connection
timeouts and cleanup are separate. A failed run cannot resume from these
temporary homes. Use a fresh run for a new experiment.

Set DH_COMETBFT to a trusted v0.38.27 executable and DH_DHRE_EXPORT to
the trusted helper built above. The tests generate synthetic inputs and
compute local executable digests. To run just the replacement proof:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_proof
```

For the combined validator suite:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_validators managed_replacement managed_cancel managed_offline managed_catch_up managed_rejoin_replace managed_four_proof managed_verified_replay managed_aligned_rejoin managed_rejoin_proof
```

## Node-managed observer at genesis

```text
demo-dhax-checkpoint abci-observe <pins> <genesis> <directory> 0 <zero-block> <genesis-apphash> <absolute-cometbft-path> <executable-sha256>
```

This opt-in probe reopens a one-slot DHAC genesis under the writer lock.
Use 64 zero hex digits for the block ID and a separately trusted SHA-256
digest of the executable bytes, distinct from the Go module checksum.
Use a trusted private host, temporary directory and executable path that
other users cannot replace. Use the v0.38.27 build and an .exe on Windows.

The node generates a disposable engine home with the pinned chain, five
public validator keys at unit power and the canonical genesis AppHash.
It supplies no validator credentials. RPC, peer exchange and UPnP are
disabled. P2P and ABCI bind to loopback. Only Echo, Flush, Info and
InitChain are permitted. The observer must see Info before InitChain.
A successful probe requires both the engine log reporting a non-validator
handshake with the expected hash and an unchanged verified checkpoint.
The node stops and waits for the child, then removes the temporary home.
On early engine exit it cancels outstanding accepts. A hard kill of the
parent can leave a process or temporary keys behind. Keep these private.

This is a finite handshake probe. It does not resume a validator, start
a production service, or publish a block. With DH_COMETBFT pointing to a
trusted local executable, run the focused tests using

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored managed_observer
```

The test computes its digest from the supplied local fixture. Trust in
that executable must be established separately.

## Opt-in observer handshake

Set DH_COMETBFT to the absolute path of a trusted local CometBFT binary
and put Go on PATH. Run the following from the repository root.

```
cargo test --locked --offline --test abci_state observer_handshake -- --ignored --nocapture
```

The [test](../tests/abci_state/observer.rs) checks Go build metadata for
the v0.38.27 module and checksum. Metadata is a compatibility check and
cannot authenticate a binary. The engine starts with a fresh temporary
home and cleared environment (except SystemRoot on Windows). RPC and
peer exchange are disabled. P2P and ABCI bind to loopback. Use a trusted
host. Keep the compact app_state bytes in the [genesis fixture](../tests/abci_state/observer_genesis.json)
unchanged. All five validator keys there are public, with equal power.

The test checks the engine log for completed handshake at height zero
with the local DHAS hash and confirmation of non-validator status.
It then terminates the child, waits for it and removes the temporary
home including generated observer keys. No network of validators, block
production, consensus finality or restart is exercised.

## Five isolated validator handshakes

With the same trusted executable and Go environment as above, run

```
cargo test --locked --offline --test abci_state validator_lab_ -- --include-ignored --nocapture
```

The [validator lab](../tests/abci_state/validators.rs) creates five new
homes under one disposable directory. CometBFT init generates the keys.
Rust reads only public show-validator output, checks its fixed encoding
and uses the existing machine to validate membership and compute DHAS.
Each home receives the same compact genesis with five equal votes.
The synthetic slot pins are unchanged. Fresh validator keys change the
genesis AppHash between runs. Within a run all five hashes must agree.

Each engine starts separately with a dedicated checkpoint and no peers.
The harness checks the completed height-zero handshake and validator
role before stopping that engine and starting the next one. This tests
membership and startup only. There is no voting quorum or block production.
Never reuse the generated homes or share key files.

## Five validators producing empty blocks on loopback

Use the same trusted executable and Go environment. Run only the network test.

```
cargo test --locked --offline --test abci_state network_progress -- --ignored --nocapture
```

The [network test](../tests/abci_state/network.rs) starts five engines at
once with fresh keys, one shared genesis and separate Rust sessions and
checkpoints. Each engine has four pinned P2P peers on IPv4 loopback.
RPC and peer exchange are disabled. The network harness allows 35 seconds
per socket operation for idle ABCI channels during block sync. It checks
for progress within 30 seconds after launch.

Every engine must report validator status and committed height two.
At that height all five DHAC files must agree on a nonzero block hash
and match the DHAS bytes and AppHash computed by executing two empty
blocks in memory. After stopping the engines, the test reopens every
checkpoint against that common head. Missing the height-two observation
window or advancing beyond it before shutdown fails the test. The test
uses a 1.5-second commit interval. Hashes vary between runs.

This is a local integration test on one machine. It does not independently
verify commit signatures, restart the engines, submit transactions, or
exercise failover, live workload activation or payments.

## Signed synthetic replacement through one engine

With the same Go and DH_COMETBFT settings, run

```
cargo test --locked --offline --test abci_state network_signed_replacement -- --ignored --nocapture
```

The signed scenarios enable a temporary unauthenticated RPC endpoint on
node0 at 127.0.0.1 with an ephemeral port. Use a trusted host and synthetic
data only. The commit interval is four seconds. After node0 reports height
one, the test sends two broadcast_tx_sync requests to that node. The
first changes one signature byte and must return code 1. The second
carries the original owner, current and successor signatures and must
return code 0. Both responses must match the pinned compact JSON format,
including the SHA-256 digest of the submitted bytes.

The replacement is valid only at height two. The same checkpoint checks
as the empty-block test now use a reference execution with X replaced
at replica epoch two under the successor authority and Y unchanged.
All five durable states must match and reopen after engine shutdown.
A late submission or missed checkpoint window fails the test. This
exercises a synthetic control transition only. No workload is copied,
no real grants are issued and no production keys are used.

## Signed cancellation with one validator offline

Use the same trusted local environment. Run only the fault scenario.

```
cargo test --locked --offline --test abci_state network_one_offline_cancel -- --ignored --nocapture
```

The test waits for all five engines to commit the same first block and
checks the five application checkpoints against the empty first state.
It kills only its own node4 process, waits for exit and checks that its
checkpoint still matches. All five voting powers remain in the genesis
set. Only after exit does node0 receive the signed cancellation for Y
through loopback RPC. The operation is valid only at height two.

The four remaining validators must commit the same second block. Their
durable bytes must match reference execution with Y cancelled at
authorization epoch two, replica epoch one and X still open. After
shutdown the test reopens those four checkpoints at height two and
node4's at its recorded first head. The four-second commit interval
leaves a finite window for stopping node4 and submitting the operation.

This tests a single engine process failure on one host. It does not
test loss of quorum, validator restart, catch-up or physical host loss.

## Two engines offline and bounded loss of progress

Use the same trusted local environment. Run only the quorum-loss test.

```
cargo test --locked --offline --test abci_state network_quorum_loss -- --ignored --nocapture
```

All five validators must first agree on the block and exact durable state
at height one. The harness stops node4 and node3, waits for both exits
and checks their checkpoints. The original validator set still has five
equal votes. Node0 must admit the signed height-two cancellation of Y
through its loopback RPC endpoint.

For 12 seconds after admission, the test samples the three surviving
engines, their ABCI server threads and the durable checkpoints. Each
engine must log a signed vote at height two. The test enables consensus
debug logging for this scenario. A vote can be nil and does not imply
approval of the transaction. No engine may report committing height two.
The three checkpoints must still match the original block, AppHash and
canonical state. After shutdown all five files must reopen at height one
with Y open. Admission alone must never publish a cancellation.

This is a bounded observation on one host. It does not independently
verify the vote signatures or exercise recovery after quorum returns.

## Restart one engine and restore quorum

Run with the same trusted executable and Go environment.

```
cargo test --locked --offline --test abci_state network_restore_quorum -- --ignored --nocapture
```

The lab server's resume entry point requires a nonzero head supplied
independently of the file being opened. It takes the existing writer
lock and verifies the checkpoint against the pinned validators, slots,
height, block and AppHash before binding a new loopback listener. A
failed reopen never falls back to creating a fresh checkpoint.

After all five nodes commit height one, stop node4 and node3. Once the
three survivors log votes at height two with unchanged durable state,
join node3's previous ABCI worker. Resume from the common first head,
change only the ABCI address in the temporary configuration, and start
CometBFT with the same home, keys, signing state, database and P2P port.
Require the new handshake to report height one and its expected AppHash.

After node0 reports a second commit, submit a fresh cancellation for Y
valid only at height three. All four active nodes must agree on block
three and reopen with the expected state. Node4 stays at height one.
This covers aligned restart and resumed execution on one machine.
It does not test preservation of pending mempool entries, catch-up of
node4 or integration into the production node.
 -count=1
```

### Resume directly from stopped databases

```text
demo-dhax-checkpoint abci-resume-db <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash> <absolute-helper-path> <stopped-data-directory>
```

Use the matching helper built from this revision. The executable runs
with the caller's permissions. Supply a trusted absolute path to the
binary, with the .exe extension on Windows. Do not use a wrapper.
The node does not verify the binary's provenance. Keep the engine
stopped until the command exits or the ABCI listener is announced.

The node sends the data path, chain ID from the pins, previous block ID
and previous AppHash as arguments. The helper also checks the previous
head against the tip header when engine state is already at the tip.
The node waits up to 15 seconds for the helper process to exit and reads
at most 513 bytes to enforce the 512-byte limit. A failed export,
malformed summary or conflicting pin stops startup without a listener.
There is no intermediate file or fallback to an old summary.
The same one-block recovery decisions below apply. This command does
not start CometBFT, repair databases or establish quorum.

To run the grouped recovery checks from the repository root:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --nocapture dhac_reconcile dhac_restart
```

The opt-in combined_db_recovery test builds the helper in a temporary
directory and passes both executable paths to Go. The Go tests use
synthetic LevelDB records and real ABCI frames. Cargo offline mode
does not control Go downloads. Provide Go 1.25+ on PATH and cached
modules or Go proxy access. No running engine or existing node data
is needed.

### Restart a one-block session

```text
demo-dhax-checkpoint abci-resume <pins> <genesis> <directory> <height> <block> <apphash> <next-height> <next-block> <next-apphash> <engine-summary>
```

This opt-in lab command uses the same pins as abci-serve and a trusted
summary from a stopped engine. It does not read or repair CometBFT databases.
Use a private synthetic fixture and a consistent snapshot. The application
cannot authenticate the summary or detect a coordinated rollback.

Supply at most 512 bytes of UTF-8 in this order. Heights are canonical
unsigned decimal values within the signed 64-bit range. IDs and hashes
contain exactly 64 hexadecimal digits.

```text
DHRE1
base=<oldest retained height>
stored=<last stored height>
tip=<last stored block ID>
state-height=<persisted engine state height>
state-block=<persisted engine state block ID>
state-apphash=<persisted engine state AppHash>
response=none
```

For a retained tip response replace the final line with
`response=<height>,<AppHash>`. The stored tip must match the pinned next
height and ID. Engine state must match one complete supplied head. The
summary only describes a retained response for this tip. Any supplied
response must match the target height and AppHash.

| Application | Engine state | Result |
| --- | --- | --- |
| Prior | Prior or next | Keep the lock and serve one missing block over ABCI |
| Next | Next | Print `already-aligned` without binding |
| Next | Prior | Require matching response metadata and print `engine-needs-saved-response` without binding |

On the serving path the engine still drives replay, including InitChain at
height zero. Use the same four connections and limits as abci-serve.
Neither no-listener result executes transactions. The saved-response
result indicates outstanding engine work even on exit code zero. CometBFT
needs its complete retained response to finish recovery. The summary
cannot replace it. Missing required data or contradictions fail before
opening the port. Never fall back to a fresh store after failure.

Run `cargo test --locked --offline --test abci_auth --test abci_state -- dhac_reconcile dhac_restart`
for both recovery stages.

## Isolated socket transport probe

The [Cargo example](../examples/dh_abci_probe.rs) is a first wire
compatibility check, separate from the stateful session. The shared transport uses the already
locked prost 0.14.6 as a regular dependency. The default node command
does not start an ABCI listener.

```text
cargo test --locked --offline --example dh_abci_probe
cargo run --locked --offline --example dh_abci_probe
```

The example binds an ephemeral IPv4 loopback port, connects its own
client, checks the peer endpoint and closes the listener. It exchanges
a fixed Echo and Flush batch, checks both replies and exits. No validator
credentials, existing DH state or CometBFT process are required.

The v0.38.27 [ABCI messages](https://github.com/cometbft/cometbft/blob/v0.38.27/proto/tendermint/abci/types.proto)
use different field numbers for requests and replies. The
[Go writer](https://github.com/cometbft/cometbft/blob/v0.38.27/libs/protoio/writer.go)
prefixes each protobuf payload with its unsigned varint length. The probe
requires minimal lengths, a 1–4096 byte payload and exact re-encoding
for this limited message subset. Its tests use Go WriteMessage vectors
including UTF-8 and a multi-byte length. Unsupported requests fail
closed. No listening service or general protobuf compatibility is implied.

This limit is for the probe only. Before a live engine test, define bounded
decoding for the larger ABCI envelopes, map the other methods, coordinate
multiple connections and keep uncommitted state private. Never pass this
self-test executable to CometBFT as a working proxy application.

## Session-backed Info over loopback

The [shared frame handler](../src/consensus/transport.rs) provides
Echo, Flush and an optional Info callback. The standalone Cargo example
still rejects Info because it has no session. The test target wires the
callback to the durable view of [Session](../src/consensus/session.rs).
It borrows the session immutably. State-changing requests are rejected.

This v0.38.27 lab expects ABCI 2.0.0, block protocol 11 and P2P protocol
8. The engine version string is informational. These fields do not
authenticate a peer. An empty RequestInfo or incompatible version fails
the probe policy. The client must discard a failed connection. The
session itself is unchanged by malformed read-only requests.

The response carries synthetic application version 1, the committed
height and the 32-byte DHAS AppHash. The lab version is a test constant
and does not authorize an upgrade. Height zero uses protobuf's omitted
default. A halted session cannot serve Info. No pending state, block ID,
private keys or slot metadata are included in the response.

Run `cargo test --locked --offline --test abci_state info_tests`.
The [tests](../tests/abci_state/info_tests.rs) use a v0.38.27
`proxy.RequestInfo` request and a reference response serialized with
Go `abci/types.WriteMessage`. They exercise Info followed by Flush on
an ephemeral loopback socket, fragmented reads and reopening a committed
checkpoint. There is no persistent server or live validator handshake.

## Pinned InitChain exchange over loopback

The [consensus handler](../src/consensus/init_chain.rs) accepts one
bounded InitChain frame on an explicitly selected path. The read-only
handler continues to reject it. A caller must supply independently trusted
slot entries. Neither the message nor the peer can enroll role keys.

This synthetic profile uses initial height 1, chain `dh-state` in the
reference test, Unix time 1700000000 UTC and the exact encoded default
consensus parameters from CometBFT v0.38.27. Compare the embedded time
and parameter bytes directly without applying local defaults. Require
five Ed25519 keys with unit power. Rebuild the fixture with the local
entries and compare its initial AppHash against the durable genesis view.
Validator order is immaterial. The exact application state bytes must
be compact ASCII JSON of the form `{"dhas_v1":"<64 lowercase hex digits>"}`
using that independently derived height-zero hash. Other formatting is
rejected. This profile does not parse or authenticate a full genesis file.

The response contains only the initial AppHash, without validator or
consensus parameter updates. Flush is separate. A failed initialization
exchange, including a failed response write, halts this session and
requires explicit reopen. Initialization never rewrites the checkpoint.

Run `cargo test --locked --offline --test abci_state init_chain_tests`.
The [reference vectors](../tests/abci_state/init_chain_tests.rs) use
CometBFT v0.38.27 Go validator ordering and message serialization. They
test a local socket pair, not a live consensus connection. Fresh generated
genesis files are not automatically compatible. A future configuration
loader must independently verify the expected profile before accepting it.

## CheckTx on the laboratory mempool connection

The [CheckTx handler](../src/consensus/check_tx.rs) accepts one
bounded frame at a time. Request tags 8 and 2 select CheckTx and Flush.
Response tags 9 and 3 carry their replies. The shared 4096-byte frame
limit still applies. Flush drains buffered responses in request order.
There is no persistent listener, concurrent dispatch or local queue.

Both NEW (0, omitted on the wire) and RECHECK (1) call the same read-only
admission method. A well-framed invalid transaction returns code 1 with
no diagnostic fields. Success returns code 0. No result reserves a slot.
While a block is pending, admission still uses the last published slots
and the following height. After Commit, rechecking a consumed slot fails.

An unknown mode, noncanonical envelope, unexpected method, incomplete
frame, unavailable session or I/O error fails the exchange. Discard the
connection on error. A failed reply cannot change application state.
This strict subset targets the pinned Go encoder. It does not claim
compatibility with arbitrary protobuf encodings.

Run `cargo test --locked --offline --test abci_state check_tx_tests`.
The [tests](../tests/abci_state/check_tx_tests.rs) compare SHA-256
digests of four complete frames against independently signed Go fixtures.
The fixtures use synthetic slot X, first height 1, last height 11,
operation 6 for REPLACE and 9 for CANCEL. Go crypto/ed25519 signs each
role and CometBFT v0.38.27 abci.WriteMessage serializes both modes.
A separate loopback test sends several requests followed by Flush.

## Proposal exchanges on the lab consensus connection

The [proposal handler](../src/consensus/proposal_wire.rs) decodes
PrepareProposal and ProcessProposal from the pinned v0.38.27 schema.
The caller selects this path and handles Flush separately. There is no
persistent server, method dispatcher or live engine connection here.

The unsigned length prefix permits 1–65,536 payload bytes on this path,
including all protobuf overhead and engine metadata. Execution uses the same limit.
Read-only, InitChain and CheckTx retain their 4096-byte cap. Reject invalid lengths before
allocating the frame. Prost decodes repeated fields within that bound
before application limits are applied. Decoded memory may exceed the
frame size. This profile cannot carry arbitrary engine evidence volumes.

PrepareProposal evaluates only the first 64 candidates, respects the
engine's encoded transaction budget and returns original selected bytes.
ProcessProposal never accepts a truncated prefix. A 65th transaction
is sufficient to reject the list. A validly framed but inadmissible
proposal returns REJECT (2). All transactions must pass for ACCEPT (1).
Malformed envelopes and unavailable phases fail the exchange without
a decision. Discard the connection on error.

Commit metadata, time and evidence are opaque embedded bytes.
The lab checks presence of commit and time, address and hash lengths,
and exact outer protobuf re-encoding. It does not validate nested engine
data, authenticate proposers or verify block hashes. Neither call changes
the durable or pending state. FinalizeBlock must still verify execution.

Run `cargo test --locked --offline --test abci_state proposal_wire_tests`.
The [tests](../tests/abci_state/proposal_wire_tests.rs) include signed
Go reference vectors for competing REPLACE and CANCEL requests, a TCP
PrepareProposal to ProcessProposal exchange, encoded budget boundaries,
a three-byte frame length and rejection without state changes.

## FinalizeBlock and Commit on the lab consensus connection

The [execution handler](../src/consensus/execution_wire.rs) accepts
one bounded v0.38.27 frame on a dedicated, serialized path. It requires
an initialized session. The caller still selects the handler and handles
ABCI Flush separately. There is no live validator connection or persistent
listener in this increment.

- FinalizeBlock (request 20, response 21) runs independent execution at
  the next height. Every transaction has an ordered result, including
  empty protobuf messages for successful code-zero results. Field 5
  carries the candidate AppHash. No validator or consensus parameter
  updates are emitted. Info and the checkpoint retain the prior state.
- Commit (request 11, response 12) requires an empty nested message and
  exactly one pending block. The response is written only after DHAC
  publication and readback. Retain height zero is omitted on the wire.
- The 65,536-byte frame limit is separate from application block limits.
  Re-encoding checks the outer envelope. Embedded commit metadata, time
  and evidence stay opaque. A supplied block hash is not a verified
  consensus proof. This path assumes an independently trusted engine.

Each execution reply drains its writer immediately. A decoding, lifecycle,
storage, write or drain failure halts the session. Drop the handle and
reconcile independently before reopening. Losing a FinalizeBlock reply
before Commit leaves the prior checkpoint. Losing the Commit reply can
leave a new durable checkpoint. Even a successful local flush cannot prove
peer receipt. Do not retry Commit on the basis of a missing response.

Run `cargo test --locked --offline --test abci_state execution_wire_tests`.
The [tests](../tests/abci_state/execution_wire_tests.rs) cover TCP and
Flush, invalid ordering and framing, a full 64-transaction block, and
injected output failures. Go reference vectors use height 10, replacement
X twice and cancellation Y. The result codes are 0, 1, 0 with the same
AppHash as the independent DHAS reference case.

## Shared session on loopback

The [shared server](../src/consensus/server.rs) binds 127.0.0.1 on an
ephemeral port. It accepts a configured one to four connections with a
ten-second accept deadline, then drops the listener. The small test harness uses
ten-second socket timeouts and stops at 256 frames. These are per-I/O
limits, not a total session deadline. Each frame is read before locking
the session and the reply is sent after unlocking it.

Echo and Flush leave the connection role open. The first other request
selects query (Info), mempool (CheckTx) or consensus (InitChain, proposal
and execution). One connection owns consensus for the entire run. A
consensus error or disconnect with a pending block halts the session.
Reconcile from durable storage before starting a new run.

Use synthetic fixtures on a trusted host only. Any local process could
claim a connection. There is no client authentication, snapshot support,
reconnection or production listener. A separate one-off CometBFT v0.38.27
Go socket client exercised four connections through height one, with Echo
on the spare connection. That client is outside the Rust suite. This check
did not start a validator or establish consensus.

Run `cargo test --locked --offline --test abci_state server_tests`.

## Node-managed five-validator lab

```text
demo-dhax-checkpoint abci-validator-lab <pins.txt> <labels.txt> <absolute-cometbft-path> <executable-sha256> [replacement.dhax | (--prove-replace | --prove-offline-replace | --prove-replay-replace | --prove-rejoin-replace) replacement.dhax <absolute-dhre-export> <helper-sha256> | --catch-up-replace replacement.dhax cancellation-probe.dhax | --checked-rejoin replacement.dhax cancellation-probe.dhax <absolute-dhre-export> <helper-sha256> | (--cancel | --offline-cancel | --catch-up-cancel) cancellation.dhax [probe.dhax]]
```

This opt-in experiment creates five temporary engine homes on one trusted
host. Use only public synthetic pins, a private temporary directory and a
trusted, immutable CometBFT v0.38.27 executable. Supply its independently
verified SHA-256 digest in hex. The labels file contains exactly the five
ordered `label=` lines from the one-slot genesis format. Do not include
validator keys. The command accepts no existing engine home or DHAC path.

Each engine generates a fresh identity. The node collects public keys and
peer IDs, builds one genesis with unit voting power and reserves separate
loopback endpoints. Peer exchange, UPnP and RPC are disabled. The validator
set changes on every run, so the resulting AppHash can also change.
Without a transaction the run stops at the first empty block.

With a signed synthetic DHAX replacement the supervisor first verifies
the three role signatures, previous roster, epochs and validity at height
two. It reads the file once before starting any engine. Each application
receives the same bytes. PrepareProposal selects an empty first block
and then the replacement within the engine's byte budget. ProcessProposal
and FinalizeBlock require the exact planned transaction list at each
height. This exercises an application-supplied proposal, without RPC
submission or mempool propagation. The positional replacement mode stops at height two.

The `--prove-replace` mode extends the plan by exactly one empty third
block. Supply a trusted immutable absolute path and SHA-256 digest for
the Go helper built above. The supervisor checks the digest before
starting the lab and again before verification. Each application reports
the head it published at height two before processing the successor.
All five reports must agree and match the AppHash from independent local
execution of the signed replacement. The successor changes the height-bound
AppHash while preserving the replacement slot. No fourth block is allowed.

Once the engines have stopped and the five height-three checkpoints
have reopened successfully, the supervisor invokes `--verify-tip-head` on
each blockstore with the original five validator keys and the agreed
height-two block hash and AppHash plus the common third block hash and height. Each call has a 15-second deadline
and a 512-byte output limit. All five DHTIP1 reports must match the
requested head and agree on the validator hash. Any failure suppresses
the success report. The output names the authenticated height **two**.
The signed third header authenticates the preceding state. Its own
post-execution state would need a further signed successor.

This checks a historical state under fixed local trust. Five copies of
the evidence describe one quorum. The experiment provides no freshness
guarantee, standalone slot proof, physical host separation or writer rights.

Use the explicit `--cancel` form for a cancellation signed by the pinned
cancellation authority. A positional replacement file still requires
the three replacement signatures. The same empty first block and exact
height-two proposal rules apply. Cancellation advances the authorization
epoch to two and leaves the roster, replica epoch and authority unchanged.
The slot becomes terminal only at Commit.

The optional probe must be a signed replacement for the same initial
slot, valid at height three. The supervisor checks admission on a separate
control machine after two empty blocks. After cancellation it checks
that each reopened store with a committed cancellation rejects the same bytes at height three.
An invalid control fails the experiment. No engine proposes the probe,
and neither the control nor the reopened stores commit a third block.

For a one-engine failure use `--offline-cancel` instead of `--cancel`.
All five start with the same validator set. Only nodes 0 through 3 receive
the cancellation plan. After persisting the first block, these four
applications hold their Commit acknowledgements for up to 30 seconds.
The supervisor compares the four heads, waits for node4 to report the
first commit, terminates that child and waits for its exit. Its server
must return the same verified first head before the supervisor releases
the four replies. If the supervisor channel closes or times out, the
affected session halts with its published first checkpoint intact.

This mode requires the four remaining validators to agree at height two
without changing voting power. The supervisor reopens node4 against the
first head and verifies the unchanged slot still accepts that cancellation
in a height-two preview. It checks the other four against the second head,
including the optional replacement probe. Node4 stays offline. This test
does not exercise catch-up or a failure of a separate physical host.

Use `--catch-up-cancel` to restart node4 after the other four have
committed the cancellation. Each reports its durable second head. All
four must agree on height, block ID and AppHash, and the AppHash must
match local execution. The supervisor reopens node4 at the first head
and changes only its ABCI endpoint in the existing engine configuration.
It keeps the engine database, WAL, keys and signing state. Never run two
engines with the same signing state.

The returning application gets the expected second head without the
cancellation plan. Its engine must recover the missing block from peers.
All five stores must reopen at that head with the terminal slot and reject
replay and any supplied probe. This covers a single missing block on
loopback. It does not cover snapshot sync or a physical host outage.

Use `--catch-up-replace` for the complementary case. The four online
validators commit a signed replacement at height two. The fifth starts
again with its original keys, first checkpoint and engine state. It gets
the same second-head pins as in the cancellation experiment, without
the transaction plan. Each reopened checkpoint must match the new roster,
successor authority, operation ID and replica epoch two. The validator
set itself stays fixed.

This mode requires a separate signed cancellation against the old roster
with a different operation ID. Both the replacement and cancellation must
be valid individually at height three on a control machine that executed
two empty blocks. The replacement must also be valid at height two. All
five reopened stores must reject both the replay and stale cancellation
at height three. Neither probe commits a third block. No workload is copied
and no writer is activated.

The `--prove-offline-replace` variant keeps the original five equal-power
validators. Four applications hold their first commit replies until node4
has stopped at the common height one. Those four apply the replacement at
height two and commit an empty block at height three. After shutdown the
supervisor reopens node4 at height one and checks that it can still accept
the operation. The other four checkpoints must agree at height three,
match the reference slot and reject replay.

Rebuild the pinned helper for this mode. For each of the four stopped
blockstores the supervisor calls
`--verify-offline-tip-head DATA CHAIN H BLOCK APP KEY0 KEY1 KEY2 KEY3 KEY4 SUCCESSOR SIGNED_HEIGHT`.
The last key identifies node4 regardless of the order in CometBFT.
In addition to the ordinary signed-header checks, the successor block hash
must match the common height-three block. The commit must contain four
commit votes and an absent entry for node4. This stricter condition tests
the planned outage. All four DHFOURTIP1 reports must agree. The authenticated
AppHash is still for height two. The offline checkpoint remains behind.

With the same trusted executables as below, run just this scenario and its
failure cases from the repository root.

```
go -C tools/dhre-export test -mod=readonly -run TestOfflineHead -count=1
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_four_proof
```

The optional `--prove-replay-replace` experiment adds a recovery step to
`--prove-offline-replace`. Only after all four reports pass, the supervisor
reopens node4's original application checkpoint at height one and executes
the supplied signed replacement locally in a session pinned to the verified
height-two block ID and AppHash. A different valid operation cannot publish
a mismatching state. After commit, the supervisor reopens the checkpoint,
checks the exact replacement slot and verifies that replay is rejected.

This is application-only recovery in a disposable home. The fifth engine
stays stopped at height one and lacks block two. Never restart it against
the advanced application or reuse this home. The experiment neither
synchronizes the engine nor activates any replica. Run the new cases with
the same executable settings as the previous scenario.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_verified_replay
```

Use `--checked-rejoin` for a fresh network catch-up with the same signed
inputs as `--catch-up-replace`. The supervisor checks the pinned exporter
before setup and before each read of node4's stopped databases. Before
rebinding ABCI it requires a reopened height-one application, matching
engine state and blockstore tip, and a first header linked to genesis.
A pending block, a conflicting retained result or any recovery work
prevents restart. The fifth engine then obtains block two from its peers.
The application is pinned to the four matching reports and local reference
execution. After shutdown the supervisor checks the reopened applications
and re-exports node4's databases at height two, binding the second header
to the original first block and AppHash. Failure suppresses success.

This checks local consistency across an actual loopback restart. It does
not independently authenticate the height-two AppHash with a third header
or repair a home from the application-only replay experiment. Use the same
trusted executables as above.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_aligned_rejoin
```

The `--prove-rejoin-replace` experiment combines network recovery with
independent verification after shutdown. It uses the same inputs as
`--prove-replace`. Four validators commit the signed replacement while
node4 is stopped at height one. Before restart, the supervisor checks
node4's engine and application against the original first head. The four
height-two reports must agree and match the local execution hash.

The returning application receives the exact expected height-two head.
Its engine obtains the missing block from peers. Only a successful commit
of one replacement matching the pinned head enables an empty third block.
The supervisor compares node4's durable height-two report with the other
four, waits for all five engines to reach height three and reopens every
application. For each stopped engine, DHRE1 must show the common third
head linked to the agreed second head. The helper also verifies the signed
third header in each blockstore against the original five keys.

This proves the historical height-two AppHash under the lab's fixed
validator set. Five copies of a quorum commit do not imply five signatures
or a vote from node4. Verification occurs after catch-up and cannot
authorize activation. A failed check suppresses success and the temporary
homes are discarded. Use the same executable settings for this test.

```
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_rejoin_proof
```

In the fully online modes, after all five engines report the target commit,
the supervisor stops
and waits for the processes. Each server verifies its durable head. All
five heads must agree on height, block ID and AppHash. The application hash
must also match local execution of the planned blocks. The command reopens
all five stores against the common head before removing the temporary
homes. For a replacement, every reopened slot must match the reference at
replica epoch two with the successor authority and reject a replay at
the next height. Only the proof modes independently verify vote signatures.
No mode activates replicas or reuses signing state across experiments. Forced termination of the parent may leave child
processes or private temporary keys behind.

The setup commands have individual ten-second limits. The supervisor
allows 65 seconds for catch-up modes and 45 seconds otherwise. Connection
timeouts and cleanup are separate. A failed run cannot resume from these
temporary homes. Use a fresh run for a new experiment.

Set DH_COMETBFT to a trusted v0.38.27 executable and DH_DHRE_EXPORT to
the trusted helper built above. The tests generate synthetic inputs and
compute local executable digests. To run just the replacement proof:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_proof
```

For the combined validator suite:

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored --test-threads=1 managed_validators managed_replacement managed_cancel managed_offline managed_catch_up managed_rejoin_replace managed_four_proof managed_verified_replay managed_aligned_rejoin managed_rejoin_proof
```

## Node-managed observer at genesis

```text
demo-dhax-checkpoint abci-observe <pins> <genesis> <directory> 0 <zero-block> <genesis-apphash> <absolute-cometbft-path> <executable-sha256>
```

This opt-in probe reopens a one-slot DHAC genesis under the writer lock.
Use 64 zero hex digits for the block ID and a separately trusted SHA-256
digest of the executable bytes, distinct from the Go module checksum.
Use a trusted private host, temporary directory and executable path that
other users cannot replace. Use the v0.38.27 build and an .exe on Windows.

The node generates a disposable engine home with the pinned chain, five
public validator keys at unit power and the canonical genesis AppHash.
It supplies no validator credentials. RPC, peer exchange and UPnP are
disabled. P2P and ABCI bind to loopback. Only Echo, Flush, Info and
InitChain are permitted. The observer must see Info before InitChain.
A successful probe requires both the engine log reporting a non-validator
handshake with the expected hash and an unchanged verified checkpoint.
The node stops and waits for the child, then removes the temporary home.
On early engine exit it cancels outstanding accepts. A hard kill of the
parent can leave a process or temporary keys behind. Keep these private.

This is a finite handshake probe. It does not resume a validator, start
a production service, or publish a block. With DH_COMETBFT pointing to a
trusted local executable, run the focused tests using

```text
cargo test --locked --offline --test abci_auth --test abci_state -- --include-ignored managed_observer
```

The test computes its digest from the supplied local fixture. Trust in
that executable must be established separately.

## Opt-in observer handshake

Set DH_COMETBFT to the absolute path of a trusted local CometBFT binary
and put Go on PATH. Run the following from the repository root.

```
cargo test --locked --offline --test abci_state observer_handshake -- --ignored --nocapture
```

The [test](../tests/abci_state/observer.rs) checks Go build metadata for
the v0.38.27 module and checksum. Metadata is a compatibility check and
cannot authenticate a binary. The engine starts with a fresh temporary
home and cleared environment (except SystemRoot on Windows). RPC and
peer exchange are disabled. P2P and ABCI bind to loopback. Use a trusted
host. Keep the compact app_state bytes in the [genesis fixture](../tests/abci_state/observer_genesis.json)
unchanged. All five validator keys there are public, with equal power.

The test checks the engine log for completed handshake at height zero
with the local DHAS hash and confirmation of non-validator status.
It then terminates the child, waits for it and removes the temporary
home including generated observer keys. No network of validators, block
production, consensus finality or restart is exercised.

## Five isolated validator handshakes

With the same trusted executable and Go environment as above, run

```
cargo test --locked --offline --test abci_state validator_lab_ -- --include-ignored --nocapture
```

The [validator lab](../tests/abci_state/validators.rs) creates five new
homes under one disposable directory. CometBFT init generates the keys.
Rust reads only public show-validator output, checks its fixed encoding
and uses the existing machine to validate membership and compute DHAS.
Each home receives the same compact genesis with five equal votes.
The synthetic slot pins are unchanged. Fresh validator keys change the
genesis AppHash between runs. Within a run all five hashes must agree.

Each engine starts separately with a dedicated checkpoint and no peers.
The harness checks the completed height-zero handshake and validator
role before stopping that engine and starting the next one. This tests
membership and startup only. There is no voting quorum or block production.
Never reuse the generated homes or share key files.

## Five validators producing empty blocks on loopback

Use the same trusted executable and Go environment. Run only the network test.

```
cargo test --locked --offline --test abci_state network_progress -- --ignored --nocapture
```

The [network test](../tests/abci_state/network.rs) starts five engines at
once with fresh keys, one shared genesis and separate Rust sessions and
checkpoints. Each engine has four pinned P2P peers on IPv4 loopback.
RPC and peer exchange are disabled. The network harness allows 35 seconds
per socket operation for idle ABCI channels during block sync. It checks
for progress within 30 seconds after launch.

Every engine must report validator status and committed height two.
At that height all five DHAC files must agree on a nonzero block hash
and match the DHAS bytes and AppHash computed by executing two empty
blocks in memory. After stopping the engines, the test reopens every
checkpoint against that common head. Missing the height-two observation
window or advancing beyond it before shutdown fails the test. The test
uses a 1.5-second commit interval. Hashes vary between runs.

This is a local integration test on one machine. It does not independently
verify commit signatures, restart the engines, submit transactions, or
exercise failover, live workload activation or payments.

## Signed synthetic replacement through one engine

With the same Go and DH_COMETBFT settings, run

```
cargo test --locked --offline --test abci_state network_signed_replacement -- --ignored --nocapture
```

The signed scenarios enable a temporary unauthenticated RPC endpoint on
node0 at 127.0.0.1 with an ephemeral port. Use a trusted host and synthetic
data only. The commit interval is four seconds. After node0 reports height
one, the test sends two broadcast_tx_sync requests to that node. The
first changes one signature byte and must return code 1. The second
carries the original owner, current and successor signatures and must
return code 0. Both responses must match the pinned compact JSON format,
including the SHA-256 digest of the submitted bytes.

The replacement is valid only at height two. The same checkpoint checks
as the empty-block test now use a reference execution with X replaced
at replica epoch two under the successor authority and Y unchanged.
All five durable states must match and reopen after engine shutdown.
A late submission or missed checkpoint window fails the test. This
exercises a synthetic control transition only. No workload is copied,
no real grants are issued and no production keys are used.

## Signed cancellation with one validator offline

Use the same trusted local environment. Run only the fault scenario.

```
cargo test --locked --offline --test abci_state network_one_offline_cancel -- --ignored --nocapture
```

The test waits for all five engines to commit the same first block and
checks the five application checkpoints against the empty first state.
It kills only its own node4 process, waits for exit and checks that its
checkpoint still matches. All five voting powers remain in the genesis
set. Only after exit does node0 receive the signed cancellation for Y
through loopback RPC. The operation is valid only at height two.

The four remaining validators must commit the same second block. Their
durable bytes must match reference execution with Y cancelled at
authorization epoch two, replica epoch one and X still open. After
shutdown the test reopens those four checkpoints at height two and
node4's at its recorded first head. The four-second commit interval
leaves a finite window for stopping node4 and submitting the operation.

This tests a single engine process failure on one host. It does not
test loss of quorum, validator restart, catch-up or physical host loss.

## Two engines offline and bounded loss of progress

Use the same trusted local environment. Run only the quorum-loss test.

```
cargo test --locked --offline --test abci_state network_quorum_loss -- --ignored --nocapture
```

All five validators must first agree on the block and exact durable state
at height one. The harness stops node4 and node3, waits for both exits
and checks their checkpoints. The original validator set still has five
equal votes. Node0 must admit the signed height-two cancellation of Y
through its loopback RPC endpoint.

For 12 seconds after admission, the test samples the three surviving
engines, their ABCI server threads and the durable checkpoints. Each
engine must log a signed vote at height two. The test enables consensus
debug logging for this scenario. A vote can be nil and does not imply
approval of the transaction. No engine may report committing height two.
The three checkpoints must still match the original block, AppHash and
canonical state. After shutdown all five files must reopen at height one
with Y open. Admission alone must never publish a cancellation.

This is a bounded observation on one host. It does not independently
verify the vote signatures or exercise recovery after quorum returns.

## Restart one engine and restore quorum

Run with the same trusted executable and Go environment.

```
cargo test --locked --offline --test abci_state network_restore_quorum -- --ignored --nocapture
```

The lab server's resume entry point requires a nonzero head supplied
independently of the file being opened. It takes the existing writer
lock and verifies the checkpoint against the pinned validators, slots,
height, block and AppHash before binding a new loopback listener. A
failed reopen never falls back to creating a fresh checkpoint.

After all five nodes commit height one, stop node4 and node3. Once the
three survivors log votes at height two with unchanged durable state,
join node3's previous ABCI worker. Resume from the common first head,
change only the ABCI address in the temporary configuration, and start
CometBFT with the same home, keys, signing state, database and P2P port.
Require the new handshake to report height one and its expected AppHash.

After node0 reports a second commit, submit a fresh cancellation for Y
valid only at height three. All four active nodes must agree on block
three and reopen with the expected state. Node4 stays at height one.
This covers aligned restart and resumed execution on one machine.
It does not test preservation of pending mempool entries, catch-up of
node4 or integration into the production node.
