# Experimental replica repair ballot (DHVB / DHVV v1)

This is an experimental vote and persistence primitive with an offline
laboratory CLI, not distributed consensus, a production voting service, or
a fencing certificate. It is compiled for Windows/Linux node and owner
binaries. No network handler or production call site issues votes. The
existing DHPQ remains owner-private and cannot be activated or renewed.

- DHVB is a 306-byte canonical owner-scoped signed request. It commits to
  workload, key epoch, predecessor replica epoch/hash, next epoch, exact
  DHPQ hash, unsigned successor roster hash, removed and candidate Ed25519
  identities, and successor authority. The successor roster is independently
  reconstructed: replace exactly one old member with a Store-only candidate.
  DHVB contains no private archive, tenant descriptor, recovery phrase or DEK.
- DHVV is a 210-byte signed vote for the independently pinned exact DHVB,
  current predecessor and next epoch. Five unique predecessor storage
  identities are required; the candidate is not an eligible voter.
- The verifier requires 4 or 5 distinct valid votes; no supplied threshold,
  duplicate or mixed ballot counts. Two four-of-five sets intersect in at
  least three members. With at most one Byzantine identity and honest
  identities never equivocating, conflicting quorums cannot both form.
  This assumes a common authenticated predecessor and independent failure
  domains. A failed node plus a malicious withholding node can block progress.
- A protected local vote directory is explicitly initialized and bound to
  one node identity. Opening requires its existing lock and identity marker.
  Exclusive publication and readback precede return of a signed vote.
  The slot is keyed by workload and predecessor replica epoch, NOT proposal,
  predecessor hash or key epoch. No expiry reset or automatic replacement.
  Reopening recovers only the exact existing vote; conflicting or corrupt
  evidence fails closed. Same-account deletion, disk rollback, cloned key
  custody, privileged mutation, and power-loss durability are not solved.
  The caller must ensure a single canonical store per protected identity.

The historical DHPQ audit is not permission to vote. The experimental owner
command `demo-dhrp-repair-authorize-ballot` accepts the pinned draft/device
state arguments, then `--proposal <file> --expect-proposal <hash>
--challenge <new DHRY> --expect-challenge <hash> --response <new DHRZ>
--device-file <custody file>`. It verifies the retained expired DHPQ,
requires a new fresh read of its exact archived ticket/receipt after the
old deadline, and requires trusted-terminal recovery and enrolled device
custody. It never republishes or renews DHPQ. It prints a deterministic
DHVB and its independent pin, plus a separate 150-byte DHVA signed by the
old scoped authority, committing to the ballot hash, transient fresh
device/owner intent hash, issue time and original new challenge deadline.
No private archive or device identity is exported. The transient intent
and new proof are not journaled by this command; audit retention is future
work. DHVA attests the owner's validation, not an independent node-side
check of candidate readiness. An unchanged DHVB can have a new DHVA after
a new owner confirmation and proof, without unlocking any voter slot.

The node primitive requires a verified DHVA before returning any vote and
checks the clock before and after durable publication. An expired result
does not clear its slot. Before any real network use, implement authenticated
current head/pin distribution, protected node custody and current evidence
checks. The offline laboratory interface below is deliberately restricted
to manually pinned genesis membership; it is not that network gate.
There is no round-change,
leader election, safe unlock, liveness or database fencing protocol here.
The ADR for durable membership and fencing still requires a mature authority
or a separately specified quorum service. Other replica counts deliberately
fail closed in this experimental ballot; hosting configurations are unchanged.

Tests use five independent generated identities, replay and conflicting
requests, invalid signatures, foreign/duplicate voters, four-of-five subsets,
protected-state reopen, and corrupted retained decisions. The owner fixture
checks DHVB verification against the actual scoped signer and DHPQ. Physical
node voting, process-crash/power-loss and partition testing are later stages.

## Offline protected-node laboratory interface

Use only dedicated existing `dhrp-lab-` identities and a quiescent test
workload. Each voter must receive the authoritative roster bytes and pins
over a separate trusted operator channel. Never take the expected values
from the received ballot or roster alone. The following ordered arguments
are denoted PINS:

    --workload <64 hex> --key-epoch <decimal>
    --expect-authority <64 hex> --expect-membership <64 hex>

Only replica epoch 1 is supported. First, explicitly provision each voter:

    rust demo-dhrp-repair-vote init <instance> --expect-peer-id <peer>
      PINS --membership <private DHRM file>

This loads the existing protected node key (Windows DPAPI, Linux bound
systemd credential) under the laboratory identity lock. It verifies the
five-member roster, requires that the node is a member, and creates the
canonical `node-<instance>/repair-votes` directory. The exact pinned DHRM
is retained with the vote-store identity marker. Never reinitialize,
replace or remove the store, including on an ambiguous error. A second init
fails. No other workload or genesis can be enrolled into that store.

After the owner issues a live DHVA, pass the independently trusted ballot
pin (not computed from an untrusted request) and the two public wire records:

    rust demo-dhrp-repair-vote cast <instance> --expect-peer-id <peer>
      PINS --ballot <DHVB hex> --expect-ballot <64 hex> --authorization <DHVA hex>

The command loads the exact locally enrolled roster, checks all current
operator pins and the old authority's signatures, checks the DHVA interval,
persists the vote before returning its hex, and checks expiry again.
It opens no listener. An identical request under new valid DHVA recovers
the same vote; an expired or competing request cannot release a vote.
The private state path is not a CLI argument.

On the owner, a diagnostic aggregator checks four or five distinct votes:

    dh-owner demo-dhrp-repair-verify-quorum PINS --membership <private DHRM file>
      --ballot <DHVB hex> --expect-ballot <64 hex>
      --vote <DHVV hex> --vote <DHVV hex> --vote <DHVV hex> --vote <DHVV hex>

This is historical signature aggregation, not live authorization. It
requires no mnemonic and does not write anything or publish a certificate.
Both commands are bounded and reject extra arguments. A manual genesis
pin is NOT proof of distributed current membership, current key epoch,
writer state, candidate admission or evidence of independent operators.
Do not use the CLI on a workload with any real membership/key changes.
Copying an identity/state, deleting a vote, rollback, and privileged
mutation are outside the guard. Network authentication and distribution
of trusted current pins, audit retention of DHVA, and fencing remain open.


## Combined historical proposal/quorum audit

The owner-only diagnostic `demo-dhrp-repair-audit-proposal-quorum` uses
the same ordered draft, current membership/checkpoint and device state
arguments as `demo-dhrp-repair-audit-proposal`, followed by:

    --proposal <private DHPQ file> --expect-proposal <64 hex>
    --ballot <DHVB hex> --expect-ballot <64 hex>
    --vote <DHVV hex> --vote <DHVV hex> --vote <DHVV hex> --vote <DHVV hex>

A fifth distinct predecessor vote is optional. It reconstructs the
owner's exact draft and validates the retained expired DHPQ, including
its original archived evidence and both scoped authority signatures.
It reconstructs the canonical DHVB body from that audited proposal,
then verifies the independently pinned ballot signature, exact body
and four or five distinct old-member votes. A quorum for another
proposal or successor authority is rejected even if all signatures
are valid. All pins must be independently trusted. No mnemonic, fresh
DHVA or new record is required or produced. No transition or membership
journal is modified; no grant, fencing or execution permission follows.

This is a historical diagnostic, not a proof of live DHVA or of when
votes were cast, current readiness, independent failure domains, current
distributed head, finality, fencing, or rollback resistance. The owner
state and predecessor must still match the original independently pinned
context. A subsequent commit protocol requires separate design and
authorization; do not use this diagnostic as a commit capability.
