# Experimental replica repair ballot (DHVB / DHVV v1)

This is the first isolated vote and persistence primitive, not distributed
consensus, a production voting service, or a fencing certificate. It is
compiled for Windows/Linux node and owner binaries; no CLI, network handler,
or production call site issues votes. The existing DHPQ remains owner-private
and cannot be activated or renewed by this module.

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

The historical DHPQ audit is not permission to vote. Before any real network
use, implement a live owner-authorized public request export, authenticated
current head/pin distribution, protected node custody and current evidence
checks. There is no live clock/lease gate in this isolated primitive. Do not
expose the signing path before those gates exist. There is no round-change,
leader election, safe unlock, liveness or database fencing protocol here.
The ADR for durable membership and fencing still requires a mature authority
or a separately specified quorum service. Other replica counts deliberately
fail closed in this experimental ballot; hosting configurations are unchanged.

Tests use five independent generated identities, replay and conflicting
requests, invalid signatures, foreign/duplicate voters, four-of-five subsets,
protected-state reopen, and corrupted retained decisions. The owner fixture
checks DHVB verification against the actual scoped signer and DHPQ. Physical
node voting, process-crash/power-loss and partition testing are later stages.
