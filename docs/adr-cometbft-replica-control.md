# ADR: Experimental CometBFT replica control plane

- Status: accepted for isolated experiments; production protocol and
  validator governance remain open
- Date: 2026-12-12
- Related: PROJECT_VISION.md §6.1, adr-durable-replica-membership-and-fencing.md,
  adr-product-data-replication.md, replica-repair-ballot-lab.md

## Decision and scope

Use CometBFT as the candidate engine for the separate replicated control
plane, rather than implement Tendermint rounds, locking and fork choice in
Rust. Keep the existing owner and replica authorization formats unchanged.
Shared validator groups are the intended direction, not a requirement
that every storage node be a validator. No financial or workload runtime
integration follows. Five equal-power validators are the first laboratory
configuration, not a production membership policy. Four votes are needed
for a CometBFT commit in that configuration; safety assumes less than
one third Byzantine voting power and liveness additionally requires
eventual network synchrony and sufficient cooperating voting power.
Replica DHVV signatures and CometBFT validator precommits are distinct.

For a new disposable lab use upstream v0.38.27 (ABCI 2.0), not an
unpinned main branch. Review security advisories and compatibility before
each later experiment. The upstream release notes describe a
state-breaking security patch; never upgrade an existing chain blindly.
Go builds the separate lab binary; the Rust production dependency tree
does not change in this increment. The upstream tag retains a v0.38.26
fallback version string, so the lab also requires the exact pinned module
version in Go build metadata. Metadata is not a provenance signature.

References:
- https://github.com/cometbft/cometbft/releases/tag/v0.38.27
- https://github.com/cometbft/cometbft/tree/v0.38.27/spec
- https://github.com/cometbft/cometbft/blob/v0.38.27/docs/guides/quick-start.md
- https://github.com/cometbft/cometbft/blob/v0.38.27/cmd/cometbft/commands/testnet.go
- https://github.com/cometbft/cometbft/blob/v0.38.27/cmd/cometbft/commands/run_node.go

## Authorization and finality are different gates

The existing DHPQ/DHVB/DHVV combined audit verifies historical evidence
against independently pinned owner-local context. It is not a live
commit authorization. A future transition needs a separate owner-signed
operation bound to chain/group identity, workload/key/replica epochs,
the exact predecessor and proposed successor, unique operation and
freshness policy, plus evidence required by the actual transition
protocol. Do not copy DHPA/DHPI/DHPQ private archives or recovery data to
the consensus network. A hash alone is not proof of authorization or
availability. Define a public/minimized independently verifiable
authorization representation and threat model before live integration;
the owner-side audit remains private.

A future ABCI application must enforce the same deterministic rules in
block execution even if mempool checks were bypassed. It must compare
against authenticated committed state, verify signatures and roles,
reject conflicting successors, stale operations and replay, and never
derive validity from each validator's local wall clock, filesystem,
network calls or private owner state. Define a deterministic time and
revocation policy and bound all input, verification and state growth.
Do not equate transaction submission, CheckTx, ProcessProposal, a block
height, or an RPC success with application-state finality. Persist
committed application state atomically with height/app hash, handle
ABCI replay/restart and use an independently bootstrapped verified
light-client/state-proof path for consumers; a remote RPC response is
not a trust root. The exact app-state commitment/proof scheme and
validator reconfiguration/recovery are not yet selected.

Membership commit and writer activation are separate. A future data-plane
adapter must enforce writer epochs at every actual write boundary and
validate the committed data position before new execution is permitted.
A hash in local DHFW, local DHMT publication, or quorum audit must not
bypass these requirements. No generic database fencing is assumed.
Failure or ambiguous state must prevent new activation, not roll back
or reset protected state automatically.

## Stage 0: isolated upstream-engine smoke lab

The script `scripts/cometbft-smoke.py` starts five fresh equal-power
validators on loopback with the upstream persistent example KV app.
The app is deliberately NOT the DecentralHost ABCI application; it accepts
unauthenticated example transactions and even supports validator updates.
Never expose it to untrusted input or connect it to tenant data. Run only
on a trusted development machine with no untrusted local processes.
No real keys, workloads, money, grants or existing state are read.
Generated disposable validator keys stay in the local test directory.
Never use them elsewhere, copy them, or commit them.

See `docs/cometbft-smoke-lab.md` for the exact command and limitations.
The script uses local RPC observations of heights and commit block IDs,
not independent signature or Merkle-proof verification. It exercises
five-node progress, four-node progress and a synthetic transaction,
a bounded three-node stall observation, then restart and catch-up.
It does not prove Byzantine safety, partition behavior, independent
failure domains, crash-atomicity of a DH application or production trust.

## Proposed recovery experiment

The [recovery freshness model](replica-recovery-freshness-model.md)
studies a separate observation quorum for offline recovery. It leaves
the accepted decision, validator voting and DHA1 requirements unchanged.

## Later integration gates

1. Confirm the isolated engine experiment on Windows and Linux.
2. Specify public/minimized authorization and deterministic state
   transition, genesis trust, proof verification, and state limits.
3. Build and test a separate Rust ABCI application with no production
   activation path. Test incorrect/competing authorizations, replay,
   determinism, commit/recovery and bounded resource use.
4. Test physically independent nodes, network partitions, clock
   assumptions, Byzantine/fault injection, verified light-client proofs,
   protected validator custody and safe reconfiguration.
5. Define and test actual writer fencing and catch-up for a selected
   database adapter before considering automated failover.

Operator admission, voting power, key rotation/revocation, shard/group
assignment, membership recovery, light-client trust periods, privacy
against validator correlation, transport, availability, incentive and
governance rules remain explicit open design decisions. This ADR does
not authorize implementation of a production consensus service.
