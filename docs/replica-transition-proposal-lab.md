# Owner-local transition proposal (DHPQ v1)

Experimental, non-activating. The owner CLI `demo-dhrp-repair-prepare-proposal`
accepts the same arguments as `demo-dhrp-repair-prepare-transition`. It creates
one fresh DHPI and a DHPQ in a single owner recovery operation and publishes
only the DHPQ. The old command remains unchanged. No raw signed DHMT or DHRM
is issued: existing DHMT verification/append does not require fencing proof.

The DHPQ uses a separate signature domain, includes the exact DHPI, successor
public key, BLAKE3 of the canonical unsigned successor roster, the original
DHPA and complete pinned staging/fresh-read evidence, and scoped signatures
from both old and next replication epochs. It is not a transition certificate.
The original DHRY deadline applies to every live verification; no renewed TTL.

Publication is exclusive at `issued/replacement-<predecessor-hash>.dhpq`
under the existing owner state lock. Any second publication for that same
predecessor in this same state directory fails, even with a different DHPI.
Preserve records and independent pins on all ambiguous failures. No automated
replacement, deletion, or reset. A saved record is not a live authorization
once its deadline expires. `demo-dhrp-repair-verify-proposal` accepts the same
pinned draft/evidence arguments, ending with `--proposal <file>
--expect-proposal <hash>`. It additionally checks the exact retained decision.

The local guard does not prevent same-account rollback, copies of the owner
state, independent competing devices/directories, or distributed split-brain.
The current journal is rechecked, not locked by this owner-local guard. No
activation, grant, TEE admission, writer fencing, consensus, journal append,
or pin advancement. The record contains private owner metadata; do not send
it to peers or commit it to source control.

## Historical audit (expired proposal only)

`demo-dhrp-repair-audit-proposal <pinned draft and device-state arguments>
--proposal <private-DHPQ> --expect-proposal <independent BLAKE3>` requires the
same independently pinned current draft, predecessor, checkpoint and device
revocation state. It reads the exact retained decision under the existing
state lock and checks all embedded evidence and both proposal signatures
at the signed DHPI issue time. It does not open an external DHPA file, ask
for recovery words, access a node, renew the deadline or return a live
capability. It rejects a still-live proposal and any inconsistent or future
intent time. Live verification is unchanged and rejects expired evidence.

The intent issue time is a signed claim, not a trusted external timestamp;
DHPQ v1 has no independent publication time proof. This audit cannot assert
that the package was actually signed before expiry, nor prove current
candidate readiness. It conservatively fails if the independent current
context has changed; archival reconciliation across revoked devices or
advanced membership/key checkpoints is not yet implemented. Commit/fencing
remain future work. The early slot check avoids needless recovery prompts;
exclusive publication and the state lock remain the actual local conflict guard.
