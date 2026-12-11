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
or pin advancement. Historical reconciliation and commit/fencing remain future
work. The record contains private owner metadata; do not send it to peers.
