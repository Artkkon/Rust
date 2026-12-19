# DHEX v1 — proposed execution permission laboratory

Status: draft for review; no production execution authority. DHLC review, STORE permission, staging and attestation are not execution grants. Existing trust and admission policies remain unchanged.

## Signed scope

Use a distinct versioned domain `DecentralHost/ExecutionPermission/v1` and a canonical, bounded binary encoding. Bind workload ID, workload authority epoch, target authenticated PeerId, manifest SHA-256, WASM SHA-256, privacy profile, explicit CPU/memory/disk/GPU budgets, issued-at and expiry, and a random nonzero 32-byte nonce. The independently pinned workload authority is the proposed signing role; never accept a key supplied solely by the ticket. Proposed wire layout below; review before implementation. No root or signing secret enters the worker.

## Proposed wire layout

All integers unsigned big-endian. Concatenate magic `DHEX` followed by bytes 0 and 1, workload ID (32), authority epoch (4), PeerId length (1), canonical PeerId bytes (1–64), manifest digest (32), WASM digest (32), privacy tag (1: standard=1, preferred=2, confidential=3), CPU millicores, RAM MiB, disk MiB, GPU VRAM MiB (four u64), issued-at and expiry Unix seconds (two u64), nonce (32), Ed25519 signature (64). Total length 253–316 bytes. Sign the domain ASCII bytes followed by a NUL and the complete unsigned body. No trailing data. Decode PeerId and require exact re-encoding. Reject unknown tags, zero workload/digests/nonce, invalid epoch, zero CPU or RAM, and expiry not strictly after issuance. Proposed lab TTL at most 300 seconds; require issued-at <= now < expiry. Resource values must additionally satisfy independently verified host and lab policy. Zero disk or GPU may be valid. This is a start authorization window, not a runtime deadline.

## Verification and consumption

Reject malformed, noncanonical, oversized or unknown-version input before use. Verify the signature strictly and compare every scope field against independently trusted local context. Verify current epoch, authenticated target, actual staged bytes, host approval, backend capability and existing privacy/TEE policy. A valid signature alone is insufficient. Recheck expiry and policy before consumption. Use a durable atomic consume operation keyed by authority/workload/epoch/nonce; concurrent attempts must admit at most one. Persist consumption before starting any worker. Crash after consumption burns the permission; never automatically retry execution. Reject on unavailable or corrupt replay state. Define retention and rollback protection before production use. The initial lab uses only the fixed embedded demo; no gateway or delivered package activation.

## Required negative tests

- Mutate each signed field and signature; reject truncation, trailing bytes, unknown version and cross-domain DHLC signatures.
- Reject wrong pinned authority, workload, epoch, peer, package digests, profile or budget; reject zero nonce and invalid time boundaries.
- Reject missing host approval, unsupported backend and failed existing privacy checks even with a valid signature.
- Reject replay, concurrent double consumption, restart replay and corrupt/unavailable consumption state.
- Simulate crash after durable consumption but before spawn; retry must fail closed.
- Verify no production runtime, payment, STORE or admission path is enabled by this lab.

## Implemented laboratory boundary

Only the embedded standard-profile demo is connected to the test supervisor.
The host policy, expected scope and clock are fixtures. The lab samples time
before consumption and again before calling the supervisor. Expiry, a backward
step or a failed second reading leaves the permission spent. This does not
establish trusted time or an atomic check at the instant of guest startup.

### Loss of a single consumption record

The fixture provisions two private subdirectories, `witness` and `primary`.
For a verified permission, publish the same consumed name exclusively in that
order using the existing platform file helpers. Both publications must succeed
in this attempt. Never remove the first record to compensate for a failed second
write. A partial attempt can therefore spend a permission without running it.
An unavailable first directory denies execution without guaranteeing a burn.

The check uses name occupancy. A corrupt file still blocks reuse. If the witness
is lost after success, a retry can recreate it but collides with the primary.
If the primary is lost, the witness prevents the retry before any second write.
There is no general consistency scan, repair protocol or automatic directory
initialization. Switching an old single-record store to empty directories would
discard history. Use fresh test fixtures only.

Both names share one filesystem and trust boundary. Removing both records,
restoring an older snapshot or replacing both directories can allow replay.
The experiment assumes stable protected directories during publication and
does not establish power-loss durability or rollback protection. Before any
production adoption, agree how to anchor state independently, recover safely
and bound retention. No delivered bytes or production admission path use this lab.

### Joint rollback experiment

In the fixed-demo tests the two local publications return their exact 32-byte
consumption ID. Before the second clock sample the harness requires an explicit
successful claim of this ID. The model uses one mutex-protected set shared by
the attempts in a test. It is outside the simulated disk snapshot but lives
only in the test process. No service, new signing role or wire format is defined.

Each attempt uses fresh empty local directories. Two concurrent copies can
both publish locally, yet only one can claim the ID and run the embedded demo.
A subsequent copy with the same ID is rejected. A different nonce can succeed.
An unavailable registry or lost acknowledgement blocks the guest. Already
published names remain in place. If the claim committed before the response
was lost, a later clone also loses the claim. These are explicit test attempts,
not an automatic retry protocol.

The negative control discards the set along with both local records. Two
fresh histories then accept the same permission. This documents the failure
boundary. The experiment does not establish persistence across restart,
multi-host consistency, recovery after partial writes or resistance to rollback
of the registry itself. Choosing a real trust boundary requires separate review.

### Read-only recovery after an interrupted attempt

The test harness derives the same consumption ID from a locally known
authority, workload, epoch and nonce. The file name and exclusive creation
rules stay unchanged. The v2 lab marker contains the bytes of
`DHEX consumed v2`, NUL, its ASCII role (`witness` or `primary`), NUL and
the raw 32-byte ID. This catches accidental substitution. The contents
are not authenticated and do not bind all ticket fields.

The reader opens each private file through the existing platform helper and
reads at most the expected length plus one byte. Both exact matches yield
`BothMarkersPresent`. Anything else yields `Indeterminate`, including the
old v1 contents. Occupied names still block exclusive publication. There
is no migration, repair, claim, retry or worker start in this read path.

The two reads assume stable local files and do not form an atomic snapshot.
A process exiting before the claim, a lost response after insertion and a
completed demo all leave indistinguishable local evidence. Neither diagnostic
reports the registry decision, guest start or completion. Keep the outcome
unknown. A future recovery protocol would need independently retained evidence
of outcomes and an approved trust model. No production authority is implied.

### Local supervisor outcome

The fixed-demo path reserves a fresh private `outcome-<hex consumption ID>`
directory after the registry claim and before the final clock check. An
existing directory stops the attempt before supervision. The supervisor
publishes `report` exclusively after returning an observation. The caller
requires a matching readback. No publication or read error triggers a retry.

| Local observation | Meaning |
| --- | --- |
| Completed | The supervisor accepted the exit, PID markers, exact fixed reply and deadline checks. |
| Failed | The supervisor rejected the worker exit or its evidence. |
| Timeout | The supervisor observed its deadline. Guest side effects remain unknown. |
| Cancelled | The supervisor observed cancellation. The current fixed-demo caller supplies no cancellation signal. |
| Unknown (None) | Missing or inconsistent local evidence. No inference about whether execution started or finished. |

A caller with the retained expected scope and pinned authority can query
`outcome::lookup` after losing a response, without reissuing a permission.
The query requires both v2 markers and an exact 103-byte report. The layout
is DHOR plus bytes 0 and 1, SHA-256 binding of the domain, authority and
canonical DHEX transcript (32), observation tag (1), SHA-256 of the checked
fixed reply or zeros for other observations (32), and SHA-256 of the preceding
bytes (32). The reader compares against the four canonical encodings. It
reads at most 104 bytes. A historical lookup does not renew the start window.

A crash before publication leaves the outcome unknown. A failed publication
may have made the file visible, so a subsequent read can still find a report.
This is a local observation for a trusted test directory, with no remote proof,
authenticated status protocol, atomic multi-file snapshot or power-loss
guarantee. The checksum cannot detect deliberate rewriting by the same user.

### Recovering the fixed demo response

The supervisor moves its validated buffer to the publisher only on Completed.
The publisher creates a private `response` in the reserved outcome directory
before the existing DHOR v1 `report`. Both files use exclusive publication.
The normal path reads back the result before reporting success. Failed,
Timeout and Cancelled accept no payload.

A local caller can use `outcome::lookup_reply` with the retained scope and
pinned authority. It requires a matching Completed report, both consumption
markers and the exact fixed demo bytes. The read limit is the fixed response
length plus one byte. Missing, truncated, altered or oversized data yields
None. The response never comes from a reconstructed constant or a second
read of the worker's scratch file.

After a crash between publications the response alone cannot be retrieved
through this interface. Historic status-only reports still support lookup.
A missing payload does not erase a recorded status or authorize a retry.
This experiment stores only the public fixture. It introduces no network
endpoint, arbitrary workload retention policy or remote authentication.

### One-shot loopback delivery

The test-only delivery module uses the existing loopback TCP, Noise and
Yamux transport on an ephemeral port. Its protocol ID is
`/decentralhost/lab/fixed-outcome/2.0.0`. It has no CLI or production listener.
The host key must match the independently retained DHEX target. The host
operator separately pins the authorized client PeerId. The client uses its
own retained scope and authority. DHEX does not grant general read access.

Before binding, the host snapshots a verified public demo response through
`lookup_reply`. Later disk changes do not revoke that one snapshot. The stream
handler receives the client pin, query context, response bytes and a
single pre-bound local receipt slot. It has no peer-controlled path,
signing callback, worker or consumption operation.

The request is 64 bytes. The client flushes and keeps writing enabled. The first 32 bytes
are SHA-256 over the ASCII domain `DecentralHost/FixedOutcomeQuery/v1`,
a NUL, the 32-byte local report binding and the client PeerId bytes. The last
32 bytes are a fresh nonzero client challenge. The host accepts one matching
request from the pinned peer. Both sides use the acknowledgement exchange
below within their existing deadlines. No automatic retry or guest restart
is triggered by a transport error. The loopback API cannot select LAN or Relay.

### Explicit private IPv4 delivery

The opt-in test API is `delivery::lan::Route`. The existing `Pending::bind`
and `delivery::fetch` remain loopback-only. There is no environment switch,
automatic address discovery, CLI, Relay fallback or production listener.

Both operators independently provision the ordered arguments to
`Route::new(host_ip, client_ip, port, host_peer, client_peer)`. The two
literal RFC1918 IPv4 addresses must differ, the port must be nonzero and
the two pinned PeerIds must differ. Both sides retain the same expected
scope and authority locally. The signed scope's target must match the host
pin. A route alone grants no execution authority.

On the host, `route.bind(root, host_key, expected, authority)` checks the
local identity and snapshots the public fixture before binding only the
specified address. The caller drives the returned one-shot `serve()`.
On the client, `route.fetch(client_key, expected, authority)` checks the
local client pin before dialing. The OS chooses the source interface. The
listener rejects a different observed source IPv4 address, including one
caused by routing or address translation. Both sides still require the
pinned Noise identity. No alternative interface or destination is retried.

The LAN protocol ID is `/decentralhost/lab/fixed-outcome/lan/2.0.0`.
The first 32 request bytes are SHA-256 over the ASCII domain
`DecentralHost/FixedOutcomeLan/v1`, NUL, the original 32-byte loopback
query context, host IPv4 octets, client IPv4 octets and big-endian u16 port.
Both modes use the same challenge, echo and acknowledgement rules. A new
delivery needs a fresh explicit bind. No permit is consumed by delivery.

### In-session acknowledgement

Version 2 is incompatible with the v1 half-close order. Negotiation offers
only v2. The v1 domain labels for the unchanged query context and LAN
binding remain unchanged. All fields have fixed lengths.

1. The client flushes its 64-byte query Q. The host checks its context and
   nonzero client challenge. The next client bytes belong to the acknowledgement.
2. The host flushes Q, the exact saved public response R and a fresh nonzero
   32-byte server challenge S, in that order.
3. After checking Q, R and S, the client writes the 32-byte SHA-256 digest A
   of ASCII `DecentralHost/FixedOutcomeAck/v2`, NUL, Q, R and S. It closes
   its write half. The host requires the matching A and EOF.
4. The host checks or records local history as described below.
5. The host writes SHA-256 of ASCII `DecentralHost/FixedOutcomeConfirmed/v2`,
   NUL and A, then closes its write half. The client requires this exact
   confirmation and EOF before returning the response.

A successful serve returns Acknowledged. Only the pinned Noise session
authenticates these messages. The digests alone prove neither identity nor
execution. The acknowledgement concerns the received frame, with no evidence
of client persistence, display or use. A client can lose the final confirmation
after the host has verified its acknowledgement. A timeout or close error on
either side does not establish non-delivery.

### First recorded acknowledgement

The wire protocol stays at v2. The host selects a single private file named
`<hex query context>.dhack` under the local root before accepting a connection.
The context includes the scope, authority and client. LAN also includes the
ordered address pair and port. Loopback deliberately ignores ephemeral ports.
No client-supplied name is used.

After validating the current acknowledgement and EOF, the host checks for a
valid historical record. If absent it publishes one with exclusive creation
and verifies it by reading it back before sending the final confirmation.
An existing valid record stays unchanged. It never substitutes for a fresh
acknowledgement. A malformed occupied file blocks publication and is not
repaired. Concurrent first writers may see a publication conflict. An I/O
error withholds the final confirmation. Blocking file work can finish after
the network deadline, so a failed exchange can still leave a record.

The 134-byte record is ASCII DHAC, bytes 0 and 1, Q (64), S (32) and A (32).
Both challenges must be nonzero. The reader checks exact size, context and
the acknowledgement digest against the fixed public response. With a locally
retained scope, authority and client, use `delivery::history` for loopback
or `Route::history` for LAN. These queries perform no writes, network calls
or execution and do not need the worker or saved output files.

`AcknowledgedAtLeastOnce` means a matching local record was found. It says
nothing about the latest attempt, count or time. Otherwise the answer is
`Unknown`. The record assumes a protected, stable directory and the same
demo version. It is unsigned and provides no protection against local
fabrication, deletion, rollback or power loss. No automatic retention policy
or remote status endpoint is introduced.

### Optional client recovery

The v2 wire exchange and existing `fetch` calls are unchanged. To retain
the public fixture locally, explicitly supply a pre-provisioned private client
directory to `delivery::fetch_saved` or `Route::fetch_saved`. The client uses
the locally computed query context as the file stem. A different scoped
permission, authority, client or LAN route selects a different pair of files.

After validating the echo, exact response and nonzero server challenge,
the client creates or verifies `.dhreply` before sending its ACK. The record
contains ASCII DHCR, bytes 0 and 1, the 32-byte context and received payload.
A storage failure here prevents ACK. Only after checking the host confirmation
and EOF does the client create or verify `.dhconfirm`. This record contains
ASCII DHCF, bytes 0 and 1, Q (64), S (32) and the host confirmation (32).
Both files use exclusive publication, bounded exact reads and readback.
Occupied corrupt files are never overwritten. Publication may complete after
a timeout. A failed fetch can therefore leave readable data.

Use `delivery::recover(root, client_peer, expected, authority)` or
`route.recover(root, expected, authority)` without reconnecting.

| Local state | Meaning |
| --- | --- |
| Unknown | Missing, inaccessible or invalid response. A confirmation alone cannot supply bytes. |
| Saved(bytes) | Exact stored bytes are available. No valid confirmation was found. |
| ConfirmedAtLeastOnce(bytes) | The stored response and a matching historical confirmation are available. |

The two records describe a context across attempts. The first valid
confirmation can be older than the latest fetch. Each new exchange still
requires fresh verification. Recovery never sends an ACK, repairs files,
starts a worker or retries a request. These unsigned files assume stable,
protected local storage. They do not establish persistence after power loss,
resist local fabrication or authorize storage of arbitrary tenant data.
