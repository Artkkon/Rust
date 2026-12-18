# One-time confirmation of a local placement review

This is a Windows and Linux diagnostic for synthetic identities and test files.
It has no RPC, payment, scheduling, key release, attestation or execution path.
Use a disposable local owner in a trusted terminal. Keep recovery material out
of scripts, arguments, logs, the receiver and the repository. Never use a real
wallet or production recovery phrase for this exercise.

## Owner

1. Produce the [offline review](../README.md#review-one-hosts-terms-without-deployment)
   with independent package pins and a selected peer. Save its stdout as
   `review.json` in a private working area. Preserve the exact UTF-8 ASCII
   JSON with LF line endings and no BOM. One final LF or CRLF is optional.
   Non-ASCII reviews are outside this first terminal profile.
2. Check both package digests, the declared network and storage policy, the host,
   amount and expiry independently. The 32-byte workload identity below is a
   separately provisioned cryptographic ID, distinct from the manifest's app
   name. Use an epoch from 1 through 2147483647.
3. In the owner terminal use an existing test descriptor and a new file in
   a protected directory created with `dh-owner init-vault-directory`.

```sh
dh-owner approve-local-review DESCRIPTOR review.json OWNER_DIR/approval.dhlc \
  --expect-fingerprint FINGERPRINT_32_HEX --workload-id WORKLOAD_64_HEX --epoch N
```

Read the displayed scope before entering the requested confirmation. The
existing owner recovery prompt derives the workload authority locally for
this operation. No global device enrollment or recovery data appears in the
ticket. The workload key certifies a new, ephemeral signing key for exactly
one review. That key signs the confirmation and is discarded. Its signature
does not prove physical device identity or human presence to the receiver.
The deadline is the earlier of offer expiry and 300 seconds after review
creation. Repeating approval for the same review does not change its ID.

## Local receiver

In a **fixed private directory** under the receiver's control, provision
`local-consent-policy.json` from independent trusted inputs. Keep it separate
from the ticket and the owner vault. The operator must supply the actual target
identity and the latest workload authority and epoch. Never accept these from
the ticket sender alone. The following is a template, with illustrative times.
Replace placeholders and the deadline before use.

```json
{
  "active": true,
  "workload_id": "WORKLOAD_64_HEX",
  "authority": "PINNED_WORKLOAD_PUBLIC_KEY_64_HEX",
  "epoch": 1,
  "target_peer_id": "RECEIVER_PEER_ID",
  "manifest_sha256": "MANIFEST_64_HEX",
  "wasm_sha256": "MODULE_64_HEX",
  "valid_until_unix": 1800000000
}
```

Use a private file with owner-only permissions (Linux directory 0700,
file 0600, Windows protected owner/SYSTEM ACL). Apply the same file protections
to the ticket. The policy must be at most 4096 bytes of UTF-8 JSON without a BOM.
An inactive, missing or expired policy blocks consumption. To withdraw trust,
disable the policy or advance the trusted workload epoch and key before the
next check. Serialize policy updates with verification. There is no online
revocation, rollback protection or independent proof of policy freshness.

Run the same package and offer checks as the original review with locally
trusted inputs. Append the two final options shown below.

```sh
decentralhost check-manifest MANIFEST --limits LIMITS --wasm MODULE \
  --expect-sha256 MANIFEST_HEX WASM_HEX --review-host RECEIVER_PEER_ID \
  --offers SNAPSHOT --consume-local PRIVATE_TICKET --consent-store RECEIVER_DIR
```

The receiver checks actual package bytes and compatibility, then reconstructs
the report using only its signed review ID and timestamp from the ticket.
The signatures cover the SHA-256 of the entire rendered review, including the
selected offer terms shown, package digests and peer. Use the same build on
both sides. Changes to JSON rendering can invalidate tickets. The limits file
is evaluated separately, and the offer snapshot cannot prove host availability.
An independently verified local peer, actual current offer and current
revocation state are still required before any network deployment design.

The 222-byte DHLC v1 ticket contains a six-byte header, 16-byte review ID,
eight-byte big-endian timestamp, 32-byte report digest, 32-byte one-use public
key and two 64-byte Ed25519 signatures in separate local-only domains.
The authority signature also binds the workload ID and epoch. Only after
verification does the receiver exclusively publish a private marker keyed
by workload and review ID. This is the single decision point for competing
processes. Failure to publish is a refusal. Retain all markers across
restarts. On an uncertain result inspect local state before proceeding.
Restoring, deleting or replacing the directory defeats replay protection.
This is local persistence, with no distributed agreement, guarantee after
power loss or atomic coupling to a workload transaction.

## Receiver challenge

Set `"require_challenge": true` in the receiver policy **before** issuance.
Omission or false selects the original review-ID mode. Each mode rejects
tickets submitted in the other mode. Use the same check-manifest command
through `--offers SNAPSHOT` on both sides, with the following suffixes in order.

1. Receiver appends `--issue-challenge --consent-store RECEIVER_DIR`.
   Save stdout as a new UTF-8 `request.json` without BOM and transfer a copy
   to the owner. Keep the receiver's original. Never copy the private store.
2. Owner appends `--challenge request.json`, reviews the result and follows
   the owner signing procedure above. Verify the displayed nonce separately.
3. Receiver appends `--challenge request.json --consume-local PRIVATE_TICKET --consent-store RECEIVER_DIR`.

The request binds the displayed terms, peer and package digests via SHA-256
over the compact review JSON excluding review ID, review time and the challenge
itself. The signed report includes all three. The private pin binds the
request to the exact policy bytes. Even reformatting the policy invalidates
the match. The challenge expires at the earliest of 120 seconds after issue,
offer expiry and policy expiry. Clocks must agree. The marker uses workload
and the 32-byte random nonce, so separate reviews cannot spend it twice.
Keep pins and markers for the exercise. There is no automatic garbage collection.
A challenge file alone provides no proof of the sender's identity, and
restoring older state or rolling back clocks is outside this diagnostic.

## Pinned receiver proof

For a challenged review on Windows or Linux, the owner can require a detached
receiver signature before any confirmation or recovery prompt. Obtain the
expected canonical inline Ed25519 PeerId through a trusted channel **before**
receiving the request. Never take the pin from the report or proof.

```sh
dh-owner approve-peer-review DESCRIPTOR review.json OWNER_DIR/approval.dhlc \
  --expect-fingerprint FINGERPRINT_32_HEX --workload-id WORKLOAD_64_HEX --epoch N \
  --expect-peer PINNED_PEER_ID --peer-proof SIGNATURE_128_HEX
```

The signed bytes are the ASCII domain `DecentralHost/LocalReview/receiver-challenge/v1`
followed by a zero byte, raw 32-byte nonce, issue and expiry as big-endian
u64 seconds, and raw 32-byte terms digest. The owner recomputes the digest
including the selected peer, compares the pin and verifies the signature.
The proof covers parsed challenge fields. JSON whitespace in the detached
request does not enter the signature. The original owner review formatting
requirements still apply.

Only the synthetic receiver below produces proofs, using an ephemeral key.
The normal issuer CLI has no access to a node signing key. The regular
`approve-local-review` command skips this check. DHLC v1 is unchanged and
does not tell the receiver which owner command was used. This diagnostic
does not establish permanent identity, network reachability or attestation.

## Repeat the synthetic process test

Build both binaries, set `DH_LOCAL_TEST_CLI` to the absolute path of the
freshly built `rust` executable, then run the test below. It creates a disposable
owner in memory, signs two tickets for one review and races two real verifier
processes. It skips terminal input and never uses an existing identity.

```sh
cargo build --locked --offline --bin rust --bin dh-owner
export DH_LOCAL_TEST_CLI="$PWD/target/debug/rust"
cargo test --locked --offline --bin dh-owner owner_consent::tests -- --include-ignored
```

## Two-machine synthetic exercise

Use two separate checkouts of the same revision. On each machine, build the
`rust` executable and the `dh-owner` test binary before starting the timed
exchange. Set `DH_LOCAL_TEST_CLI` to the absolute path of that local executable
and `DH_SYNTHETIC_EXCHANGE` to a new empty absolute private directory unique
to that machine. Use no production files or credentials. These manual tests
are compiled only for tests and simulate owner confirmation in memory.

```sh
cargo build --locked --offline --bin rust
cargo test --locked --offline --bin dh-owner --no-run
# Owner computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::synthetic_owner -- --exact --ignored --nocapture
# Receiver computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::synthetic_receiver -- --exact --ignored --nocapture
```

1. First copy the synthetic receiver's `peer.txt` to the owner. Verify its
   provenance separately. The owner pins it before publishing its authority.
2. Install the owner's synthetic public `authority.hex` separately on the receiver
   before any ticket is created. Authenticate this transfer independently of
   ticket contents. The fixture cannot establish trust in the transfer operator.
3. The receiver writes its local policy and publishes `target.txt` with
   offer time, hex-encoded challenge and detached signature. Copy this file
   to the owner. The owner rebuilds the M2-PINS vector, checks the independently
   fixed digests and expected STORE estimate of 772, rejects a damaged proof
   and wrong pin, verifies the original proof and issues `ticket.hex`.
4. Transfer only that synthetic ticket back. Use an atomic rename into place for
   each input, with no trailing data. Each wait is bounded to 240 seconds.
   Both machines must have synchronized clocks. Keep the exchange private and
   discard the temporary files after the run.

Transfer the files within the 120-second challenge window. The receiver runs
seven checks in a single temporary decision directory. Expected marker counts
are 0, 0, 0, 0, 0, 1, 1 for missing challenge, unknown nonce, another peer with an
otherwise matching offer, changed price, damaged signature, original ticket
and replay. The successful marker must contain the signed digest. This is a
managed file exchange, with no service identity attestation, authenticated
transport protocol, automatic revocation feed, or remote workload execution.

## Direct synthetic exchange

This alternative to the file exercise is compiled only in tests. Use the same
two builds, CLI paths and fresh private exchange directories as above. The
fixture creates its own ephemeral keys. Both operators set `DH_DIRECT_HOST`
to the receiver's literal private IPv4 address and `DH_DIRECT_PORT` to an
agreed unused nonzero TCP port. The receiver also sets `DH_DIRECT_CLIENT`
to the expected private IPv4 source address of the owner.

```sh
# Owner computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::direct::direct_owner -- --exact --ignored --nocapture
# Receiver computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::direct::direct_receiver -- --exact --ignored --nocapture
```

1. Start both roles. Authenticate and atomically install the owner's
   `client.txt` on the receiver (transport PeerId and public workload key).
2. The receiver prepares the challenge and binds its listener. Authenticate
   and atomically install its `peer.txt` on the owner immediately. The same
   ephemeral receiver key identifies the Noise endpoint and signs the challenge.
   The owner uses a distinct transport key and workload authority.
3. No further file transfer is needed. Inspect **both** test outcomes, then
   discard the temporary bootstrap files. A retry requires fresh directories
   and new pins. Initial file waits are bounded to 240 seconds. The network
   operation has a 40-second timeout including the listener wait. It does
   not interrupt an already running local subprocess.

One TCP/Noise/Yamux stream negotiates `/decentralhost/lab/local-review/1.0.0`.
The receiver sends the same synthetic target text as above, prefixed with its
big-endian u16 byte count (1–1024). The owner verifies the peer proof and
returns exactly one 222-byte DHLC ticket followed by a write half-close.
The receiver returns the raw SHA-256 of those bytes and closes its write half.
This confirms transport only. After the exchange the receiver independently
runs the seven local checks described above. No application bytes, private
keys or credentials are transferred. There is no production listener, peer
discovery, automatic pin enrollment, deployment or payment.

## Signed result exercise

The test-only protocol `/decentralhost/lab/local-review/2.0.0` keeps the
direct exchange's bootstrap, request and ticket. It replaces the byte receipt
with a decision after the receiver runs the local CLI. There is no fallback
to v1. Use the same private address variables, builds and file setup as above.
Set `DH_RESULT_CASE` on both computers to the same value. Use new private
exchange directories, keys and a fresh challenge for each run.

```sh
# Owner computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::direct::result::result_owner -- --exact --ignored --nocapture
# Receiver computer
cargo test --locked --offline --bin dh-owner owner_consent::two_machines::direct::result::result_receiver -- --exact --ignored --nocapture
```

Transfer only the authenticated bootstrap files, first `client.txt`, then
`peer.txt`. Check the outcome on both sides.

| Case | Receiver | Owner |
| --- | --- | --- |
| `accept` | CLI success and matching stored review digest | Verified acceptance |
| `reject` | Damaged device signature, explicit CLI refusal, marker absent | Verified rejection |
| `lost` | Successful consumption, deliberately close without sending the signed result | Unknown, no retry |

The 65-byte response is a status byte (1 accepted, 2 rejected) followed by
an Ed25519 signature from the pinned receiver. The signed message consists
of ASCII `DecentralHost/LocalReview/decision/v1`, a zero byte, the status byte,
and three raw SHA-256 digests in order, over the owner transport PeerId bytes,
the exact request body excluding its length prefix, and the complete ticket.
The owner requires a complete response and EOF. It treats missing, invalid
or unverified results as unknown. Unexpected errors fail the test.

This fixture recognizes only the specific refusal above. Unexpected CLI
output, process failures or unclear recording errors cannot produce a signed
refusal. A signed acceptance reports the local review decision only. Temporary
state is discarded after the test. There is no status recovery after restart,
payment, application execution or persistent admission.

## Recovering a withheld decision

Use the signed result exercise above with `DH_RESULT_CASE=status-accept`
or `status-reject` on both computers. Also set `DH_STATUS_PORT` to a second
agreed unused nonzero TCP port distinct from `DH_DIRECT_PORT`. Use fresh
directories and pins for each case. The first stream ends without a result
after the receiver signs the decision. Expect UNKNOWN at the owner.

Within the same run the owner opens one new connection to the same pinned
receiver using the same temporary owner key. The dedicated protocol is
`/decentralhost/lab/local-review/status/1.0.0`. The receiver accepts one
connection from the pinned private source and checks the Noise PeerId. The
request is exactly 64 bytes followed by a write half-close. It contains the
raw SHA-256 of the original request body followed by the raw SHA-256 of the
ticket. Neither the ticket nor the workload authority is sent again.

The receiver retains one signed frame in memory. An exact match returns
those same 65 bytes without issuing, consuming or signing again. The owner
verifies the original signature and context, then reports RECOVERED Accepted
or RECOVERED Rejected. The receiver checks the presence and contents of the
consumption marker before and after the lookup. A failed lookup leaves the
decision unknown to the owner.

This test models a withheld reply with EOF. The second exchange has its
own 40-second bound. A failed first connection to the status listener
uses up that opportunity. No reconnect loop, persistent service, recovery
after process exit, new deployment authority or payment is introduced.

## Staging the public Standard fixture

Use the signed result exercise with `DH_RESULT_CASE=stage` on both computers.
Set `DH_STAGE_PORT` to an agreed unused nonzero TCP port distinct from
`DH_DIRECT_PORT`. Use the same result_owner and result_receiver commands,
fresh private directories and the two public bootstrap files. Repeat with
`stage-corrupt` and fresh keys to flip one bit of the last WASM byte.

Only the test binary implements `/decentralhost/lab/stage-web-demo/1.0.0`.
Both operators explicitly select this public test vector before any review.
The owner sends 278 manifest bytes (web.json with LF) and 59 WASM bytes
on a pinned Noise connection, then closes the write half. The receiver
requires exactly 337 bytes and EOF. It starts with an empty private directory
and checks both independent SHA-256 pins in memory before writing either
file. The sender supplies no filenames, limits, lengths or expected digests.

The receiver checks the received files with its own limits and the local
`check-manifest` CLI including `--expect-sha256`. A successful response is
byte 1 and both raw SHA-256 digests in manifest/module order followed by EOF.
Only then does the owner connect to the separate review port with the same
pins. The receiver uses those received files for the challenge and decision.
Expect VERIFIED Accepted. A digest mismatch returns byte 0 and EOF before
any challenge or ticket. Transport or static-check errors fail the exercise.

This fixture is public to both endpoints. It never executes the module or
retains a deployment. The check is not hardware attestation or evidence of
execution. It grants no right to transfer private packages, access plaintext
replicas or release keys. The existing encrypted storage path is unchanged.
