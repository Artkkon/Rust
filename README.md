# DecentralHost

Decentralized workload hosting built with Rust, libp2p and Wasmtime.

## Current capabilities

- P2P node discovery and workload placement.
- Encrypted workload payloads and encrypted state snapshots.
- Wasmtime-based sandbox execution.
- Host resource telemetry and signed service receipts.
- CPU TEE admission policy foundation (see below).

## Creating a tenant identity

On the owner's computer, create a fresh identity and recovery phrase in an
interactive terminal. For example, to use tenant slot zero, run:

```sh
./dh-owner generate-identity tenant.dhti 0
```

The command displays a newly generated 24-word phrase once, then asks for a
passphrase and confirmation of both values through hidden terminal prompts.
It refuses to display the phrase when standard output is redirected. Store
the phrase offline; never paste it into a file, command line, ticket or chat.
Only after confirmation does the command publish the public descriptor at a
new path and print its fingerprint. Keep a backup of the descriptor and an
independent trusted copy of its fingerprint. Each creation generates a fresh
random Tenant ID.

To make a descriptor for an already backed-up phrase, use
`create-identity <file> <tenant-slot>`. To verify recovery of an existing
identity, use its original descriptor with `verify-recovery`.

## Checking a tenant recovery descriptor

Extract the release archive on the owner’s computer. Run the included
`dh-owner` from the extracted directory, using the public DHTI v2 file and
the 32 hexadecimal digits of the fingerprint saved with your trusted backup.

```sh
./dh-owner verify-descriptor descriptor.bin --expect-fingerprint "$TRUSTED_FINGERPRINT"
```

On Windows use `.\dh-owner.exe` in PowerShell. A successful check exits
with status zero. You can run this command without starting a hosting node.

To check that your backup restores the keys in the descriptor, run this
command on the owner’s computer with the independently saved fingerprint.

```sh
./dh-owner verify-recovery descriptor.bin --expect-fingerprint "$TRUSTED_FINGERPRINT"
```

After verifying the descriptor, the CLI prompts on the local terminal for the
24 English words and the BIP-39 passphrase with input hidden. Press Enter at
the passphrase prompt if the original passphrase was empty. Success confirms
both the Ed25519 and X25519 public keys match the backup.

## Owner-side workload key envelope files (experimental)

`dh-owner create-workload-key <descriptor> <envelope> --expect-fingerprint <hex> --workload-id <hex> --profile <profile> --manifest-hash <hex>` creates a random epoch-1 DEK after checking the pinned DHTI descriptor and interactive recovery material. It saves a signed DHWS v1 wrapper around the existing HPKE-wrapped DHWE v1 record at a new path; it never replaces a file or prints the DEK. Previously created unsigned DHWE files are not modified or silently accepted by this command pair; preserve them for an explicitly reviewed recovery/migration procedure. Supply a 32-hex-digit trusted descriptor fingerprint, a 64-hex-digit workload ID, a 64-hex-digit manifest hash, and `standard`, `preferred`, or `confidential`.

After successful creation, the command prints the BLAKE3 hash (64 hex digits) of the complete signed DHWS record. Retain the workload context, epoch and hash independently of the envelope. `dh-owner verify-workload-key` requires the same arguments plus `--epoch <1..2147483647> --expect-envelope-hash <64 hex>` and verifies that the owner can open exactly that pinned envelope for the independently supplied context. The exact bytes are hashed before structural parsing, signature verification and HPKE decapsulation. A missing pin is an error. No key is returned. The manifest hash is supplied by the caller; this command does not parse or authorize a manifest. First initialize a new vault directory with `dh-owner init-vault-directory <new-directory>` inside an existing trusted location on a supported local filesystem (e.g. NTFS or ext4; Unix publication requires hard links). The immediate parent must have current-user ownership and mode 0700 on Unix, or a protected owner/SYSTEM DACL on Windows. Existing directories are never silently changed. New envelope files use mode 0600 on Unix or an owner/SYSTEM DACL on Windows. Windows owner-vault files and directories now supply the protected DACL to NtCreateFile (FILE_CREATE relative to the checked parent, no sharing for files) at creation and verify it on the resulting file/directory handle before use. They do not fall back to default creation permissions or apply a post-creation ACL repair. Unsupported filesystem or owner/DACL configurations fail closed; this does not extend the trust boundary to hostile privileged or same-account processes. Reads check ownership and permissions on open file handles; Windows accepts only the strict protected two-grant DACL (owner or OWNER RIGHTS and SYSTEM, full access), rejecting other or inherited ACEs. Reparse points/symlinks at the final file and immediate parent are rejected. Descriptors remain public backup files. On Linux, private envelope operations and vault initialization walk every ancestor using no-follow directory descriptors, reject owners other than root/current user and writable ancestors (except root-owned sticky directories such as /tmp), reject parent traversal, and use openat/mkdirat/linkat/unlinkat relative to checked descriptors. On Windows, owner-vault paths must be on a local fixed drive. Every ancestor is opened without following its final reparse point and the entire directory chain is held without delete sharing during file operations. Only the local drive root is opened by absolute verbatim path; each following ancestor, private file read, directory creation, temporary creation and publication uses the checked parent handle and single-component names; parent traversal, device paths, alternate streams, ambiguous names and network paths are rejected. Every opened Windows ancestor also passes a conservative owner/DACL audit: the current user, SYSTEM, local Administrators and the specific TrustedInstaller service SID are trusted. Other trustees may read, traverse or create new entries, but must not have grants to delete or mutate existing entries, attributes or security descriptors; unknown ACE forms fail closed. Deny entries are not used to excuse broad grants. This removes repeated absolute path resolution within the ordinary private-file operations; already-authorized handles, privileged changes, drive mappings and unusual ACL configurations remain outside the boundary. Other Unix targets also require trusted ancestors. Same-account and privileged processes, hostile ancestors, nonstandard ACL configurations and Windows crash durability are outside the verified boundary. Keep a trusted backup. A process interrupted before publication may leave an encrypted `.owner-*.pending.dhwe` orphan; do not treat it as a committed envelope. After publication the final name may exist even if the command did not report success. Windows publication creates the exclusive temporary file via NtCreateFile with RootDirectory set to the checked parent, and renames the same open file with NtSetInformationFile/FileRenameInformation, ReplaceIfExists false, relative to that same parent. The entire checked ancestor chain remains locked until close. On pre-publication errors it marks only that open object for deletion; failed cleanup leaves an orphan instead of deleting a path. Unlike Unix hard-link publication, a successful Windows rename removes the temporary name in the same operation. There is no absolute-path fallback for publication; Windows power-loss durability is not established. Verify the final signed file with the independently trusted context before retrying; never overwrite it. Orphans are not automatically promoted or removed. Unit tests exercise abrupt subprocess exit at six publication checkpoints (including a partial write), retries and preservation of existing records. These tests are not power-loss or filesystem crash-durability tests. The caller must enforce unique workload IDs and keep the expected context independently; a second output path can hold a different epoch-1 envelope. Do not publish owner files or recovery material. The DHWS wrapper authenticates the exact inner envelope using Ed25519 with the recovery-derived workload authority for the expected ID and epoch, in a distinct vault signature domain. No public key from the envelope is trusted, and no global tenant identity is included. Signature verification precedes HPKE decapsulation. An independently trusted hash rejects even a different valid owner-signed envelope of the same epoch. A trusted current epoch rejects older versions. Do not compute the expected hash from the untrusted file being verified, and do not roll back the pin together with the file. The CLI does not maintain an authoritative latest-version record: if the pin is lost, stale or rolled back, it cannot establish freshness. Existing signed files retain their format, but require an independently established pin for verification. A durable trusted index, automatic anti-rollback authority, protected OS vault, IPC, signed operations, atomic key rotation and host key release remain unimplemented. Confidential execution remains disabled until verified TEE key release exists.

## Checking a workload manifest before placement

From the repository root, compare a workload request with a host's limits:

```sh
cargo run --locked -- check-manifest examples/manifests/web.json --limits examples/manifests/host-limits.json
```

In a release archive, the same subcommand is available on `decentralhost`
(`decentralhost.exe` on Windows). Supply both files as UTF-8 JSON, up to 64 KiB
each. The example limits can be replaced with the operator's own limits.
The command runs locally and returns zero when the v1 declaration passes
validation. On failure it writes the reason to stderr and exits with an error.
Success covers the declaration and the supplied limits. Placement also requires
an available host, a compatible runtime and, for Confidential workloads, verified
TEE evidence.

### Inspect an HTTP WASM package locally

Append `--wasm` and the path to your binary module to check its interface before placement.

```sh
cargo run --locked -- check-manifest examples/manifests/web.json --limits examples/manifests/host-limits.json --wasm app.wasm
```

This optional check accepts a binary core module up to 16 MiB and a WASM
manifest with an inbound TCP port. It checks Wasmtime validation, no imports,
one private wasm32 memory exported as `memory` with at least one standard page
and an initial size within the declared memory, and an exported
`handle_http(i32) -> i64`. It never instantiates the module or calls its start
function. A valid interface can still trap or produce invalid responses.

On success the command prints separate SHA-256 fingerprints of the exact
manifest and module bytes it checked. Even a JSON whitespace or BOM change
affects the manifest fingerprint. Compare both with independently trusted
values to detect a change. The output supplies no signature, proof of origin,
execution permission, or guarantee that a later read sees the same bytes.

To require an exact match, append `--expect-sha256 MANIFEST_HEX WASM_HEX`
after `--wasm app.wasm`. Supply both expected digests from an independent
trusted record, manifest first. Each must contain exactly 64 hexadecimal
digits, in either case, without spaces or a prefix. Pass the original files
unchanged between systems. Converting CRLF to LF also changes the digest.
A mismatch or failed static check returns a nonzero exit code with a reason
on stderr and no success output. The limits file is validated separately and
is outside this pair of fingerprints.

### Review one host's terms without deployment

Use a private copy of a node's version 1 `host-offers.json` catalogue (up to
8 MiB). Select the intended publisher's libp2p PeerId independently. For
example, after setting the four shell variables and providing the files:

```sh
cargo run --locked -- check-manifest examples/manifests/web.json \
  --limits examples/manifests/host-limits.json --wasm app.wasm \
  --expect-sha256 "$MANIFEST_HEX" "$WASM_HEX" \
  --review-host "$PEER_ID" --offers "$OFFERS_FILE"
```

The command checks both pins, the package and the selected remote offer's
version and validity window. It never substitutes the local offer or another
host. A successful review writes one JSON object with a fresh review ID, both
digests, the parsed manifest, target, offer version, Unix timestamps in seconds,
and an itemized STORE estimate. Prices and the offer version are decimal
strings to preserve large integers. Invalid input or an overflowing estimate
fails without printing a review.

The estimate applies the prototype STORE rates to the raw module size
(whole MiB rounded down, minimum one) and requested RAM and VRAM. It excludes
execution time, transfer charges and packaging overhead. Treat the snapshot
as unverified. The command cannot establish that the offer is current on
the network, the limits belong to this peer, or the host can satisfy the
requested privacy profile. It does not open a node store, make a connection,
sign, pay, reserve resources or execute code. Keep the report private.

### Confirm a local review once

The [local consent exercise](docs/local-review-consent.md) lets a test owner
approve one review on Windows or Linux. A separate local receiver recomputes
the report and consumes the approval in a private directory. This exercises
signatures and replay rejection only. It grants no right to deploy.

## Running a node

```bash
cargo run -- p2p 9001
```

With explicit `p2p` arguments, pass the bootstrap multiaddress immediately
after the port. Use a reachable peer with an independently verified PeerId,
for example `/ip4/<ip>/tcp/<port>/p2p/<peer-id>`. The argument-free launch
and Desktop read `DECENTRALHOST_BOOTSTRAP` at startup. With no bootstrap,
a fresh node can listen without discovering any peers.

### Experimental Circuit Relay v2 tools

The standalone [relay lab](tools/relay-lab) has its own lockfile. It uses
temporary identities and does not start the hosting node, Desktop or WASM.
Build both binaries and run the local measurement from the repository root.

```sh
cargo build --manifest-path tools/relay-lab/Cargo.toml --release --locked --bins
cargo run --manifest-path tools/relay-lab/Cargo.toml --release --locked --bin dh-relay-lab
```

The default lab binds a child relay to IPv4 loopback on a system-assigned
port. Only two pinned clients can use it. It allows one reservation and one
circuit, with libp2p limits set to 10 seconds and 64 KiB per circuit. The
child stops on control pipe closure or after 25 seconds. The parent samples
child process memory and CPU in three windows. `TRAFFIC` counts both relay
TCP streams including protocol setup, excluding IP and VPN overhead.
`DELIVERED` requires a matching 32-byte echo on the pinned circuit and
confirmation from the child. These figures describe a short local session.

`dh-relay-pair` is a separate, opt-in client for an approved, reachable
Circuit Relay v2 endpoint. It never binds a direct TCP listener. The local
lab cannot serve other machines. Both peers need the same verified relay
address in the exact IPv4/TCP form shown above. The relay must advertise
that address for reservations.

1. Run `dh-relay-pair receive` and `dh-relay-pair send` on separate machines.
   Each prints a temporary public PeerId. Exchange the IDs privately and
   verify them. Enter the approved relay address on both machines.
2. Enter the sender ID on the receiver. Wait for `RESERVED`, then enter
   the receiver ID on the sender within 90 seconds.
3. Check for `ECHO_SENT` on the receiver and `DELIVERED` on the sender.
   Only the sender verifies the returned challenge. Record the last stage
   and exit status on failure. Keep addresses and IDs out of reports.

After local pin validation, a failed network attempt writes one `DIAGNOSTIC`
line to stderr before `FAILED`. Share just those two lines and the exit code.
The diagnostic contains the role, address category, first TCP outcome, last
confirmed step and elapsed milliseconds. It observes the actual connection
without an extra probe. The prompts contain temporary IDs and stay private.

- `scope=loopback` is local to one machine. For `scope=private`, check that
  both clients have a route to the same relay. Different VPNs can use the same
  private address ranges. `scope=other` makes no reachability claim.
- `last=pins_checked` means only the local inputs were checked. `tcp=pending`
  means the transport reported no result before the attempt ended. Only an
  actual socket timeout is labelled `tcp=timeout`. Other failures are grouped
  as `refused`, `unreachable`, `denied` or `other_error`.
- `last=tcp_connected` precedes relay verification. `relay_verified` confirms
  the pinned relay. `reserved` confirms a receiver reservation. Even
  `circuit_verified` still needs the matching echo for delivery.

The pair exchanges a single random challenge. It provides no file transfer,
automatic discovery, direct fallback or evidence of workload acceptance.

#### Optional one-session relay

For a three-process exercise, an operator can run `dh-relay-lab --serve-once`
on a separate authorized host. Start the pair clients first so each can show
its temporary ID. Use a single local IPv4 interface and TCP port that are
already reachable by both clients. This tool cannot publish a host behind
NAT, open a firewall, or turn a VPN server into a relay automatically.

- Enter `/ip4/<local-interface>/tcp/<port>`, then the verified sender ID
  and receiver ID, in that order. Wildcards are rejected. Port zero requests
  a system-assigned port on loopback only. Other ports must be at least 1024.
- Type `SERVE` to open the listener. Give the printed `LOCAL_RELAY` address
  privately to both clients and continue from step 2 above. Leave stdin open.
  Press Enter to cancel. The listener exits after one circuit or 120 seconds.
- The allowlist is applied after Noise. Other hosts with network access can
  still attempt TCP handshakes. Use this experiment only in an authorized
  environment. `RELAY_ENDED` reports closure. Verify `DELIVERED` at the sender.
- A second reservation or circuit over quota emits `RELAY_REFUSED` and leaves
  the existing channel intact. An active channel that reaches its duration
  or data budget closes. The byte limit applies to relayed traffic including
  protocol overhead and can be crossed by a buffered write.

Run `cargo test --manifest-path tools/relay-lab/Cargo.toml --release --locked`
for isolated checks. Network tests use ephemeral IDs and loopback only.

## Recovering one encrypted demo snapshot

On Windows and Linux, use existing, distinct node identities and an isolated operator-controlled TCP bootstrap with its full PeerId. Keep the host in its original working directory. Use a new absolute file in a private directory created with `dh-owner init-vault-directory`. Pass the reference privately from the sender to the host and the checker. Never publish it or derive trust from the recovering host's files.

```text
rust p2p <sender-port> <bootstrap> demo-deploy --save-recovery-pin <new-absolute-path>
rust p2p <host-port> <bootstrap> demo-reprovide --bind <IPv4> --host <host-peer> --client <client-peer> --pin <absolute-path>
rust p2p <client-port> <bootstrap> demo-check-provider --host <host-peer> --client <client-peer> --pin <absolute-path>
```

The sender saves the slot, SHA-256 of the sealed JSON and demo discovery key **before** placement. Confirm placement separately. Stop the regular processes for the chosen instances first. Recovery accepts a single canonical stateless Standard HTTP demo up to 256 KiB and holds the approved bytes until stopped. The bootstrap must use `/ip4/<IPv4>/tcp/<port>/p2p/<peer>` on a private IPv4 network or loopback. A DHT announcement can disclose stable metadata through other participants. Use an isolated network.

Only the approved client can fetch the snapshot. The checker starts with an empty routing table and needs both discovery and exact bytes within 40 seconds. A read uses existing demo SERVE accounting. Restarting creates no STORE receipt. This mode does not execute workloads or recover tenant secrets.

### Direct QUIC demo check

Include `vendor/` in partial source exports. The root manifest uses a [local patch to libp2p-quic 0.14.0](vendor/libp2p-quic-0.14.0/DH-PATCH.md) so a concurrent child process on Windows cannot keep the listener's UDP port open through a duplicated socket.

This optional Windows/Linux experiment checks one pinned snapshot over a single QUIC v1 connection. Use the same sender reference as above. Exchange both peer identities and the two approved UDP endpoints independently. A public endpoint may differ from the local bind address. There is no address discovery, forwarding service or automatic fallback in this mode.

```text
cargo build --locked --offline --bin rust --features demo-quic
rust p2p <host-port> /ip4/<client-ip>/udp/<client-mapped-port>/quic-v1/p2p/<client-peer> demo-quic-serve --bind <host-local-ip> --host <host-peer> --client <client-peer> --pin <absolute-path>
rust p2p <client-port> /ip4/<host-ip>/udp/<host-mapped-port>/quic-v1/p2p/<host-peer> demo-quic-check --bind <client-local-ip> --host <host-peer> --client <client-peer> --pin <absolute-path>
```

Use the executable from `target/debug`. Stop ordinary processes for these test identities. Each local port identifies an existing instance and its UDP bind port. Use UDP ports 1024–65535. For LAN use private IPv4 on both ends, or use 127.0.0.1 on both ends for loopback. A WAN bind can also use a local shared IPv4 interface. Start both sides close together, server first. The server opens its UDP mapping and the checker dials. The exchange has a 45-second deadline. A changed mapping or unavailable direct path requires a new attempt.

Count the pair only when both exit successfully, the client prints `DIRECT VERIFIED encrypted snapshot` and the server prints `DIRECT ACK RECEIVED`. The client checks the exact sealed JSON, size limit, SHA-256, slot and discovery key before acknowledging a fresh challenge. No plaintext, storage or service receipts, workload execution or DHT publication are involved. A successful run only describes this pair at that time. Keep endpoints and pins out of reports.

### Signed QUIC demo read

The v2 experiment negotiates one authorized read between two explicitly approved Ed25519 peers. Build both ends from the same revision with `cargo build --locked --offline --bin rust --features demo-quic-fixture`. The `demo-quic` feature supports the wire protocol on its own. Only the fixture can issue a test grant for a newly generated synthetic snapshot. It uses a dedicated ephemeral publisher key and never imports a tenant key.

After building, run `node --test tools/demo_quic_pair.test.cjs` to check direct and relayed loopback exchanges, refusal of a different issuer and expired-window refusal. Set `DH_TEST_BIN` to override the default debug executable.

For a reproducible pair, use Node.js 24 and a trusted coordinator. Pick a fresh, random, nonzero 32-byte workload identifier encoded as 64 lowercase hex characters. Keep all pairing records private. Start the client first.

```text
node tools/demo_quic_pair.cjs <absolute-rust-executable> auto wan <workload-hex> client --check-replay
node tools/demo_quic_pair.cjs <absolute-rust-executable> auto wan <workload-hex> publisher <approved-client-peer> --check-replay
```

- The coordinator approves the client PeerId from its local `PAIR` record before launching the publisher. Send each process the other approved JSON record on stdin, without the `PAIR ` prefix, within 75 seconds. Use an authenticated control channel. The publisher public key must come from an independently trusted source. In the physical lab the coordinator identifies the authorized fixture process through Desktop Commander. Never take the key from an untrusted peer or a directory entry.
- Use `loopback` and 127.0.0.1 for two local processes, or `lan` and the two private IPv4 addresses for a routed private network. Only `wan` contacts Cloudflare STUN on UDP 3478. Use `auto` for the system route or specify a local RFC 1918 or [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598.html) IPv4 address. A shared address in `100.64.0.0/10` is valid only on the local side of a WAN binding. A peer, relay, STUN mapping or LAN approval in that range is rejected. For simultaneous dialing the trusted coordinator may add the same integer `startAtMs` (Unix milliseconds, up to 30 seconds ahead, within both pairing windows) to both incoming records. Synchronize clocks first.
- The Rust command `demo-quic-candidate auto` (feature `demo-quic`) prints a private control record with local IPv4, local port, mapped IPv4 and mapped port. The first mapping gets up to two transactions on the same connected socket. Each sends at most three requests with waits of 0.5, 1 and 2 seconds. Only a timeout starts a second transaction with a fresh ID. The command holds the UDP port, checks the mapping periodically and checks again on stdin byte `R`. Each of these checks gets one transaction and must confirm the original mapping. The driver requires exit 0 before starting QUIC. EOF cancels, and reservations expire after 95 seconds. Do not log the record.
- STUN supplies a candidate only. The mapping may change on socket rebind or differ for the peer. Relay fallback requires [explicit opt-in](#signed-quic-fallback). `DIRECT_UNCONFIRMED` means the session failed before authenticated QUIC was observed.
- Without a relay, signed v2 snapshot setup can emit `DIRECT RETRY` up to twice. Only a handshake timeout for the current attempt and approved peer address qualifies. The same listener and peer pins stay in use. Each attempt uses the existing five-second QUIC window, within the original 45-second exchange deadline. Once authenticated, the application exchange is never restarted by this policy. Manual v1 and approved relay sessions keep one direct attempt. With a relay, the first qualifying timeout starts fallback.
- To coordinate without a shared clock, first validate both `PAIR` records. Send one approval without `startAtMs`, wait for that driver's first live `[DEMO QUIC] READY` line and immediately send the other approval. Abort if the first session exits or the approval window expires. READY indicates local listener availability only. Both endpoints still need independent approval, authentication, snapshot verification and ACK. Allow for control-channel latency and test both launch orders.
- To compare delayed starts, set `DH_QUIC_TIMING=1` for the two fixture drivers. `DH_PAIR_TIME <stage> <unix-ms> <elapsed-us>` covers candidate publication, approval, final STUN check and release, child launch and exit. `DH_QUIC_TIME <stage> <attempt> <unix-ms> <elapsed-us>` covers the listener, dial or hole-punch request, timeout and authentication. The driver forwards complete milestones as they arrive. Use the timestamps when comparing processes. Elapsed time is monotonic within each process and resets for replay. Cross-machine deltas depend on clock synchronization. The dial marks record dispatch to libp2p. Packet arrival requires separate evidence. Keep raw records private.
- The coordinator exchanges only bootstrap metadata. The host keeps `read.dhqr` locally. The client starts without a reference file. The signed reference, encrypted snapshot and ACK travel over DH. No GitHub service participates in this exchange.
- Expect authenticated sessions, `SIGNED REFERENCE VERIFIED` and `DIRECT VERIFIED encrypted snapshot` on the client, `DIRECT ACK RECEIVED` on the host and both first exits 0. With `--check-replay`, two fresh CLI processes must authenticate again, reject the same grant, report both replay exits 1 and print `REPLAY_REJECTED_WITH_MARKER` on the client. Require two final `CLEAN` events and successful helper exits. A timeout is inconclusive.

For direct invocation, keep the same bind and peer arguments as v1. Replace `--pin <path>` on **both** ends with `--workload <id-hex> --issuer <trusted-ed25519-public-key-hex>`. Append `--grant <absolute-private-dhqr-file>` on the host only. The client and host authorize the same ordered pair, workload, slot, sealed JSON digest, discovery key, time window (at most 300 seconds) and random grant ID. The host signs the client's fresh challenge and the exact signed grant. Both sides enforce one-use markers in their local instance directories before requesting or releasing the snapshot. An interruption after a claim requires a new grant. Preserve the marker until expiry. The test assumes trustworthy local clocks and intact local state. Restoring an older copy of both state directories is outside this guarantee.

The two protocol versions do not negotiate a downgrade. The v2 read grants no tenant, placement, execution, billing, or storage authority. Normal resource and TEE checks still apply. The experiment is for stateless Standard demo data only. The synthetic grant issuer and host share a machine in the lab. Production issuer enrollment, revocation, automatic peer rendezvous and DHON discovery remain separate work.

### Pinned WAN heartbeat

This experimental direct link checks whether two approved DH processes can still talk to each other. The default exchange consists of a fresh challenge and its echo. A separate [opt-in port change](#one-port-change-on-a-running-host) also allows a bounded negotiation on the authenticated connection. The UDP listener has no storage, deployment, discovery, relay service or authorization RPC. A node may separately opt in to a [bounded relay circuit](#wan-heartbeat-over-a-pinned-relay) as a client. Signed snapshot reads remain separate, single-use operations.

1. Build the node with `cargo build --offline --locked --bin rust --features demo-quic` on Windows or Linux. Run a normal listening node with `rust p2p <port>` using a port from 1024 through 64535. Verify each node’s Ed25519 PeerId over an independent trusted channel first.
2. On each host set `DECENTRALHOST_WAN_PEER` to the other approved PeerId and `DECENTRALHOST_WAN_CONTACT` to an absolute, operator-controlled local file path. Restart the node with those settings. With all link settings absent the feature remains off. For a private subnet use the separate [LAN settings](#a-pinned-neighbour-on-one-private-lan). Enabling WAN sends IPv4 binding requests to Cloudflare STUN on UDP 3478, using the same port number as the TCP listener. The OS chooses a private or shared IPv4 interface. STUN observes the public mapping. The first lookup has up to seven seconds of response waits after DNS resolution.
3. Exchange the CLI’s `DH_WAN_CONTACT` values privately. Save the other node’s single canonical `/ip4/<public-ip>/udp/<port>/quic-v1/p2p/<peer>` value in its contact file, without the prefix. Use UTF-8 without a BOM. Control write access to this file and its parents. A trusted coordinator may replace the file atomically. It cannot change the approved PeerId. Both ends must have current mappings. Fixed-address mode requires a new file when a peer moves. See the [optional roaming mode](#wan-address-changes).
4. The node checks the file about every two seconds. [Revoking or replacing the approval](#withdrawing-and-renewing-a-wan-approval) interrupts the current link. Reconnection uses a fresh transport and a backoff of 2 to 60 seconds. A detected peer mismatch or invalid reply stops retries until the file changes. Each successful heartbeat produces `DH_WAN_STATUS:verified`. A timeout or failed connection never starts a data transfer. The ordinary Desktop shell can start this node via `DECENTRALHOST_NODE_BIN` with the same environment. It displays status, supports [temporary suspension](#suspend-the-pinned-neighbour-until-restart), discards the raw contact line and expires positive status after ten seconds without an update. Use the CLI or a trusted coordinator for initial contact exchange.

For a bounded exercise build with `--features demo-quic-fixture`. Start `rust wan-link-check auto` on both machines, exchange their contact values over trusted stdin, one line per process, and check both exit codes. One side intentionally disconnects. Look for one `[WAN] TEST DISCONNECT`, a reconnect on each side and two `[WAN] RECONNECTED` markers in total. The test stops after at most 75 seconds. Use `loopback` on both sides for an entirely local run. Keys last one process. This diagnostic has no relay fallback.

#### Suspend the pinned neighbour until restart

Use [Desktop](desktop/README.md#disconnect-a-quic-neighbour) to stop the optional LAN or WAN heartbeat while the host keeps running. In automatic mode this stops both paths. The node cancels pending retries, helper sessions and file watches. Transport cleanup can finish asynchronously. The host can still update its offer.

A configured node announces `DH_WAN_CONTROL:suspend_v1`. Its local controller can send the following single line on the child's standard input with a fresh UUID for each new request.

```json
{"protocol_version":1,"command_id":"<UUID>","command":"suspend_neighbor","payload":{"query":""}}
```

The node reports `DH_WAN_STATUS:suspended` on transition and returns `neighbor_suspended` in the control response. Repeating the request is safe. A nonempty query returns `unexpected_neighbor_parameters`. A node without a configured neighbour returns `neighbor_unavailable`. There is no network command or resume command.

Suspension leaves the contact files intact. Even replacing them cannot restart the link until the node process restarts. At restart, valid approvals apply again. To keep the link disabled across restarts, remove the corresponding approvals (both files in automatic mode) and prevent their reissue, or disable the link settings.

#### Withdrawing and renewing a WAN approval

To stop an active WAN link, remove the contact file and wait for `DH_WAN_STATUS:revoked` (Desktop shows “Разрешение отозвано”). A missing, unreadable or invalid approval has the same effect once detected. The watcher also revokes on a read timeout of three seconds. The node drops the current transport, including any helper session, and cancels pending port or mapping checks. It starts no new STUN queries or dials for this link until it sees a valid approval. Other node functions continue. At first startup the node still obtains and announces its mapping before the first approval.

To renew, publish a complete file in the same directory using atomic replacement. A different file with the same pins starts a fresh approval, even with the same length and modification time. The watcher compares the parsed pins and the opened file's identity (device and inode on Linux, volume and file ID on Windows, plus creation time when available). Use a local filesystem that supports these identifiers. An identity lookup failure makes the approval invalid. Routine reads and rewriting identical pins in the same file do not renew it. Polling can miss a temporary deletion or edit if the same object and pins return between checks. Wait for `revoked` if an observable pause is required.

Renewal discards learned destinations, pending helper contacts, retry timers and the previous roaming epoch. The first attempt uses the approved address. Only a new direct reply can produce `verified`. The two peers have independent approvals. If either has moved or still expects the previous epoch, exchange fresh contacts over the trusted channel and renew both files.

Run `cargo test --locked --offline --bin rust --features demo-quic-fixture revoking_during_retry_wait` for the local QUIC, helper and file watcher exercise. Use the filters `identical_atomic_reissue` and `reissue_while_rebinding` for file replacement and cancellation with a busy port.

#### A pinned neighbour on one private LAN

With the `demo-quic` build, the ordinary `rust p2p <port>` process can run the same direct heartbeat on a selected private IPv4 interface. This is an explicit choice at startup. It does not change the main TCP and WebSocket listeners. It does not discover devices, call STUN, use a relay, learn new addresses or switch to WAN on failure.

1. Establish the two node PeerIds and listening ports independently. Use the same state and port as the approved node. Confirm the local IPv4 address and prefix on each machine. Both addresses must be distinct hosts on the same declared RFC 1918 subnet.
2. Leave all four `DECENTRALHOST_WAN_*` link settings unset, including switches set to `0`. Set `DECENTRALHOST_LAN_BIND` to this host's IPv4 address and prefix, for example `192.168.10.21/24`. Set `DECENTRALHOST_LAN_PEER` to the partner's Ed25519 PeerId and `DECENTRALHOST_LAN_CONTACT` to the absolute path of a local approval file under the operator's control. Missing settings, invalid options and mixed LAN/WAN settings reject the link. Other node functions continue.
3. Start both nodes. The heartbeat waits for approval before binding UDP on the specified address and node port. Privately publish the other node's canonical contact as the only line of the approval file, for example `/ip4/192.168.10.22/udp/4100/quic-v1/p2p/<partner-peer-id>`. Use UTF-8 without a BOM. Replace the placeholder with the independently approved ID. Protect the file and its parents against modification. The file may also be installed before startup.
4. Confirm `DH_WAN_STATUS:verified` at both ends. LAN uses the existing heartbeat status protocol. [Withdrawal and renewal](#withdrawing-and-renewing-a-wan-approval) apply to the LAN approval as well. Remove it, wait for `revoked`, then atomically publish a new file to resume. A new endpoint needs a new approval for the same peer inside the declared subnet. In this single-path mode a different local interface or a switch to WAN needs new settings and a restart. To permit two paths up front, see [automatic selection](#automatic-lan-and-wan-selection).

Run `cargo test --locked --offline --bin rust --features demo-quic lan_node` for configuration, file validation and approval changes. To check transport with temporary identities first, use the [bounded LAN diagnostic](#direct-check-on-one-private-lan).

#### Automatic LAN and WAN selection

The `demo-quic` build of `rust p2p <port>` can prefer LAN and retry a second approved direct path without restarting. This option covers heartbeat traffic only. It requires two configured approval paths for the same neighbour. Either file can be absent. It does not discover peers or refresh contact files.

1. Configure each node with the three [LAN settings](#a-pinned-neighbour-on-one-private-lan) and both direct WAN settings. Set `DECENTRALHOST_LAN_PEER` and `DECENTRALHOST_WAN_PEER` to the **same independently verified PeerId**. Use different absolute paths for `DECENTRALHOST_LAN_CONTACT` and `DECENTRALHOST_WAN_CONTACT`. Protect both files and their parent directories. Leave `DECENTRALHOST_WAN_ROAM` and `DECENTRALHOST_WAN_RELAY` unset or set to `0`.
2. Explicitly enable automatic selection with `DECENTRALHOST_AUTO_LAN_PORT`, a second local UDP port from 1024 through 65535 distinct from the node port. For example, with `rust p2p 4100` and a LAN port of `4101`, the peer's **LAN** approval must name your private address and port `4101`. The WAN socket uses local port `4100`. Use the actual public mapping in the other node's **WAN** file. NAT can change this port.
3. Publish each single-line approval separately. Missing or invalid files disable their own path. Remove both to withdraw all access. The node waits for both initial file checks and only contacts Cloudflare STUN when it needs WAN and has a valid WAN approval. To establish public mappings initially, use the direct WAN procedure above. In automatic mode only a WAN attempt prints a `DH_WAN_CONTACT`. Exchange changed mappings privately if necessary.

DH tries an approved LAN path first. On loss, bind failure or lack of LAN approval, it can use the approved WAN path. LAN retries continue with backoff. An explicit peer or reply rejection blocks the pair until the rejected approval changes. No relay or roaming mode runs here. Without the extra port, mixing LAN and WAN settings remains an error.

When both peers repeatedly miss each other, identical 60-second waits after each handshake can keep their attempts out of sync. At this limit, if WAN is verified when scheduling the next attempt, the LAN dialer counts up to eight seconds spent on its previous attempt towards the minute. Its remaining wait is 52–60 seconds. The peer sending hole punches still waits the full minute. This shifts the two windows without an extra timer or a new message. The earlier 2, 4, 8, 16 and 32 second waits are unchanged.

If the host reports the **exact configured LAN IPv4** during a LAN retry delay of at least eight seconds, DH can try LAN early. It waits two seconds for that address to settle and rereads the same LAN approval. Losing the address cancels the pending early retry. DH can start one such attempt per minute. `[LAN] RETRY AFTER LOCAL ADDRESS CHANGE` marks its start.

The other node may still be waiting for its ordinary retry. If the early attempt fails to reach it before the original deadline, DH keeps that scheduled retry and the previous failure count. It leaves at least two seconds between failure and retry. An attempt still in progress at the deadline counts as the scheduled attempt. Changes to the LAN approval cancel the old schedule.

WAN stays active until a fresh LAN heartbeat confirms the switch. To give the other node time to receive its own LAN reply, DH keeps the previously verified WAN transport idle for up to three seconds. During that interval the selector ignores all replies on the old connection. It drops the transport immediately if either approval changes or the LAN path fails.

The CLI reports `verified_lan` or `verified_wan` only after a fresh reply on that path. Desktop displays the route and expires the confirmation after ten seconds. Changing a contact file can reauthorize that route without restarting. Changes to local binding settings require a restart.

Run `cargo test --locked --offline --bin rust --features demo-quic -- link::auto:: link::wake::` for two real QUIC paths on loopback and simulated interface events. The tests cover occupied ports, continued WAN heartbeats during LAN retries, address loss during an approval check, recovery and revocation without external network access. Use `one_sided_return --show-output` in place of the two test filters to see when the first LAN packet and both confirmations arrive if only one host reports an address change.

#### Direct check on one private LAN

With the `demo-quic-fixture` build, run `rust wan-link-check lan --bind <local-ipv4/prefix>` on each machine. Use the actual host IPv4 address and prefix length shown for the intended LAN interface on each device. The declared subnet must fit entirely inside an RFC 1918 range. Network and broadcast addresses, prefixes longer than 30 bits, and alternate forms of the literal are rejected. The command binds that address on an OS-selected UDP port. The OS is responsible for routing and filtering. Supplying a prefix describes the permitted destination range and does not change or inspect the host's network configuration.

Exchange the two temporary `DH_WAN_CONTACT` values privately and verify both identities independently. Enter only the other participant's full contact, one line on stdin without the prefix, within the 75-second window. Each side requires one distinct unicast host in its declared subnet, the precise UDP port and the pinned peer. The diagnostic uses no STUN server, helper, discovery or roaming. It cannot change VPN, routing or firewall settings. This option is separate from the public WAN contact policy.

Require a verified exchange on both machines, one deliberate `[WAN] TEST DISCONNECT`, then `[WAN] RECONNECTED` and exit 0 on both. A timeout does not identify which device or route dropped traffic. If two routers use overlapping ranges, matching address prefixes alone cannot establish LAN reachability. This check covers the QUIC heartbeat only.

### WAN address changes

For direct reconnection after one participant changes networks, opt in on **both** hosts with `DECENTRALHOST_WAN_ROAM=1` alongside the approved peer and contact file above. This selects heartbeat v2. Absent or `0` keeps the original fixed-address v1 channel. A configuration mismatch cannot negotiate a lower version. Initial contact still requires the exact address and PeerId from the operator. File changes reset the learned route. Remove the contact to revoke access.

After the first successful exchange, DH keeps the last verified pair of endpoints and a random identifier for this approval in memory. Following a disconnect, DH obtains a fresh STUN mapping. When its own endpoint changes, it actively connects to the last verified address of its partner. The stationary node can learn only the observed source of a direct inbound QUIC connection from the pinned peer. The response must match a new challenge, the live request and connection, and the previous approval identifier. The peer cannot send a third-party address to dial. A different run can start over at an unchanged, explicitly approved address. A learned path never authorizes a new run.

When direct roaming is enabled **without helpers**, a new local private or shared IPv4 on the host's TCP listener can shorten an ongoing retry delay of 8, 16, 32 or 60 seconds. DH ignores events received before that wait. After two seconds without further eligible changes, it rereads the existing contact file before retrying. Address withdrawal cancels the pending wake. The ordinary timer still runs. The node can advance at most one retry per minute and keeps its failure count until the usual reset. No extra interface polling or discovery service is needed.

The CLI prints `[WAN] RETRY AFTER LOCAL ADDRESS CHANGE` when the retry advances. Only a fresh heartbeat confirms connectivity. The event carries no peer address and cannot start a second dial, interrupt an active connection, restore a revoked approval or re-enable a suspended neighbour. A route change that keeps the same local addresses can go unnoticed. Ordinary retries still apply. The planned port change described below is a separate mode.

The contact file stays unchanged. After a restart or a simultaneous move, exchange updated contacts over the trusted initial channel if needed. NAT filtering, an unreachable partner or loss of both known endpoints can prevent direct recovery. Roaming alone enables neither relay fallback nor snapshot replay. There is no open directory.

To exercise UDP rebinding with the fixture build, start `rust wan-link-check auto --move` on one machine and `rust wan-link-check auto --follow` on the other. Exchange only the first contact from each process. The moving side must print `LOCAL MAPPING CHANGED`, the stationary side must print `PEER ADDRESS VERIFIED`, and both must reconnect and exit successfully. The test requests a different UDP port on the same interface. A physical network change is a separate experiment.

For a **prepared port change** use `rust wan-link-check auto --move --prepared` and `rust wan-link-check auto --follow --prepared`. The mover reserves two UDP ports and publishes `DH_WAN_CONTACT` and `DH_WAN_NEXT_CONTACT`. Verify both contacts privately. They must have the same PeerId and IPv4 address with distinct ports. Send the mover the follower's single contact. Send the follower one trusted line containing `<moving-pin> <moving-next-pin>` separated by one space. Supply only the pin values, without labels. No further input is needed.

Both ends must print `PREPARED INITIAL VERIFIED` after two heartbeat replies. The mover keeps the spare socket reserved through this exchange. Both sides then release the original QUIC connection. The follower must recover its exact original mapping. A changed mapping on the reserved port, a new approval epoch or an unexpected remote address fails the exercise. Require the same two change markers as above, `RECONNECTED` and exit 0 at both ends. This tests a planned interruption within 75 seconds. It gives no evidence about unannounced address changes or uninterrupted delivery.

#### One port change on a running host

The ordinary `demo-quic` build supports **one planned UDP port change** per approval. Both owners must opt in. This changes the optional direct WAN heartbeat only. The hosting port, WebSocket listener, profile, node identity and files stay the same.

1. Use the [fixed WAN setup](#pinned-wan-heartbeat) on two trusted machines. Leave roaming, helper, LAN and automatic LAN selection settings unset. Keep the two original approval files private.
2. Before starting `rust p2p <port>`, set `DECENTRALHOST_WAN_PORT_CHANGE=move-once` on the host that will reserve a second UDP port. Set `DECENTRALHOST_WAN_PORT_CHANGE=follow-once` on the other host. Omit the variable for normal operation. An invalid value or an incompatible combination disables the optional link and reports `rejected`.
3. Exchange and approve the initial contacts as usual. The first authenticated connection starts the negotiation automatically. Do not copy a second contact or change the hosting port. Watch the status on **both** hosts.

| Status | Meaning |
| --- | --- |
| `mapping`, `wan_setup_retry` | Checking the public mapping, or retrying local WAN preparation before dialing. |
| `port_check` | The hosts exchanged initial challenges and are checking the transition. |
| `verified_new_port` | A new ordinary heartbeat confirmed the retained connection on the new port. |
| `verified_original` | Both hosts confirmed the original connection after an unsuccessful attempt, then this host received a fresh heartbeat reply. |
| `verified_fixed` | The optional exchange was unavailable. The fixed heartbeat succeeded without a port change. A legacy host reports `verified`. |

The dedicated `/decentral-host/wan-host-port/1.0.0` exchange carries one port number, session challenges and acknowledgements. The follower derives the address from the original approved IPv4 and PeerId. It consumes the port once within an 18-second grant. The mover requires unchanged local and external IPv4 addresses and distinct ports. Each side rechecks its approval file at transition checkpoints. The original path must answer again after two challenges on the additional path. The mover retires it only after the new connection confirms the commit. Both nodes then continue the normal fixed heartbeat. Only a fresh reply on the retained connection produces a positive status.

If the spare cannot be prepared or both new handshakes time out, the peers can confirm the original connection again. A transport interruption can cause a reconnect using the original approval. A rejected identity, invalid port or invalid challenge requires renewed approval. After a successful move the new destination lasts only for this connection. The next reconnect starts at the original contact without spending a second attempt. Restarting a node or replacing its approval begins a new local session. Remove the setting to disable future attempts. [Desktop suspension](#suspend-the-pinned-neighbour-until-restart) cancels both paths.

This mode does not detect a network change or authorize another IPv4. For simultaneous address changes exchange updated contacts over the trusted channel. Run `cargo test --locked --offline --bin rust --features demo-quic link::live::host::` for the local host tests. The diagnostic below uses a different protocol and cannot authorize a running host.

##### Reading the second connection trace

Compare the `DH_WAN_PORT:` lines from both processes in order. The suffix is a fixed event name. It carries no address, port number, peer identifier or packet content. Keep the separate `DH_WAN_CONTACT` private. Desktop discards these diagnostic lines. They cannot change link status or refresh its lifetime.

| Where | Events in order | What was observed |
| --- | --- | --- |
| Ordinary host | `initial_dial`, `initial_punch` or `initial_inbound` | How the original approved connection was established. The first two identify the requested dial or simultaneous open. |
| Mover | `socket_bound`, `stun_mapped`, `stun_rechecked`, `listener_ready` | A spare UDP socket was bound. STUN returned the same mapping twice before that socket closed. QUIC then opened the selected local port. |
| Follower | `offer_checked` | The proposed port passed the local checks. The follower does not perform a second STUN lookup. |
| Both | `dial_queued` on the mover, `punch_queued` on the follower | The local swarm accepted the second attempt. Packet delivery is still unknown. |
| Both | `handshake_matched`, `handshake_timeout`, `handshake_rejected` or `handshake_failed` | The exact second connection matched the pinned endpoint, the transport reported its handshake timeout, an unexpected identity or endpoint was rejected, or the attempt failed otherwise. |

While waiting for the second handshake, the follower may also report `incoming_other_port` once. The transport reported a separate incoming QUIC attempt from the proposed IPv4 with a different source port. This event precedes authentication. Another machine using the same public IPv4 could have sent it. The address is discarded and the event cannot authorize a connection, trigger a dial or change the deadline. Silence here does not establish whether packets reached the listener.

Earlier failures use `bind_failed`, `candidate_failed`, `candidate_conflict`, `recheck_failed`, `listener_failed` or `dial_failed`. A trace interrupted by cancellation, expiry or loss of the original path can stop without a handshake result. Never infer a timeout from a missing line. A successful STUN recheck says nothing about the mapping after QUIC binds. Even a matching handshake can be followed by a failed challenge. Require fresh `verified_new_port` on **both** ordinary hosts for a successful change. Count `verified_original` separately.

The `--live` diagnostic shares the replacement trace. Loopback omits both STUN events. Use the diagnostic completion markers below for that mode.

##### Check UDP mapping after a rebind

For a separate measurement on one machine, run the following command on the route you want to test.

```text
cargo run --locked --bin rust --features demo-quic-fixture -- wan-rebind-check auto
```

This diagnostic uses two temporary UDP ports assigned by the OS. It keeps one control socket open and compares both mappings at the same Cloudflare STUN IPv4 and port. After a one-second pause it rechecks both, closes the spare socket and binds a new, unconnected socket to the exact local IPv4 and port of the spare. It checks the new socket immediately and again after two seconds, each time checking the control too. Only replies from the selected STUN service with the current transaction ID count. The check has a 45-second deadline. It takes no peer address, identity, port or server argument.

The only success is `DH_STUN_REBIND:same_mapping` with exit 0. The other results exit 1. `port_changed` and `address_changed` indicate a difference after the rebind while the control still matched. `changed_before_rebind` means the spare had already changed. A control change, a missing response, a bind failure or conflicting mappings leave the comparison inconclusive. The output contains no addresses or ports.

This measures what one STUN service sees during a short interval. It cannot establish the mapping seen by a different destination, prove a QUIC handshake or authorize a peer. Keep these results separate from the [two-host trace](#reading-the-second-connection-trace).

#### Negotiate one port while the original connection is live

This opt-in `demo-quic-fixture` exercise uses two disposable peers. Use matching builds on both machines. The `--live` protocol now requires `/decentral-host/wan-live-port/2.0.0` and cannot negotiate v1. Both operators explicitly allow one additional UDP port on the originally pinned peer's IPv4 address. Use it only with a trusted partner. It carries control challenges only. It has no relay, meeting service, persistent approval or workload access.

1. Run `rust wan-link-check auto --move --live` and `rust wan-link-check auto --follow --live`. For a local exercise replace `auto` with `loopback` on both sides.
2. Verify each initial `DH_WAN_CONTACT` privately. Give each process only the other process's initial pin followed by a newline. **Keep both input streams open.** EOF, an input error or any additional byte revokes the approval and stops the local diagnostic. A one-line pipe that closes immediately will cancel it.
3. Check both logs for `LIVE INITIAL VERIFIED`, `LIVE PORT AGREED`, `LIVE PORT ATTEMPT` and `LIVE BOTH PATHS VERIFIED` in order. The mover reserves the spare socket only after the initial exchange. It offers only the port over the authenticated connection and rechecks the mapping before use. The follower keeps its socket and accepts one port of 1024 or higher, distinct from the original, with the same IPv4 and PeerId. Each side caps the transition at 18 seconds inside the 75-second diagnostic.
4. The challenge sequence crosses to the new connection, returns to the original and crosses back again. Only then can the old connection retire. Two further exchanges over the new path must complete. The mover returns the challenge from the last reply on that same connection. The follower has at most five seconds left to receive it, within the original time limit.
5. Require `LIVE LAST REPLY CONFIRMED` on both sides, then `LOCAL MAPPING CHANGED` on the mover, `PEER ADDRESS VERIFIED` on the follower, `LIVE SWITCH VERIFIED` and exit 0 on both. A lost session or an unexpected path fails the exercise. A single log cannot establish that both peers completed.

After building the fixture binary, run `node --test --test-name-pattern="live port" tools/demo_quic_pair.test.cjs` to check the switch and both revocation paths on loopback. The exercise requires the original connection throughout negotiation. It makes no claim about sudden network loss, continued data delivery or automatic switching in Desktop.

If both sides observe a QUIC handshake timeout on the exact new contact, each reports `LIVE NEW HANDSHAKE TIMED OUT`. They can then complete two fresh exchanges and a separate receipt on the still-open original connection within the existing deadline. Require `LIVE LAST REPLY CONFIRMED` and `LIVE ORIGINAL VERIFIED` at both ends for this outcome. The switch remains incomplete and both diagnostics exit 1. Identity errors, an initial timeout, revocation and mismatched messages cannot select this outcome. Run `cargo test --locked --offline --bin rust --features demo-quic-fixture link::live::tests` to reproduce a silent second UDP port, interrupted paths and missing receipts on loopback.

##### Withdraw a live approval by file

For an isolated test append `--watch-contact <absolute-file>` to either live command, or to both. Use a fresh file in a temporary directory on each participating machine. Do not use a running node's contact file. Each local operator still verifies the initial contact and keeps stdin open.

1. After both temporary contacts appear, put the other peer's original pin alone in the watched file, without the label. Use UTF-8 without a BOM and an optional final newline. Give that same pin to stdin. The file is checked before dialing the peer. In `auto` the local STUN lookup to announce the initial contact occurs earlier.
2. Require `LIVE CONTACT WATCHED` locally. Keep the original file in place throughout the switch. It never needs the proposed port. Each check uses the node's regular-file reader, pinned address policy and file identity. The diagnostic only reads this file.
3. To withdraw approval, remove the file after `LIVE PORT AGREED`. Local `LIVE REVOKED` and exit 1 are expected. The other process may see a transport failure. Require absence of `LIVE PORT ATTEMPT` on both sides when testing cancellation inside the one-second window before the new dial. Delete any remaining temporary files after both processes exit.

The diagnostic polls every 200 ms and requests fresh reads at protocol boundaries including the second dial, commitment, receipt and local completion. Each read is limited to three seconds. Absence, invalid content, an observed change of contact or replacement of the file even with the same bytes cancels this run. A change and reversal on the same file between reads can escape polling. A new approval requires a new run. These checks do not enable a Desktop setting.

### WAN heartbeat over a pinned relay

The ordinary `rust p2p <port>` process can use one explicitly approved Circuit Relay v2 session when a direct QUIC handshake times out. Both nodes need the `demo-quic` build, the peer and contact settings above, and `DECENTRALHOST_WAN_ROAM=1`. The control channel cannot fetch a snapshot or host a workload.

1. Choose one node to reserve the circuit (`DECENTRALHOST_WAN_RELAY=reserve`) and the other to dial it (`DECENTRALHOST_WAN_RELAY=dial`). Set these variables before starting each node. A missing relay setting or `0` keeps the direct-only policy. The [pair contact exchange](#automatic-contact-exchange-for-a-pinned-pair) uses `meet` or [the optional `meet-dual` mode](#optional-standby-helper). Use fresh, empty contact paths for an isolated test.
2. Collect both current `DH_WAN_CONTACT` values via a trusted coordinator. Start `rust demo-quic-relay auto <reserver-pin> <dialer-pin>` on a third reachable machine. This short-lived relay accepts exactly those two endpoints in those roles. Confirm that its `RELAY` output is the intended third peer and address.
3. On each node atomically install **one** UTF-8 contact file. Line 1 is the other node's approved full QUIC address. Line 2 is the relay's approved full QUIC address, in the same format including its PeerId. Omit the output labels. A one-line file authorizes only the direct path. Extra lines, overlapping pins and an unauthorized relay are rejected. Keep the files private. Removing or changing the approval interrupts the current attempt at the next file check.
4. A matching direct handshake timeout permits one circuit attempt for that approval. A peer mismatch, invalid response or unrelated transport error cannot trigger a fallback. `DH_WAN_STATUS:relaying` means setup. Only a fresh response from the pinned partner over the authenticated circuit gives `DH_WAN_STATUS:relayed`. Desktop expires both direct and relayed confirmations after ten seconds without a fresh response. Relay responses never teach the node a direct address.

The relay has a 65-second setup/session deadline and a 30-second circuit limit. The node caps circuit setup at 20 seconds and resumes direct retries when the circuit ends. A replacement relay needs a fresh approval. In particular, if a network changes either external endpoint, the relay operator needs the new pin. This mode does not distribute changed contacts, provide a permanent relay or replay a read.

### Automatic contact exchange for a pinned pair

With `demo-quic`, the opt-in `meet` mode can exchange a new contact after a direct QUIC handshake times out. This is a separate choice from a one-shot Circuit Relay. It exchanges signed reachability checks only. It cannot carry a snapshot, host RPC or arbitrary traffic.

1. Start two ordinary nodes with their preapproved partner identities and private contact paths as described above. Set `DECENTRALHOST_WAN_ROAM=1` and `DECENTRALHOST_WAN_RELAY=meet` on **both**. Use an initially absent contact file when pairing from scratch.
2. On a third reachable machine, start `rust wan-meet auto <first-pin> <second-pin> <seconds>` with the two current full QUIC pins from the nodes. Choose 45 through 300 seconds. The helper holds an ephemeral identity and serves only these two PeerIds. The two initial addresses are the only destinations for its initial hole punches. Treat the command line and pairing output as private. `loopback` is available for local transport tests.
3. Independently confirm the helper's `MEET` pin. Atomically install one UTF-8 approval on each node. Line 1 is the partner's initial full pin, line 2 the helper's full pin. The app never writes these files. Changing or removing a file cancels the link and discards learned state at the next check. Stopping the helper ends this pair service.
4. Keep both processes running. After direct timeout each node polls the pinned helper via authenticated QUIC. The first accepted partner address must match the initial pin unless the partner has already proved continuity during this approval. A moved node signs its own current STUN endpoint, bound to both parties, this helper, the approval epochs and a fresh challenge. The helper matches the sender to its live socket and passes only the fixed-format response to its partner. Each participant verifies the signature independently. The helper sees the pair and its public endpoints. There is no public directory or disk cache.
5. `meeting` starts the helper attempt. `awaiting` means the pinned helper answered and the other participant has not yet provided a signed answer. Only a fresh matching signature produces `paired`. After eight seconds without a new proof the status becomes `stale`, the proposal is discarded and a late reply to the old challenge cannot authorize a retry. If the helper still answers, polling may continue for up to 30 seconds from the last proof (or from startup before the first proof). Helper replies alone do not renew this window.
6. When both sides agree to retry after a mapping change or a [temporary outage](#recovery-with-unchanged-addresses), each can use one fresh contact for at most eight seconds from verification. Changing the local public mapping again invalidates that attempt. An interruption before agreement leaves the proposal inside the old session. Only a separate direct heartbeat yields `verified`. A failed attempt can return to the helper without a second file update. A different process epoch after pairing requires operator reapproval.

This mode needs a reachable helper with an unchanged endpoint. NAT can prevent a new source from reaching it, or cause STUN and QUIC to see different addresses. An approval does not grant connectivity. The helper's deadline is absolute. An expired helper must be replaced explicitly. A successful process exit at expiry only reports that the time window ended. Check both endpoints for proof of contact.

#### Recovery with unchanged addresses

In `meet` and `meet-dual`, a pair that previously exchanged direct heartbeats can recover even if both public addresses and ports stayed the same. After a direct handshake timeout, each node needs a new signed answer from its partner and both must signal readiness through the same helper. This needs no extra setting or file update.

Each node can select up to three agreed contacts in a row for the same pair of endpoints during an outage.

| Coordinated attempt | Earliest eligible challenge |
| --- | --- |
| First | On reaching the helper after the direct timeout |
| Second | 20 seconds after selecting the first contact |
| Third | 40 seconds after selecting the second contact |

These are minimum delays. Both sides must be ready. A response to an earlier challenge cannot unlock a later attempt, even if it arrives after the delay. The eight-second validity limits still apply. The node only spends an attempt when it selects a valid contact. If one side missed the previous agreement, it can wait for the other to become eligible again. Changing helpers preserves the count. Selecting a changed mapping starts a new sequence. A fresh direct heartbeat clears the history. Replacing the approval also clears the previously verified route.

Desktop shows `paired` when the partner replied through the helper, `paired_wait` during the delay and `paired_limit` when no coordinated attempts remain for those endpoints. Each of these states expires after eight seconds without a new proof. A direct dial accepted by the transport produces `direct_retry`. Only a fresh direct heartbeat produces `verified`. The cap applies to helper-coordinated attempts. Ordinary direct retries after a helper session ends keep their normal backoff.

A closing QUIC socket can keep the original UDP port busy past the eight-second deadline. If the agreed endpoints match the last direct exchange and the partner still matches the operator's original pin, DH discards the signed contact and waits up to five more seconds for that port. This wait never spends an agreed attempt. An ordinary direct retry still needs a fresh heartbeat. A change to the approval cancels the wait.

Run `cargo test --locked --offline --bin rust --features demo-quic-fixture unchanged_pair` for two local outages on unchanged ports. In the longer exercise only one node uses the first agreement. The other discards it after expiry. The test stops the helper after the new agreement and requires two direct replies at each endpoint. Run the same command with the filter `retry_schedule` to check the timing boundaries and the three-attempt cap with a simulated clock.

#### Optional standby helper

For a pair with two approved helpers, set `DECENTRALHOST_WAN_ROAM=1` and `DECENTRALHOST_WAN_RELAY=meet-dual` on **both** nodes. Keep `DECENTRALHOST_WAN_PEER` and `DECENTRALHOST_WAN_CONTACT` as above. Start two independent `wan-meet` processes for the same pair. Allow enough time for both attempts within each helper's 45 to 300 second lifetime. Check reachability from both nodes, preferably in [passive mode](#check-helper-reachability). Both helpers can learn the pair's identities and public endpoints.

Use the same helper order at both ends. Atomically install exactly three full QUIC pins in each private contact file, one per line in UTF-8 without a BOM (LF or CRLF, up to 160 bytes per line including its terminator).

```text
<partner-pin>
<primary-helper-pin>
<standby-helper-pin>
```

All three PeerIds and all three sockets must be distinct. Removing a line, changing a pin or removing the file cancels the current approval on the next check. A new helper identity needs explicit approval. Other modes reject a third pin.

- A direct handshake timeout starts the primary attempt. If only one partner reaches the primary, successful helper polls alone cannot keep it there. The primary gets 15 seconds for the first signed partner response and 20 seconds after each valid response. The standby gets 30 seconds. A proof still expires after eight seconds.
- A matching helper handshake timeout, a lost connection, a poll timeout or the absence of fresh proof permits one switch. The node retires the primary before dialing the standby on the same UDP listener. It starts a fresh challenge and drops any uncommitted proposal. A wrong identity or invalid proof stops the attempt without switching. There is no discovery or concurrent polling.
- `standby` means the node is connecting to the second helper. Only a fresh partner proof produces `paired`. A separate direct heartbeat is required for `verified`. If both helpers are unavailable the ordinary node backs off and starts again with the direct path. Neither helper relays application data.

If the standby is also unavailable, `MEET HELPERS EXHAUSTED` marks the return to direct retries. A closing QUIC transport may briefly retain the UDP port. The node can retry binding that same port for up to five seconds from this event, including the normal backoff. Only a local address-in-use error permits this wait. It does not extend a signed contact's lifetime. To check recovery with both helpers silent and the original approval unchanged, run `cargo test --locked --offline --bin rust --features demo-quic-fixture node_retries_direct_after_both` on loopback.

#### Check helper reachability

Use `demo-quic-fixture` on both clients. Run this check before the movement exercise. It measures whether two specific participants can meet through this helper using their current mappings. The helper keeps serving for the entire requested period, even after a successful meeting.

1. Start `rust wan-link-check auto --meet-check` on each client. Exchange the two fresh contact lines privately. Verify the identities by a trusted channel. The clients still use STUN and require public QUIC contacts.
2. On the helper choose **one** of the commands below. Give it the clients' two distinct full QUIC pins. The allowed lifetime is 45 to 300 seconds. A passive helper only accepts inbound connections from the pinned pair.
3. After the helper binds, verify its new identity. Privately send each client one stdin line containing `<other-client-pin> <helper-pin>`, separated by a single space. Omit the printed prefixes. Supply both inputs close together, within the 75-second client window. Each client observes the helper for 12 seconds. Neither client changes ports or attempts a direct connection during this check.
4. Require `[WAN] MEET PEER PROOF VERIFIED` and exit 0 on both clients. The helper must report `MEET PAIR PROOFS VERIFIED`, `MEET DISTINCT PARTICIPANTS 2/2` and exit 0. This establishes that the two peers exchanged fresh signed answers through the helper during the run. To test re-registration and direct recovery, repeat with fresh pins using the [movement exercise](#reproduce-a-one-sided-interruption).

| Helper environment | Command |
| --- | --- |
| Discover its own mapping with STUN | `rust wan-meet passive <first-pin> <second-pin> 75 --require-pair` |
| Public IPv4 assigned directly to the host | `rust wan-meet passive <first-pin> <second-pin> 75 --listen <public-ipv4:port> --require-pair` |
| An existing UDP forwarding rule | `rust wan-meet passive <first-pin> <second-pin> 75 --bind <private-ipv4:port> --advertise <public-ipv4:port> --require-pair` |

For an existing rule, `--bind` is the RFC 1918 address and UDP port on the helper. `--advertise` is the public IPv4 address and UDP port that the operator has already mapped to that socket. The two ports may differ. Use canonical IPv4 literals and decimal ports from 1024 through 65535. Both explicit modes skip STUN on the helper. They do not configure, inspect or verify the router rule. If the socket cannot bind, the command fails. Only the public contact is announced. Private addresses remain invalid as participant and helper pins in network mode.

At expiry, `--require-pair` returns an error unless the helper verified a signed response from each authenticated participant with overlapping validity on the same two live connections. A reconnect by one peer still counts as one identity. Earlier proofs cannot be combined across disconnects. The summary records whether a meeting ever succeeded during this run. Without the flag, normal expiry still exits 0 even for an idle standby. An active `auto` helper may succeed through simultaneous traffic without demonstrating passive reachability.

For a local rehearsal substitute `loopback` for `auto` on both clients and for `passive` on the helper, omit explicit addresses and retain `--require-pair`. Run `cargo test --locked --offline --bin rust --features demo-quic-fixture meet::service` for parser, proof lifetime and two-client tests including distinct local UDP ports. A local pass cannot establish whether a physical router forwards QUIC or supports hairpin NAT.

#### Reproduce a one-sided interruption

Use the `demo-quic-fixture` build and three disposable processes. This exercise starts at the helper to isolate re-registration. It does not change the network interface or emulate a change of provider.

1. Start `rust wan-link-check auto --meet-move` and `rust wan-link-check auto --meet-follow`. Start `rust wan-meet auto <moving-pin> <stationary-pin> 75` with their initial contacts. For a local test replace `auto` with `loopback` on all three.
2. Within the 75-second client window, privately confirm the three identities and send each client one line on trusted stdin containing `<partner-pin> <helper-pin>`, separated by one space. No other input is accepted for the move.
3. Check both endpoints for `paired`. The moving client drops its transport after the initial 12-second observation period. After 12 more seconds it requests a different UDP port with the same temporary identity. The stationary client should report `stale` and keep polling. The changed address can reach its partner only through the helper.
4. Look for `MEET RETRY AGREED` on both clients. This only confirms contact exchange. Each client must print `DIRECT CONFIRMED AFTER MEETING` after two direct heartbeat replies and exit with code 0. No second fallback is used. A helper timeout, a missing fresh proof or a direct timeout fails the exercise.

To isolate a prepared re-registration, add `--prepared` only to `--meet-move` and start the helper with `rust wan-meet auto <moving-pin> <stationary-pin> 75 --next <moving-next-pin>`. Give the clients exactly the original two contacts from step 2. Only the helper receives the moving client's second pin at startup. The first client reserves its second port before the initial connection. When that connection closes, the helper can try the specified port once if the original pair proofs still overlap. Both epochs and the stationary connection must survive. The helper must report `MEET PAIR PROOFS VERIFIED`, one `MEET PREPARED CONTACT ATTEMPT` and `MEET PREPARED PAIR VERIFIED` in order. With `--next`, expiry fails without the second pair. Check direct success on both clients separately as in step 4. Passive helpers and two-helper tests do not support this option.

Replace `auto` with `loopback` throughout for local exercises. After building the fixture binary, run `node --test --test-name-pattern="prepared port" tools/demo_quic_pair.test.cjs` to exercise both cases without external traffic.

For a local four-process check, use `rust wan-link-check loopback --meet-move --standby` and `rust wan-link-check loopback --meet-follow --standby`. Start two instances of `rust wan-meet loopback <moving-pin> <stationary-pin> 120`. Give each client one private stdin line containing `<partner-pin> <primary-helper-pin> <standby-helper-pin>` separated by single spaces. Both clients have 110 seconds including setup. The moving client observes the initial pairing for 26 seconds before the 12-second interruption. With a healthy primary the standby should receive no registrations. The Rust test `one_sided_primary_loss_converges_on_the_standby_after_two_moves` simulates asymmetric loss with a silent local UDP socket. Run it with `cargo test --locked --offline --bin rust --features demo-quic-fixture one_sided_primary_loss`.

Fixed diagnostic messages distinguish `MEET SWITCH TO STANDBY`, `MEET HELPER UNAVAILABLE`, `MEET HELPER CONNECTED`, `MEET POLL FAILED`, `MEET PROOF EXPIRED`, `MEET NO FRESH PROOF` and `FRESH CONTACT HANDSHAKE TIMED OUT`. They report the last observed stage. They cannot identify which router, filter or network caused a loss. Keep the initial contact records private.

### Native signed session

For a single disposable exchange, each machine only needs the `rust` binary built with `--features demo-quic-fixture`. The client and publisher run the same signed v2 code as the earlier driver. A trusted coordinator still approves the addresses, identities and issuer. Do not copy trust settings from unauthenticated network messages. This mode creates only synthetic input and temporary identities. It never uses an operator-supplied state directory.

```text
rust demo-quic-session auto <workload-hex> client --allow-relay
rust demo-quic-session auto <workload-hex> publisher <approved-client-peer> --allow-relay
rust demo-quic-relay auto <publisher-pin> <client-pin>
```

- Generate one fresh nonzero 32-byte workload ID as lowercase hex. Read the client's `PAIR` record locally. Start the publisher with the approved client PeerId and the same workload ID. Read the publisher's `PAIR` record. Keep all other diagnostics local.
- Follow the [relay pin and approval procedure](#signed-quic-fallback) below. Only the two public peer addresses and their PeerIds go to the relay. The grant remains with the publisher. Write a single newline-terminated JSON record to each endpoint on its trusted stdin, without the `PAIR ` prefix. Include the other endpoint's fields plus the approved `relay` multiaddress. A common `startAtMs` is optional. The approval limit is 512 bytes, with a 90-second total wait including scheduling and revalidation. Endpoints print `CLEAN` after removing their temporary directories. Check both exit codes as well as the route and application events.
- For direct only, omit both `--allow-relay` flags, the relay process and the `relay` field. Use `loopback` instead of `auto` on all participants to keep traffic local. The native session does not repeat a spent grant. For an explicit restart/replay check use the Node.js driver.
- This is an opt-in CLI session. It does not expose a background service, register trusted publishers, select arbitrary peers or modify the Desktop host configuration.

### Lost acknowledgement on two local relays

Build with `cargo build --locked --bin rust --features demo-quic-fixture` on Windows or Linux and run `rust demo-quic-ack-check loopback` from the build directory. This one-process test runs two endpoints and two independent Circuit Relay v2 services on loopback. It accepts no address, input file or real node profile. It does not call STUN.

1. Both relay identities and their separate local UDP endpoints are selected before the first exchange. The normal signed read encounters a silent direct endpoint and uses relay A. Before release the sender saves its own challenge, grant fingerprint and snapshot digest. The client verifies the ciphertext, saves the accepted signed grant and publishes the ciphertext together with the original challenge and grant fingerprint in one private file.
2. Only after publication, the exercise withholds the ACK and drops relay A. The original sender must finish without confirmation. Each endpoint must have exactly one matching claim marker.
3. The exercise reopens both original identities, rechecks the signed grants and their time limits and verifies the exact replay markers before establishing a new authenticated circuit through B. A dedicated receipt protocol limits each message to 512 bytes. The client reopens and checks the committed bytes. The sender accepts only its pending challenge, signed grant fingerprint and snapshot digest. The client requires a matching response on the same connection. No second read or new grant is issued.

Success requires exit 0 and the following milestones in order.

```text
RELAY_A COMMITTED_ACK_WITHHELD
RELAY_A STOPPED_UNCONFIRMED
RELAY_B RECEIPT_CONFIRMED sent=1 processed=1 duplicates=0
CLEAN
```

The counters cover snapshot offers, completed client publications and additional verified snapshots in this run. The two reservations are sequential. The sender persists acceptance once before echoing the receipt. An interruption after acceptance but before the matching echo can still leave the client uncertain.

#### Recovery after process exit

Run `cargo test --locked --bin rust --features demo-quic-fixture -- receipt_after_process_exit` on Windows or Linux. Both A endpoints and their relay run inside a child process. The child exits without running destructors after the client commits and before it sends an ACK. A timeout, an unrelated exit or a missing record fails the test. The parent keeps the approved identities, issuer, workload, temporary directories and separate B relay. It has no copy of A's in-memory transaction state. The original source directory is moved out of reach before B starts. Recovery must verify the saved result, leave the committed file unchanged, reject a second confirmation and reject reuse of the grant on both endpoints.

The second process-exit test closes B after the publisher has recorded the receipt and before it sends the echo. The reader must report an error. Reopening the sender must still prevent a second acceptance.

This is a local process-exit check with synthetic data. Power failure, disk rollback, loss of the original trust settings, concurrent relay reservations and independent WAN routes are outside its scope. Normal signed sessions still stop on interruption after a data request. The Desktop installer excludes this fixture.

### Four-process receipt lab

This opt-in experiment assigns one native process to each endpoint and one to each of two approved relays. It deliberately sends the signed synthetic read through A even when direct contact could work. The separate circuit through B supports only the receipt protocol. Normal sessions keep their own routing policy. The Desktop package excludes the experiment.

For a reproducible local run, build `cargo build --locked --bin rust --features demo-quic-fixture` and run `node --test --test-name-pattern four-process tools/demo_quic_pair.test.cjs`. The tests cover either relay disappearing before approval and invalid configurations before release. They never use STUN. An existing `DH_TEST_BIN` must point to the matching fixture binary. The Rust test `losing_the_live_backup_after_commit_never_confirms_or_releases_again` covers loss of B after the signed read.

#### Optional field test binaries

When a machine cannot build Rust locally, use **Run workflow** in **Rust CI** on the working branch. Set `field_lab_sha` to the exact 40-character lowercase commit SHA of that branch. A normal push or an empty input produces no field bundle. A revision mismatch fails staging. Wait for successful Linux and Windows jobs before using the artifacts. The two `DH-field-lab-<sha>-<os>` archives expire in seven days. They are separate from Desktop and the release process.

Check the run's source SHA and artifact digest against GitHub before extraction. Verify `SOURCE_SHA.txt`, `BINARY_SHA256.txt` and every entry in `SHA256SUMS`. These checks detect a wrong build or damaged copy and do not authenticate a production release. The archive contains only the fixture binary, two Node.js scripts and these metadata files. On Linux restore the executable bit for the extracted `rust` file. For the extracted tests, set `DH_TEST_BIN` to the full binary path and run `node --test --test-name-pattern four-process demo_quic_pair.test.cjs`. Native participants do not require Node.js.

#### Independent hosts

Use only disposable test processes built from the same verified revision. Select a publisher and a reader for which **both** relays are reachable. A previous direct success tells you nothing about an unused relay. Check the two paths separately with fresh sessions if necessary. Do not stop a running Desktop node or change its identity. The two relays must use different keys and different contacts. Record shared network exits separately from the number of machines.

1. Choose one fresh, nonzero 32-byte workload ID in lowercase hex. Start the reader. Receive its `PAIR_AB` record through the trusted management channel. Independently approve its peer ID, then start the publisher. Keep temporary addresses and keys out of logs and public documents.

   ```text
   rust demo-quic-session auto <workload-hex> client --receipt-lab
   rust demo-quic-session auto <workload-hex> publisher <approved-client-peer> --receipt-lab
   ```

2. Collect the publisher's `PAIR_AB` record and approve its peer and issuer. Each record contains one identity and two UDP contacts. For A append `/p2p/<peer>` to that party's `address`. For B use its `receiptAddress` with the same peer ID. Start the two dedicated relays with the publisher first. Only the relevant two pins go to each relay.

   ```text
   rust demo-quic-relay auto <publisher-pin-A> <client-pin-A>
   rust demo-quic-relay auto <publisher-pin-B> <client-pin-B>
   ```

3. Approve both fresh `RELAY` addresses before authorizing either endpoint. To each endpoint's trusted stdin write exactly one compact JSON line with the **other** endpoint's complete record without its prefix. Add `relay` equal to A's full pinned address and `receiptRelay` equal to B's. The issuer comes only from the publisher. The limit is 512 bytes before the newline. Do not include `startAtMs`, `--allow-relay`, a replay option or a file path. The endpoint waits at most 90 seconds for approval. Start both relays last and deliver approvals promptly. The relay's WAN handshake window is 40 seconds and its process deadline is 65 seconds. The exchange has a separate 55-second bound. For local manual runs select `loopback` on all four processes.

4. Require `PREFLIGHT B AUTHENTICATED` followed by `PREFLIGHT A AUTHENTICATED` at both endpoints before the signed read. B establishes the actual receipt-only circuit first. Each endpoint keeps A's STUN mapping alive and rechecks it before opening A. The endpoints monitor B during A setup and authorization. A detected disconnect or premature RPC aborts the exchange. A relay link or reservation alone is insufficient. Neither preflight proves future availability.

5. Require the signed reference verification on the client and one reservation and one accepted circuit at each relay. The reader publishes the verified ciphertext, withholds the ACK and closes A. The sender must observe the original connection close while awaiting that ACK. Both endpoints reopen their own identity, signed grant and claim before exchanging the receipt over the same B circuit. Compare the four reported SHA-256 values locally. Require all four exit codes to be zero and both endpoints to report `CLEAN`.

   | Participant | A | B |
   | --- | --- | --- |
   | Publisher | `RELAY_A STOPPED_UNCONFIRMED` | `RELAY_B RECEIPT_CONFIRMED sent=1 processed=0 duplicates=0` |
   | Client | `RELAY_A COMMITTED_ACK_WITHHELD` | `RELAY_B RECEIPT_CONFIRMED sent=0 processed=1 duplicates=0` |

Counters are per participant. A successful relay exit alone cannot confirm the snapshot. An unavailable B blocks the initial signed read. Losing B after the commit and before receipt delivery leaves the snapshot unconfirmed and fails the exercise. A new trial uses fresh synthetic profiles and a new authorization. The circuit close is induced at the reader. This does not simulate power loss on a relay machine or recovery of an interrupted production workload.

### Signed QUIC fallback

On Windows or Linux, version 2 can opt into one pinned Circuit Relay v2 path. The default stays direct. The manual pin protocol does not support this option. Use a separate approved relay process. All three applications need the same revision. The relay uses `demo-quic`. For the two synthetic endpoints use `demo-quic-fixture`.

1. Run the two signed demo drivers above with `--allow-relay` in place of `--check-replay`. Approve the two fresh PAIR records through the trusted coordinator. Keep their real direct candidates.
2. On the third machine, run `rust demo-quic-relay auto <publisher-pin> <client-pin>`. Each pin is the approved address followed by `/p2p/<peer>`. The order is significant. This opens a temporary QUIC listener and starts bounded UDP contact with these two addresses. For local tests use `loopback` instead of `auto`. No keys are imported. Keep the arguments and output private.
3. Obtain the single `RELAY /ip4/.../udp/.../quic-v1/p2p/...` record independently from that process. Add its full multiaddress without the label to the `relay` field of both outgoing PAIR records. Deliver these promptly to the respective peers as above. The relay starts its contact window immediately (40 seconds including coordination and the initial direct attempt). Both endpoints must use the same approved relay. The underlying `demo-quic-serve` and `demo-quic-check` subcommands accept a trailing `--via <relay-pin>`.
4. A healthy direct session stays direct. Only an initial QUIC handshake timeout on the exact dial can trigger fallback. A bad identity, grant rejection or interrupted read fails closed. For a relayed result require `DIRECT TIMEOUT`, `RELAY LINK VERIFIED` and `RELAY AUTHENTICATED` on both endpoints. The client must report `SIGNED REFERENCE VERIFIED` and `RELAY VERIFIED encrypted snapshot`. The host must report `RELAY RESERVED` and `RELAY ACK RECEIVED`. Check both successful exits and cleanups. Corroborate the path with two authenticated links and `RELAY CIRCUIT ACCEPTED` at the relay. The relay alone cannot confirm delivery.

The relay accepts one reservation from the host and a single circuit request from the client. A short challenge on a separate protocol waits for the reservation. Noise authenticates the end peers over the circuit. The relay can observe endpoint metadata and timing, but receives no grant authority or tenant keys. Limits are 65 seconds for the relay process and 30 seconds and 512 KiB for the circuit, including transport overhead (buffering can overshoot). On direct success the unused relay may expire independently. The application still needs an authenticated bootstrap and reachable legs. This is a bounded signed recovery experiment, with no background relay, router configuration, GUI activation or tenant deployment.

## CPU TEE admission policy

Configure the node with `DECENTRALHOST_TEE_POLICY`:

| Value | Behavior |
| --- | --- |
| `disabled` | Do not require TEE evidence. |
| `preferred` | Prefer verified TEE evidence, but allow a node without it. This is the default. |
| `required` | Reject workload admission unless evidence is successfully verified. |

Example:

```bash
DECENTRALHOST_TEE_POLICY=preferred cargo run -- p2p 9001
```

The TEE module defines the policy, evidence model, verifier interface, and admission checks. On Linux, a configfs TSM collector can request raw SEV-SNP or TDX evidence and bind it to the live challenge. The P2P probe returns that evidence when the matching kernel provider is available.

Collection is not verification. The configured verifier is intentionally unavailable, so `required` still rejects admission; `preferred` may continue without verified TEE evidence. Do not describe a node as hardware-attested based only on evidence collection or this policy setting.

Planned providers include Intel SGX/TDX, AMD SEV-SNP and Arm CCA. A production
verifier must validate vendor signatures and certificate chains, revocation
and TCB status, bind report data to the node identity and workload measurement,
and enforce an explicit trust policy.

## Desktop Host Console

A cross-platform desktop control plane is being developed with Tauri 2. It targets Windows and Linux and is intended to provide node lifecycle controls, live host resource telemetry, workloads, earnings, security, network, logs, and settings in one application.

The current desktop preview includes:
- Real local CPU, RAM, disk and OS telemetry.
- Start / stop controls for the separate DecentralHost node executable.
- Explicit integration status for modules that are not connected yet.

Workloads, earnings, peer monitoring, TEE verification, GPU telemetry, and centralized logs are not yet wired to the desktop backend. The UI labels these areas as pending rather than displaying fabricated operational data.

### Build the desktop preview

Install Rust, the Tauri CLI, and the platform prerequisites documented by the [Tauri v2 guide](https://v2.tauri.app/start/prerequisites/). Then run from the repository root:

```bash
cargo install tauri-cli --version "^2"
cd desktop/src-tauri
cargo tauri dev
```

Build the separate node binary and place it beside the desktop executable, or set `DECENTRALHOST_NODE_BIN` to its full path. On Windows, `install-windows.ps1` installs both binaries and creates a Start Menu shortcut. On Linux, `install.sh` installs the desktop entry when the Tauri binary is supplied as its second argument; without it, the installer configures headless systemd mode. The desktop console starts and stops its managed node process; the desktop shell itself is not the P2P node.

Windows and Linux are covered by separate CI jobs. Windows TPM / Measured Boot is not treated as AMD SEV-SNP or Intel TDX attestation. Native Windows confidential-guest evidence collection remains a separate integration task.

## Development

Run the test suite and compile all targets:

```bash
cargo test --locked
cargo check --locked --all-targets
```

GitHub Actions runs these checks for pull requests and pushes to development
branches.

## Workload privacy profiles

Tenants choose `standard` or `confidential` per workload. See [tenant privacy profiles](docs/tenant-privacy-profiles.md) for policy precedence and current attestation limitations.

Privacy profile metadata is authenticated with the workload ciphertext; changing a `confidential` profile to `standard` invalidates tenant-side decryption.


### Owner-local key checkpoint registry (experimental)

Initialize two separate nonnested private directories with dh-owner init-vault-directory: the key registry and the local freshness journal. Use dh-owner register-workload-key with the same arguments as verify-workload-key (epoch 1, independently trusted envelope hash), followed by --registry <private-directory> --freshness <separate-private-directory>. The command verifies the envelope before publishing a no-overwrite checkpoint at the canonical fingerprint/workload/epoch name in each directory and prints its BLAKE3 hash. Exact retry is permitted if the first write succeeded and the second failed; conflicting or corrupt records are rejected. Existing epoch-1 registry users must explicitly enroll the journal by repeating registration with an independently trusted initial envelope pin, not a hash obtained from untrusted state. Keep the current checkpoint hash and epoch independently trusted. Use dh-owner verify-registered-key with the same arguments, replacing --expect-envelope-hash with --expect-checkpoint-hash and retaining both directory flags. It verifies the pinned checkpoint, its scope and the matching head of the local journal before checking the pinned envelope and recovery material. All registered rotation commands also require the journal. No key is released. The raw verify-workload-key command is historical verification only; it does not determine freshness. Journal enumeration checks a bounded, contiguous, hash-linked sequence, never selects an unpinned newest envelope. A second journal, removal of its newest suffix together with rollback of the trusted pin, or rollback of both stores remain outside this guarantee. Separate directories alone do not ensure independent failure or rollback domains. Keep the external pin on independent trusted storage. No next-epoch activation or automatic migration is enabled. Both stores contain owner-local metadata only, not plaintext keys; do not publish them.


### Prepared key rotation (experimental)

`dh-owner prepare-key-rotation` accepts the same arguments as `verify-registered-key`, followed by `--prepared <new-package-path>`. It verifies the independently pinned current checkpoint and envelope, generates a fresh random DEK for exactly the next epoch, wraps and signs it, and publishes one immutable DHRT package signed by the current workload authority. `verify-prepared-rotation` accepts the same arguments and checks an existing package against the still-current checkpoint, both scoped signatures and recovery context, including that the next DEK differs. A prepared package is **not active**: the current DHWS/DHKR files are never modified, no successor checkpoint is published to the active registry, no data is re-encrypted and no key is released. Preserve the current independent pin. Do not select or activate a package by file existence. Multiple preparations may exist; future activation must choose exactly one through a trusted transaction. No automatic cleanup or commit command is enabled.


### Experimental local owner payload files

`seal-owner-payload` accepts the same arguments as `verify-registered-key`, followed by `--record-id <64 hex> --source <private-plaintext-file> --output <new-private-DHDR-file>`. `open-owner-payload` accepts the same arguments, with `--expect-record-hash <64 hex>` immediately after the record ID. Use a fresh nonzero record ID for each new logical payload and retain the exact record hash printed by sealing in an independently trusted record. Both commands require the pinned current checkpoint, separate freshness journal, exact signed DHWS envelope, and recovery verification. They use the existing DHDR v1 payload kind with sequence zero and support files up to 16 MiB of plaintext (including WASM). They do not validate or execute WASM.

Both input and output must use the existing private filesystem policy; the destination must not exist. Keep all private source, decrypted output, key and recovery files outside the repository. Opening checks the independently trusted exact ciphertext hash and AEAD context before publishing plaintext. Neither command modifies the source, registry, or key epoch. No new cryptographic format or network RPC is introduced. Use disposable owner identities and workloads for demonstrations; never submit production DHDR data to the legacy demo RPC. Run offline without concurrent changes to the key state. The record hash is not a distributed freshness authority and duplicate logical record IDs are not tracked here.

Plaintext exists in owner process memory and, for opening, in a private output file. If private publication is interrupted or cleanup fails, a `.owner-*.pending.dhwe` orphan may contain plaintext. Inspect and protect such files; never transfer them to a host. A publication error may occur after the final file was created; inspect before retrying. This is not proof of secure erasure or power-loss durability. No network transfer, activation, replication, or execution key release is enabled by these commands.


### Offline demo payload storage

The node binary can copy an independently pinned DHDR v1 payload into an explicitly initialized private demo store and copy it back out. Use only disposable test workloads. Example commands (replace paths and the 64-hex digest with the independently trusted digest printed by the owner):

```sh
cargo run --locked -- init-demo-payload-store /private/new-demo
cargo run --locked -- demo-store-payload /private/new-demo /private/incoming.dhdr --expect-record-hash <digest>
cargo run --locked -- demo-fetch-payload /private/new-demo /private/returned.dhdr --expect-record-hash <digest>
```

All input/output files and the store must satisfy the existing private filesystem policy. Use directories outside the repository. The store directory must be new at initialization; a failed initialization may leave a directory requiring offline inspection. The marker is checked on each operation; the immutable slot name is the lowercase BLAKE3 digest. Both directions check exact bytes, DHDR version, payload kind, sequence zero, key epoch, profile, context fields and length (at most 16 MiB plaintext plus 216 bytes framing). Existing destinations are rejected. Only a structurally valid record with the independently provided hash is accepted: the storage node cannot authenticate the AEAD tag, prove encryption, or infer tenant authority from a hash. The trusted local operator authorizes each copy, and the owner must still authenticate the returned file with open-owner-payload. No tenant keys are loaded by these commands. Keep source and output under local trusted account control and do not modify concurrently. Publication errors may leave private temporary files or a complete final file; inspect rather than overwrite.

This is an offline, operator-controlled staging tool, not a network admission or storage service. No network RPC, production storage, DHT advertisement, execution, lease, or distributed authorization has been enabled. The offline store now checks a fixed per-directory quota of 16 immutable records and 4 times the maximum DHDR record size (67,109,728 logical bytes). The existing persistent OS lock serializes cooperating store/fetch operations; the lock marker remains after exit. The quota counts committed record lengths, not filesystem allocation, metadata or reserved disk space. Unexpected entries (including crash orphans), invalid file sizes or an over-quota directory block operations until offline inspection; no automatic deletion occurs. Fetch outputs must be outside the store. Existing demo stores acquire a lock on first use; stop all older binaries before upgrading, because they do not respect this lock or quota. Only cooperating processes and a trusted local operator are in scope.

### Experimental DHPF v1 on loopback and opt-in LAN

The shared `demo_payload_auth` module defines the authorization boundary for experimental DHPF. A trusted local operator must approve an exact operation (store or fetch), workload ID, key epoch, ciphertext BLAKE3 digest and length, client PeerId, target host PeerId, and independently pinned workload authority public key. An in-memory challenge uses 32 bytes of OS randomness and expires after 30 seconds on the host's monotonic clock. The workload-scoped owner signer signs a domain-separated transcript: ASCII DecentralHost/DemoPayload/authorization/v1 followed by NUL, operation byte (1/2), 32-byte workload ID, BE u32 epoch, 32-byte digest, BE u32 length, each PeerId as a u8 length followed by canonical bytes (client then host), then 32-byte challenge. The verifier checks the actual authenticated transport peer and local identity against approved scope, verifies the pinned Ed25519 key strictly, and consumes the challenge on successful authorization. The non-cloneable authorization token checks the exact operation, digest, size, DHDR framing, workload and epoch before storage or return. Failed storage requires a fresh challenge; a new challenge cannot reuse an old signature. The digest also binds all public DHDR header fields. No global tenant identity, recovery secret or DEK is used by the verifier.

The shared demo_payload_wire module defines the DHPF binary frame codec. Its 11-byte header is DHPF followed by big-endian u16 version 1, a type byte, and big-endian u32 body length. Type codes: 1 begin-store, 2 begin-fetch, 3 challenge, 4 proof, 5 ready, 6 payload, 7 stored, 8 rejected. Begin, ready, stored and rejected bodies must be empty; challenge contains the exact canonical authorization transcript (bounded to MAX_TRANSCRIPT); proof is exactly 64 bytes. Payload length must be within DHDR limits and exactly the independently authorized length. The reader accepts a caller-selected control-message set or a specific payload length, rejects invalid lengths and types before allocating or reading a body, and never accepts a payload through the control path. Challenge parsing checks canonical PeerId encodings, field validity, full length and exact re-encoding. No key, secret, path or tenant-global identity is carried.

The two commands below run in separate terminals. Both operators approve the operation, workload ID, epoch, BLAKE3 hash of the whole DHDR record, and byte length through a trusted channel. Use a disposable tenant and private directories outside the repository. Initialize the host store first with `init-demo-payload-store`. Use the same nonzero TCP port in both commands.

1. Start the owner, using the existing encrypted DHDR file for store or a new private destination for fetch. Enter the recovery credentials at the protected owner prompt. The owner prints its ephemeral client PeerId and scoped workload authority public key, then waits for the host PeerId.
2. Start the host with the independently approved client PeerId and authority public key. Copy the ephemeral host PeerId from the trusted host terminal into the owner prompt. Repeat both commands with fresh transport identities for another operation.

```text
dh-owner demo-dhpf-transfer <descriptor> <fingerprint-32hex> <port> <store|fetch> <workload-id-64hex> <epoch> <record-hash-64hex> <record-length> <private-dhdr-file> --expect-checkpoint-hash <64hex> --registry <private-directory> --freshness <separate-private-directory> --envelope <private-dhws-file> [--lan-ip <host-private-ipv4>]
rust demo-dhpf-serve <private-demo-store> <port> <client-peer-id> <authority-64hex> <store|fetch> <workload-id-64hex> <epoch> <record-hash-64hex> <record-length> [--lan-ip <host-private-ipv4> --client-ip <client-private-ipv4>]
```

The owner command now requires a trusted current checkpoint hash, private registry, separate nonnested freshness journal and signed DHWS envelope. The old shorter command is rejected. Before recovery input it loads the exact checkpoint from both directories and pins the envelope. After deriving the scoped signer, it verifies the envelope signature and its workload/epoch. Store checks the record's public context (including profile, manifest and exact envelope digest) before dialing; the client still checks the independently trusted full record hash. The owner rechecks checkpoint freshness and the signed envelope immediately before signing a challenge, and before publishing a fetched ciphertext checks freshness and the returned public context again. These checks do not unwrap a DEK, authenticate the record's AEAD tag, or transmit local trust anchors. Run open-owner-payload separately to authenticate and decrypt. This is owner-local freshness, not distributed revocation or an atomic transaction with rotation: do not run key rotation or edit the trust directories concurrently with transfer. Local bounded file reads at signing are synchronous; async timeouts cannot preempt them. A completed store may remain on the host if the owner subsequently changes its key epoch.

TCP binds and dials IPv4 127.0.0.1 by default. The optional LAN arguments must be supplied explicitly on both operators' commands: the owner appends --lan-ip with the host's literal RFC1918 IPv4 address; the host appends --lan-ip with its own address and --client-ip with the expected client's literal RFC1918 address. LAN requires a nonzero port. No wildcard, DNS, IPv6, link-local, CGNAT or public destination is allowed. The listener binds exactly the selected address, drops itself on the first accepted TCP connection, and rejects an unexpected TCP source address before Noise. The IP check supplements but never replaces the existing Noise PeerId and signed workload scope checks. No change to DHPF wire bytes, discovery, normal P2P RPC or production execution. Private IPs can be reachable via routing or port forwarding: use only a trusted isolated LAN, do not forward the port on a router, and restrict the host firewall to the exact client IP and TCP port. LAN is not anonymous or TEE-attested hosting. An unexpected connection can consume the one-shot listener; restart with a newly verified host pin. The address parser and policy have tests; physical Windows/Linux LAN transfer must be tested separately. Noise authenticates the ephemeral keys. Multistream-select negotiates only `/decentralhost/demo/dhpf/1.0.0` on Yamux. The host drops the listener on the first accepted TCP connection, before Noise. Each invocation admits one handshake, one stream and one operation. Handshake timeout is 8 seconds, session and challenge deadlines are 30 seconds, and the 40-second overall budget includes waiting for the client and draining the connection. A local process can consume a one-shot listener. Restart the host and verify the new pin to retry.

Store requires a verified proof before Ready, the exact payload and request EOF before publication, and a Stored response and EOF at the client. Fetch requires a verified proof and request EOF before returning the pinned DHDR. The server checks its write half after request EOF because the locked Yamux implementation can report EOF after a reset. After sending its response and FIN, the host drives Yamux until the dialer disconnects. The client verifies the entire response and expected ciphertext hash. At the client, EOF alone cannot distinguish every reset after a complete response. The owner can authenticate the fetched ciphertext separately with `open-owner-payload`.

A process-wide permit limits blocking storage work to one job, including jobs that outlive a session timeout. The immutable store retains its cross-process lock, quotas and no-overwrite publication. Loss of an acknowledgement leaves the outcome uncertain. Check the pinned slot with a fresh authorized fetch. A receipt does not establish durable retention. Only the owner holds the workload signer. The host handles ciphertext and public pins. Production RPC, DHT discovery, relay, execution and key release are outside this command path.

### Experimental signed replica grants

DHGT v1 is a bounded, experimental storage/catch-up permission primitive, not a deployed RPC or a membership consensus protocol. A recovery-derived replication authorization signer (role 3, workload ID and replica-set epoch) can issue a grant only for its own workload and replica epoch. The record is ASCII DHGT plus BE u16 version 1 (6 bytes), workload ID (32), BE u32 workload key epoch, BE u32 replica-set epoch, independently agreed membership digest (32), permission byte (1 Store or 2 CatchUp, not a bitmask), BE u64 not-before and exclusive expiry Unix seconds, u8 PeerId byte length, canonical PeerId bytes, then 64-byte Ed25519 signature. The transcript is ASCII DecentralHost/ReplicaGrant/signature/v1 followed by NUL and the exact preceding record bytes. Both epochs must be in 1..2147483647; zero workload or membership digests are rejected. Maximum grant size is 415 bytes; validity is limited to 86400 seconds, without implicit skew allowance.

The verifier must receive the current workload, key epoch, replica-set epoch, membership digest, required permission, approved replica PeerId, trusted Unix time and independently pinned replication authorization public key from outside the grant. It must compare the approved replica to the actual Noise-authenticated replica peer, not an asserted network identity. Exact reconstruction of the expected scope and strict signature verification reject alterations and malformed encodings. No tenant root, tenant ID, DEK, or signer public key is serialized. Grant verification is not sufficient to authorize a caller to upload, read, execute or modify ciphertext: operation authorization, freshness/revocation, authenticated membership and fencing must be checked separately. Valid grants can be reused during their validity; this is intentional and is not operation-level replay protection. The primitive does not establish trusted time, current membership or key epoch, bootstrap the authority pin, persist grants, revoke permissions, issue CLI files, or integrate with the P2P data plane. It must not be used as a fallback when policy freshness is unavailable. Shared tests exercise signature/domain separation, exact scope, peer binding, time boundaries and malformed records; owner tests exercise derived signer scope. No change to DHPF transport, production RPC, key release or existing replica stores.

### Experimental signed storage membership

DHRM v1 is a separate owner-signed storage roster (not the scheduler's local ReplicaSetStore, readiness JSON roster, or a consensus certificate). Format: ASCII DHRM plus BE u16 version 1 (6 bytes), workload ID (32), BE u32 key epoch, BE u32 replica-set epoch, BE u16 member count (1..1024), entries sorted by canonical PeerId bytes (each u8 length, 1..255 PeerId bytes, u8 permissions: bit 0 Store, bit 1 CatchUp; values 1..3 only), then a 64-byte Ed25519 signature. Duplicate peers and noncanonical encodings are rejected. Maximum size 263280 bytes. Signature transcript is ASCII DecentralHost/ReplicaMembership/signature/v1 followed by NUL and the exact preceding bytes. The separate replication authorization signer for the workload and replica-set epoch signs the roster. Both epochs must be in 1..2147483647.

Verification requires an independently trusted current workload, key epoch, replica-set epoch, BLAKE3 hash of the exact signed DHRM bytes, and replication authority public key. No public key or tenant secret is supplied by the roster. A verified roster derives DHGT scopes from approved members and permission bits, binding the exact DHRM hash. The owner signing handle no longer accepts a caller-supplied arbitrary grant scope; it requires this verified roster and checks its own workload, replica epoch and authority. The corresponding verifier checks membership and permission for the authenticated replica before verifying the DHGT signature and expiry. A removed member, changed permission, new epoch or competing same-epoch roster cannot reuse old grants against the new independently pinned context.

This is a snapshot primitive: the caller must refresh and verify current pins at each real operation boundary. No automatic membership transition, persistence, trusted current-pin distribution, revocation protocol, writer promotion, admission validation, CLI, RPC, or key release is enabled. Replaying a roster together with stale trusted pins is not prevented by signatures alone. There is no assumed equivalence with the existing readiness roster or local scheduler state. Five members are tested, but the count is configurable. New tests cover canonicalization, duplicate/invalid members, signature-domain separation, truncation, tampering, expiry, removed peers, old and competing rosters, and signing-key scope. No new dependencies.

### Experimental membership transitions and local journal

DHMT v1 prepares an owner-authorized membership-only successor. Its 178-byte body is ASCII DHMT + BE u16 version 1 (6), workload ID (32), unchanged BE u32 key epoch, old and next BE u32 replica epochs, exact old and new signed DHRM BLAKE3 hashes (32 each), and old and next replication authority public keys (32 each). Two 64-byte Ed25519 signatures (old then next) cover ASCII DecentralHost/ReplicaMembershipTransition/signature/v1 followed by NUL and that exact body. The next complete signed DHRM follows; maximum package size 263586 bytes. The next replica epoch must be exactly old + 1 and within the supported hardened index range, the authority must change, and the workload and key epoch remain unchanged. The owner-side preparation method uses the scoped recovery-derived signers for both epochs. The verifier starts from the independently authenticated current predecessor, checks its signature first, checks the next authority's signature, and verifies the exact next DHRM against the authorized key and hash. The second signature proves key possession, not independent approval or proof of SLIP-0010 derivation. No root key or DEK is included.

A separate experimental local journal uses a dedicated preexisting private directory, one independently verified epoch-one genesis and an independently maintained exact current DHRM hash. Each immutable lowercase eight-hex-digit epoch filename plus .dhmt contains the complete successor package. Reopening checks the bounded contiguous chain from genesis and rejects missing epochs, malformed or unexpected entries, competing pins and stale heads. The experimental cap is 256 transitions (epochs 2 through 257); no compaction or automatic repair. An append verifies the pinned predecessor, uses exclusive publication at the next epoch filename, reads back and verifies the result. Competing local appends cannot overwrite the same epoch. Reads require a quiescent directory; publication and external pin advancement are not atomic. A failure may occur after publication, so offline reconciliation is required; never trust a pin merely because a file exists. Orphan temporary files fail closed. Rolling back both the journal and trusted pin, same-account/privileged mutation and power-loss guarantees are outside this primitive.

No CLI or production RPC invokes these functions; no distributed agreement, automatic revocation, key rotation, writer promotion, scheduler change, readiness proof or execution key release is enabled. Membership key rotation is distinct from DEK rotation. Future operations must obtain fresh authenticated membership and enforce grants at the actual operation boundary. Tests exercise both signatures, exact predecessor and epoch, grant invalidation, corruption, stale pin, restart/reopen and competing sequential append attempts. No new dependencies.

### Experimental signed replica payload operations

DHOP v1 is an owner-authorized immutable payload transfer, not a mutable state update or writer delegation. Its canonical body contains magic/version (6), workload ID (32), BE u32 key and replica epochs, exact signed DHRM hash (32), BE u64 next per-destination stream sequence, previous operation hash (32), permission byte (1 Store or 2 CatchUp), BE u64 not-before and exclusive expiry Unix seconds, BLAKE3 hashes of exact DHGT and DHDR (32 each), BE u32 DHDR length, DHDR record ID (32), then sender and receiver PeerIds (each u8 length and canonical bytes). The 235-byte fixed portion and peer fields are signed with Ed25519 over ASCII DecentralHost/ReplicaOperation/payload/v1 followed by NUL and the exact body. Maximum encoded operation size is 811 bytes, excluding DHGT and DHDR. Validity is at most 300 seconds; both operation and grant must be currently valid. The owner signs with the recovery-derived replica authority for the pinned workload and replica epoch. The sender need not hold any owner signing key: its exact transport identity is authorized by the owner.

The verifier uses the actual Noise sender and actual local receiver identity, independently current DHRM, grant, trusted time and stream head. The receiver's approved membership/permission is verified before accepting the exact signed operation. The immutable payload subset of DHDR is checked against the independently pinned workload, key epoch, profile, manifest and DHWS hash. Full ciphertext hash and length are bound; storage nodes do not verify AEAD or prove encryption. The genesis hash binds the workload, epochs, roster, profile, manifest, envelope and receiver with a separate domain. Each next head is derived from the exact signed operation hash and next sequence. Replay, competing operations and skips reject relative to an advanced current head. This is a pure verification primitive, not a durable replay cache: replay against an unchanged or rolled-back head is still possible. No implicit stream reset or migration between membership epochs is authorized; those require a separately agreed checkpoint.

No storage mutation, journal persistence, atomic ciphertext/head compare-and-swap, CLI, RPC, writer promotion, mutable-state replication, consensus or DEK release is enabled. The next step must integrate the verified proposed head and exact ciphertext at a real atomic commit boundary; verification by itself cannot prevent concurrent competing commits. Tests use synthetic DHDR framing and exercise scope binding, wrong grants/peers/keys, expiry, altered payloads, chain advancement and malformed signatures; owner tests exercise recovery-derived signing. No new dependencies.

### Experimental atomic replica payload journal

DHCJ v1 stores one immutable commit per sequence in a dedicated explicitly initialized private directory. Each record is magic/version (6), three BE u32 lengths for DHOP, DHGT and DHDR (12), then those exact byte strings in that order. The operation signature binds both grant and payload; no independent mutable sequence file exists. A private marker pins original stream genesis; a persistent OS-owned exclusive lock serializes all cooperating readers and appenders. The sequence filename is exactly 16 lowercase hex digits plus .dhcj. Journal reopen requires original genesis, independently verified current roster and externally trusted current head hash; it checks every contiguous entry and rejects corruption, gaps, rollback against the pin and unknown entries. Historical signature verification uses the signed operation start time, not the current time; it does not prove past live transport authentication or actual commit time. The owner-issued operation must have had a valid grant at its signed start; no historical check authorizes a live request.

Append holds the lock across replay, current-pin comparison, quota check, live DHOP/DHGT verification using actual authenticated sender and local peer supplied by the caller, exclusive private publication, readback and replay. The clock callback must return trusted current Unix seconds and is sampled after replay, immediately before live verification. Membership freshness must be maintained externally; this prototype does not atomically fence concurrent membership transitions. The experimental per-stream quota is 16 entries and four maximum-size DHCJ records in total logical bytes. No implicit stream reset, cleanup, compaction, or adoption of existing directories. Orphans fail closed; an error after publication may leave a complete entry and require offline pin reconciliation. The local publication and external trusted-pin advancement are not a single transaction. Same-account/privileged manipulation, simultaneous rollback of journal and pin, and power-loss durability are outside the guarantee.

Only the node binary includes the journal; no CLI, RPC, automatic activation, receipt, DEK release, mutable-state writes or distributed consensus is enabled. Tests cover two sequenced operations, stale pins, concurrent conflicting appends, malformed frames, corrupt ciphertext, gaps, and abrupt subprocess exit at six existing private-publication checkpoints. Crash tests use only synthetic test keys and ciphertext. Process exit is not equivalent to physical power loss. No new dependencies.

### Experimental one-shot replica upload session

DHRP v2 uses a distinct /decentralhost/demo/dhrp/2.0.0 multistream protocol over the existing pinned TCP/Noise/Yamux transport. No automatic fallback to DHRP v1 or DHPF. The shared transport retains one connection/one stream and existing timeout behavior. Explicit laboratory CLI calls may open this one-shot protocol on loopback or a pinned private IPv4 address. No normal daemon listener or production RPC is enabled.

Both sides independently approve the exact sender/receiver PeerIds, permission, DHOP, DHGT and DHDR BLAKE3 hashes, record size and next sequence. The node additionally receives a verified current membership, original journal genesis and independently current head pin. Request: DHRP magic/version (6), BE u32 operation, grant and payload lengths, exact DHOP then DHGT; node validates bounds, exact control pins and current grant before sending DHRE magic/version (6). The sender then sends exactly the approved DHDR and half-closes. Node checks hash, exact end of request and writable half (rejects Yamux reset), then uses the locked DHCJ append with full live operation authorization and current clock. Only after successful publication/readback does it sign and send a fixed 283-byte DHRC v1 receipt and half-close. Sender verifies the receipt against its independently approved operation, expected replica identity and EOF. The request and ready frame versions advance to 2; v1 unsigned DHAK is no longer accepted.

The test-only adapter uses one global nonblocking session permit, retained by a blocking journal worker even if its async session is cancelled. Session timeout cannot undo a publication already in progress. Errors/lost acknowledgements require external pin reconciliation, never blind retries. No atomic fencing with concurrent membership updates, trusted pin distribution, mutable-state replication, automatic admission or consensus. Real loopback tests exercise 768 KiB synthetic ciphertext, replay rejection, wrong Noise sender, legacy protocol negotiation rejection, changed ciphertext and trailing bytes. No new dependencies.

### Experimental signed storage receipts

DHRC v1 has a 219-byte body: ASCII DHRC plus BE u16 version 1 (6), workload ID (32), key and replica epochs (BE u32 each), exact DHRM hash (32), BE u64 sequence, permission byte, exact DHOP/DHGT/DHDR hashes (32 each), BE u32 DHDR length and raw Ed25519 node public key (32). A 64-byte Ed25519 signature covers ASCII DecentralHost/ReplicaStorageReceipt/signature/v1 followed by NUL and that exact body. The expected scope comes from the independently pinned operation and destination, not the receipt. The embedded key must derive the expected libp2p PeerId, and strict signature verification rejects weak keys. The live server checks its signer before accepting the payload and signs only after DHCJ append/readback succeeds with the approved head. The client returns the verified receipt bytes for future independent verification; no receipt persistence or aggregation is implemented yet.

A receipt is a transferable statement by the node, not proof of durable possession, current availability, independent operators, attestation, execution, or consensus. It does not expire retroactively as a historical statement, and repeated receipts for one operation/node must not count as additional replicas. Current membership and outstanding operation selection remain independent trusted inputs. Lost receipts require reconciliation, not blind replay. Tests cover mutations, scope substitutions, five noninterchangeable node receipts, and rejection of an invalid receipt over an otherwise authenticated Noise connection. No new dependencies.

### Two-machine DHRP laboratory

The explicit demo-dhrp-receive <new-private-journal> <port> [--lan-ip <private IPv4> --client-ip <private IPv4>] node command generates a fresh ephemeral receiving identity and displays its PeerId before any socket opens. The owner command demo-dhrp-send uses the same arguments as demo-dhpf-transfer for store, plus --receipt-dir <new-private-directory> immediately after --envelope <path> and before optional --lan-ip. It requires the existing independently pinned current DHWS registry/freshness and exact private DHDR record, verifies the owner recovery and envelope context, and derives the workload and replication keys only in dh-owner. The new laboratory is restricted to Standard payloads, a new single storage replica, replica epoch 1 and sequence 1. Never use it to reset an existing workload's live membership. It does not activate or execute the application.

After the owner enters the independently verified receiver PeerId, it creates a fresh signed roster, grant and exact operation; prints a public single-line DHRP-LAB-1 ticket and its BLAKE3; saves approval.txt in the new private receipt directory. The receiver operator pastes the ticket and independently compares the hash against the owner's console. The ticket contains sender and receiver PeerIds, workload ID, key epoch, profile, manifest and envelope hashes, replication public key, signed DHRM and its hash, operation/grant/ciphertext hashes and ciphertext length, never a secret key or recovery phrase. The receiver verifies the exact canonical ticket and signed membership, checks its own identity, explicitly initializes a new private DHCJ journal, and binds only the selected address. After DHRP READY the owner presses Enter to recheck freshness and live operation validity and dial. Manual receiver setup has no network timeout; the operation and grant still expire after 300 seconds from signing, and the actual transfer is bounded to 40 seconds on the sender and 30 seconds per session. The receiver accepts one pinned connection within 300 seconds. A slow manual approval may require a completely new disposable laboratory setup, not disabling validity checks.

The owner saves receipt.dhrc only after independently checking the signed response. demo-dhrp-verify-receipt <private-ticket> <independent-ticket-hash> <private-receipt> checks it offline in either binary. After node process exit, demo-dhrp-check <private-journal> prompts for the same public ticket and original independently retained hash and verifies the journal against the approved committed operation. In the original ephemeral mode the host key is not persisted; the check does not reopen a listener or sign another receipt. No automatic retry, reconciliation, real membership activation, network replay after restart or recovery of the DEK. Do not copy secret files or mnemonic between machines. Use a restrictive local firewall and no port forwarding. These commands exercise an isolated laboratory, not production admission.

For offline recovery testing, demo-dhrp-export <private-journal> <new-private-sibling-dhdr> prompts for the original public laboratory ticket and independently retained BLAKE3. The destination must be a new file in the private parent of the journal, not inside it. Under the existing journal lock it replays the entire signed history against the approved current head and exports only the exact current DHDR captured during verification, checking the sequence, ciphertext length and independent ciphertext hash before no-clobber private publication and exact readback. A bad pin, corrupted journal or existing destination fails closed. No clock expiry check is needed for historical replay; this is a local filesystem operation by the node operator, not permission for remote retrieval. Transfer only the exported ciphertext to the owner using an appropriate trusted mechanism; the owner still needs the original registered DHWS, recovery credentials, record ID and independent checkpoint/ciphertext pins to authenticate and decrypt it with open-owner-payload. No new network listener, DEK release, remote retrieval or automatic failover is introduced.

### Isolated two-replica DHRP rehearsal

The [three-process experiment](DecentralHost-Handoff.md#dh-dhrp-physical-01) is available only in the Windows and Linux test binaries. It uses fresh private directories, ephemeral keys, a signed two-member roster and independent per-target approvals. The owner issues live operations after both listeners report ready. It checks two signed receipts, waits for confirmation that the first receiver exited, then exercises replay rejection and authenticated DHRF retrieval on the second. The local conductor `tools/dhrp_physical_loopback.py` is restricted to loopback. Existing node state, previous journals and production CLI commands are outside this experiment.

### Protected persistent laboratory receiver identity

The separate demo-dhrp-receive-pinned <new-private-journal> <port> --instance <dhrp-lab-name> --expect-peer-id <independently trusted peer> [--lan-ip <private IPv4> --client-ip <private IPv4>] command loads only an existing protected identity. The instance must start with dhrp-lab- and have a nonempty lowercase alphanumeric/hyphen suffix, distinct from the ordinary numeric-port node identity. On Windows, demo-dhrp-identity-init <dhrp-lab-name> explicitly creates a new DPAPI-protected identity in an unused normal node-state instance directory, prints its PeerId, and never listens. On Linux, use the existing prepare-node-identity-systemd <dhrp-lab-name> --scope <system|user> --with-key <host|host+tpm2> --new and bind-node-identity-systemd with the independently retained PeerId in a matching systemd credential environment. The laboratory explicitly requires the durable systemd binding and a matching live service credential, never unbound raw seed storage. Windows and Linux reject missing or mismatched identities; neither receiver startup nor demo-dhrp-identity-check <dhrp-lab-name> --expect-peer-id <peer> creates or replaces a key. The check is offline and does not open a network listener. Use the same state root, OS account and credential configuration each time. The persistent receiver holds a separate dhrp-lab.lock OS process lock for its whole manual approval and one-shot session; release occurs on process exit without unlinking. Stop other processes using that identity before maintenance. The identity used for the Noise handshake is exactly the identity used to sign DHRC. An existing approved ticket still must designate that receiver.

The old explicitly ephemeral receive command remains available for isolated tests; its old receipts and journals remain verifiable without a node key. A lost ephemeral identity cannot be recreated from its PeerId or receipt; this change does not convert an old journal into the new membership. Use a fresh disposable workload/journal for the persistent receiver experiment. The pinned command still requires a new journal, not a resumption, re-signing or fetch command. Stable identity across process starts is necessary for future authorized retrieval, but no remote retrieval, production admission, migration, multi-replica activation or failover is added. Linux uses systemd-managed credentials rather than introducing a new cryptographic storage backend; tests of synthetic bindings are not real service or TPM tests.

### Experimental DHRF authorization and local DHCJ retrieval

The shared replica_fetch_auth module defines a separate, read-only authorization domain for retrieving an exact previously approved immutable DHDR from a replica. Both parties must independently establish the original pinned DHRP ticket, its applicability as the current head, and the newly approved authenticated client PeerId. The original upload sender need not be reused. The signature transcript binds the exact ticket BLAKE3, workload, key and replica epochs, membership, sequence, operation and record hashes, record length, profile, manifest and envelope hashes, pinned replication authority, both Noise PeerIds and a fresh random 32-byte server challenge. Canonical fixed fields and length-prefixed peers are signed in the DecentralHost/ReplicaFetch/authorization/v1 domain, not the storage-operation domain. The owner recovery-derived replication signer checks its workload and replica epoch and must match the pinned authority. A historical Store grant is not live read authorization; the fresh proof is required. Scope comes only from local approved configuration.

The internal node function `replica_journal::fetch_authorized` takes ownership of a one-use DHRF token. The 30-second monotonic deadline starts when the replica issues the challenge. Before touching the journal, the reader checks the deadline and binds the caller's verified membership, original genesis and independently trusted current DHOP hash to the signed scope. The genesis commits to the replica PeerId, workload, epochs, roster and payload policy. A failed fetch consumes the token. Retrying requires a fresh proof.

The reader opens the existing private journal lock, replays every contiguous commit and requires the final head to equal the approved hash. Replay verifies DHOP and DHGT signatures and the exact DHDR at each step. For the selected commit it also checks the original sender, Store permission, grant hash and sequence against the pinned ticket. It rechecks expiry around the final ciphertext validation, including length, digest, workload, key epoch, profile, manifest and envelope. Only then does it return the owned DHDR bytes from replay. This path writes no output file, lock marker or receipt. The existing operator-controlled offline export still publishes to a new private sibling file.

The returned bytes are a snapshot at the locked head. A later append can advance it after return. The v1 laboratory ticket supports Standard, one replica, replica epoch 1 and sequence 1. Once a second commit exists, that ticket cannot retrieve either commit. The caller supplies current membership and an independent head pin. The reader never advances a pin or detects a coordinated rollback of all its trust inputs. Synchronous replay can outlast the deadline, in which case the caller receives no ciphertext. The journal interface itself does not implement wire transport, a fetch CLI, distributed freshness or consensus.

### Experimental DHRF v1 network session

DHRF uses the distinct multistream protocol `/decentralhost/demo/dhrf/1.0.0` on the existing one-connection pinned TCP/Noise/Yamux transport. No DHPF/DHRP fallback. The client sends six bytes DHRF + 00 01; the replica sends DHFC + 00 01 and a random 32-byte challenge; the client sends DHFP + 00 01 and a 64-byte Ed25519 proof, then write-half-closes. After successful authorization, EOF/reset check and locked verified journal retrieval, the replica sends DHFR + 00 01, exact u32 big-endian DHDR length and DHDR bytes, then write-half-closes. No request path, identity, key or length is accepted from the wire. The response length must match the locally approved length within DHDR bounds before allocation. The client requires full response, EOF, exact digest and DHDR context; owner AEAD verification remains separate. Only the replica process opens the journal.

The 30-second monotonic server session starts before the challenge, so its deadline is no later than the authorization deadline. Replay runs on the blocking pool with a single permit retained during worker cancellation and successful response I/O. Both sides enforce a bounded async session, with explicit deadline checks before proof/response writes and between bounded write chunks; queued transport bytes cannot be recalled on expiry. Historical tickets and independent pins must still be established by the caller. The shared transport retains its existing handshake and outer exchange limits. No production listener, user-facing fetch CLI, automatic discovery, distributed freshness or consensus is provided by this step. Loopback tests use synthetic DHDR framing, not AEAD proofs. Additional tests exercise replay of a proof from a completed Noise session, malformed requests with extra or missing proof bytes, an idle session deadline and concurrent session rejection. The private blocking-worker boundary is also tested with controlled cancellation to verify that its permit is retained until work actually ends and through successful result ownership. These tests do not establish distributed freshness or a production admission policy. The owner authenticates the DHDR with its DEK separately.

### Explicit persistent DHRF laboratory retrieval

Node: `demo-dhrf-serve-pinned <existing-private-journal> <port> --instance <dhrp-lab-name> --expect-peer-id <independently trusted peer> [--lan-ip <private IPv4> --client-ip <private IPv4>]`. Requires the same protected identity used for the original DHRC. It prompts for the original public DHRP ticket and independently retained hash, then the new owner client PeerId. It does not initialize, repair or export a journal. Journal replay happens only after fresh DHRF proof and request EOF/reset checks. The listener starts only after local approval, accepts one source-IP/Noise-pinned connection within 300 seconds, bounds the exchange separately, and exits. The existing identity process lock remains held throughout.

Owner: `dh-owner demo-dhrf-fetch <descriptor> <fingerprint> <port> <private-ticket> <independent-ticket-hash> <private-receipt> <new-private-output-directory> --expect-checkpoint-hash <hash> --registry <path> --freshness <path> --envelope <path> [--lan-ip <private IPv4>]`. The output directory must be a previously nonexistent private sibling of the ticket/receipt directory. The owner verifies the original signed receipt, independently pinned ticket and current registry/freshness/envelope before recovery input and compares the recovery-derived replication authority to the ticket. The owner generates a fresh client identity, displays the public pins and awaits explicit confirmation before dialing. Independently compare these with the replica operator. Recovery input stays in dh-owner; no interactive secret prompt inside the network session. The owner checks current signed envelope context before dialing, before signing, and after receipt of the verified DHDR, then publishes returned.dhdr exclusively and checks readback. A failed transfer can leave an empty new output directory; do not overwrite or automatically retry. Use open-owner-payload with the original independently approved record ID, ciphertext and checkpoint pins for separate AEAD authentication and decryption.

These commands are restricted to the original single-replica Standard laboratory ticket (epoch 1, sequence 1); a fresh signed read proof is not authorization for membership changes or execution. The original DHRC establishes the past signed storage acknowledgement, not continuing availability. Pins and current membership remain independently supplied, not a distributed freshness mechanism. Protect local trust files and use a restrictive local firewall without port forwarding. Same-account concurrent trust-file mutation and privileged host compromise are outside the laboratory model. No raw receiver key fallback, new membership, production listener, DEK transfer or automatic failover.

### Physical DHRF recovery validation

On 2026-12-09, the single-replica Standard laboratory completed a real Windows-to-Ubuntu storage and later Ubuntu-to-Windows retrieval cycle. Both systems passed 402 tests each. The retrieved ciphertext matched its approved BLAKE3 digest, owner-side decryption produced a byte-identical WASM, and the three observed journal files remained byte-identical. See [the physical validation report](docs/lab-dhrf-physical-recovery-2026-12-09.md) for the tested revision, evidence and limitations. This does not demonstrate automatic failover or multi-replica consensus.

### Initial multi-replica storage batch (owner-side foundation)

The experimental owner-only `replica_batch` module verifies two to five distinct Store members of one independently pinned signed DHRM roster (initial replica epoch, Standard profile), with a complete independently approved set of sequence-1 DHOP/DHGT pairs for the same ciphertext and policy. Every signed operation is reverified against its per-receiver genesis and the exact DHDR; history verification at signed start time does not renew live authorization. The owner supplies the exact independent record hash and per-target approvals. Incoming receipts never establish the expected membership or operation. The batch verifies DHRC signatures and all scoped fields, rejects unexpected/duplicate/mismatched receipts, and reports acknowledged and missing peers in canonical order. An empty or partial result does not mean all copies were acknowledged. Completion counts signed historical acknowledgements only; it is not proof of physical independence, live retention, a distributed commit, readiness to execute or a durability quorum. The two-to-five bound is only for this initial experimental primitive, not a new global replica policy.

This is a pure verification module, with no CLI/network integration yet. Existing single-replica DHRP/DHRF tickets, journal behavior, wire formats and admission remain unchanged. Unit tests cover two/five members, incomplete and duplicate approvals/receipts, outsiders, wrong scope, old receipts, tampering, alternative roster and laboratory bounds. No Cargo dependency changes. Compilation and physical multi-replica tests remain pending.

### Explicit multi-replica per-target laboratory tickets

`DHRP-MULTI-LAB-1` is a distinct canonical text format for the initial Standard multi-replica experiment. Its fields after the version are the same as DHRP-LAB-1 (sender, receiver, workload, key epoch, profile, manifest hash, envelope hash, replication authority, signed roster hex, roster hash, operation hash, grant hash, record hash, record length). Replica epoch and sequence remain 1, permission Store. The ticket embeds a shared signed DHRM roster of two to five distinct Store members, and binds one target, its sender and its particular approved transfer. The whole ASCII ticket is limited to 4096 bytes, the binary roster to 512 bytes, and exact ticket BLAKE3 must be retained independently. The target's own genesis is derived from the verified roster and policy. Tickets alone do not authenticate the DHOP/DHGT or authorize storage/retrieval.

The owner-side batch verifier accepts a complete set of independently pinned multi-replica tickets and actual operation/grant pairs only against one independently current membership and payload policy. It reuses historical operation validation and receipt checks; mixed rosters, duplicate targets, mismatched tickets and receipts fail closed. No signed batch consensus, live freshness or durability threshold is implied. Old DHRP-LAB-1 parsing remains single-member only and rejects the new format; new tickets reject old format. The existing single-replica commands retain their original format restrictions. See the separate multi-replica receiver and owner commands below; manual multi-fetch is described below; automatic failover is not enabled. Unit tests cover format isolation, canonical pins, roster signature, target-specific genesis, bounds and integration with batch receipt checking. Compilation and physical tests pending. No new dependencies.

### Explicit multi-replica protected receiver

Node: `demo-dhrp-multi-receive-pinned <new-private-journal> <port> --instance <dhrp-lab-name> --expect-peer-id <independently trusted peer> [--lan-ip <private IPv4> --client-ip <private IPv4>]`. Requires an existing protected node identity on Windows or Linux, with the same identity lock and no ephemeral fallback. The operator must independently approve this target's exact DHRP-MULTI-LAB-1 ticket and hash. A ticket for another member fails before journal creation; a single-replica ticket cannot enter this command. Only a new private journal is initialized, never an existing one. The receiver uses its own genesis under the shared verified roster, then the existing one-connection DHRP v2 Noise/Yamux transfer, grant/operation validation, locked append, and exact signed DHRC. No normal daemon changes or wire version change. No automatic retry: an initialized but uncommitted journal or ambiguous acknowledgement requires explicit reconciliation.

A new loopback test exercises sequential real DHRP transfers of the same synthetic DHDR to two different authenticated node identities and journals under the same signed roster. It checks wrong-target rejection before initialization, no journal reset, independent committed heads, and receipt substitution rejection. This is not a two-physical-host experiment or a concurrency/quorum test. The multi-target owner CLI is described below; DHRF retrieval is described separately below. Compilation/runtime verification pending. No new dependencies.

### Explicit initial multi-replica owner upload

Owner: `dh-owner demo-dhrp-multi-send <descriptor> <fingerprint> store <workload-id> 1 <record-hash> <record-length> <private-dhdr> --expect-checkpoint-hash <hash> --registry <dir> --freshness <dir> --envelope <file> --receipt-dir <new-private-sibling-of-dhdr> --target <peer> <IPv4> <port> --target <peer> <IPv4> <port> [additional --target triples, max five]`. Only literal RFC1918 addresses or explicit 127.0.0.1, nonzero ports, distinct PeerIds and distinct endpoints. Each node uses the separate protected multi-replica receive command and a new private journal. Prepare the protected identities and independently verify all PeerIds beforehand. Use a NEW workload with no prior replica roster, Standard profile, key/replica epoch 1. The owner must explicitly confirm this; local key freshness is not a distributed initial-membership uniqueness check. Never create a competing epoch-1 roster for an existing workload.

One common signed DHRM is issued and saved before any network upload. Retain its exact BLAKE3 pin independently. Transfers are sequential and manually approved. Each target receives a fresh sender identity, grant and operation with a 300-second validity period generated only when that target is ready for its ticket. Independently compare every printed ticket hash, confirm only after DHRP READY, and retain the original pins. The private output contains membership.dhrm and per-target directories replica-01, replica-02, etc., each with approval.txt, operation.dhop, grant.dhgt and, after success, receipt.dhrc. Each file is exclusively published and checked by readback. The owner checks the current signed envelope and exact record before signing and rechecks freshness before dialing and after receipt. The final in-memory batch check uses all individually approved ticket pins, operations, grants and receipts; it reports complete only if every target supplied a valid exact DHRC.

Failure stops the sequence; earlier and partial evidence is preserved, and no retry, rollback, competing roster or journal reset occurs. A missing receipt is not evidence that the replica did not commit. The count on error refers to completed verified steps, not all possibly committed journals. Offline complete-plan audit and manual multi-replica retrieval are described below; incomplete-plan reconciliation remains separate follow-on work. This is a manually authorized storage experiment, not a production scheduler, distributed commit, retention proof, automatic failover or key release. No new dependencies. Tests cover bounded distinct target arguments, private destination and exclusive evidence publication. Compilation and physical multi-target execution pending.

### Physical multi-replica validation

On 2026-12-09, three physical computers completed a two-replica encrypted storage, offline acknowledgement audit, and explicit alternate-node retrieval experiment. With the Ubuntu host shut down, the owner received the exact ciphertext from the separate Windows host, authenticated/decrypted it locally, and verified byte-identical WASM. The tested Windows owner revision passed 430 tests. See [the physical multi-replica validation report](docs/lab-dhrp-multi-physical-2026-12-09.md) for evidence and limits. No automatic failover, membership activation or production retention guarantee was demonstrated.

### Explicit retrieval from a chosen multi-replica laboratory node

Node: `demo-dhrf-multi-serve-pinned <existing-private-journal> <port> --instance <dhrp-lab-name> --expect-peer-id <independently trusted peer> [--lan-ip <private IPv4> --client-ip <private IPv4>]`. Use the original DHRP-MULTI-LAB-1 ticket for this exact node, independently retained ticket hash, common DHRM hash and new owner client PeerId. Requires the same protected node identity. No journal creation or repair; existing DHRF proof, deadlines, exact journal replay and read-only fetch apply.

Owner: `dh-owner demo-dhrf-multi-fetch <descriptor> <fingerprint> <port> <private-ticket> <independent-ticket-hash> <private-receipt> <new-private-output-directory> --expect-checkpoint-hash <hash> --registry <dir> --freshness <dir> --envelope <file> --expect-membership-hash <independent-common-DHRM-hash> [--lan-ip <private IPv4>]`. Select one original replica ticket and its receipt (e.g. replica-02/approval.txt and receipt.dhrc); output must be a new private sibling of that target directory. Both independent hashes and exact historical DHRC are checked before recovery input. The existing current owner envelope, derived authority, fresh challenge, peer pins, exact payload verification and exclusive output publication are reused. The original multi-ticket hash is bound in the DHRF transcript; old single-ticket commands remain separate. No contact with other members is needed. Owner still separately authenticates/decrypts the returned DHDR. Manual alternative selection only, not automatic failover, production membership freshness, live retention or execution authority.

Tests cover exact receipt/roster/ticket pins, cross-target proof rejection, no journal creation at fetch preparation, and a real loopback fetch from the second member without the first listening. Compilation and physical experiments remain pending. No new dependencies.

### Offline audit of saved multi-replica acknowledgements

Owner: `dh-owner demo-dhrp-multi-verify <private-batch-dir> <private-dhdr> <record-hash> <record-length> <membership-hash> <ticket-01-hash> <ticket-02-hash> [up to five ticket hashes]`. Supply the original exact encrypted record and independently retained BLAKE3 pins, with ticket pins in original numbered target order. No network, recovery phrase, key derivation, or writes. The common saved roster and each target ticket must match the independent pins; actual saved DHOP/DHGT bytes are historically reverified against the same roster, ciphertext and policy. Every supplied DHRC must match its target and exact transfer. Missing receipt files are reported as missing, not proof of noncommit; an incomplete set returns an error. Missing ticket, grant or operation, corruption, substituted receipt or inconsistent context fails closed. This complete-plan audit requires evidence for every approved target; it cannot reconcile a run that stopped before all tickets were issued. Preserve partial evidence and do not automatically retry. This is historical verification, not current roster authority, freshness, retention or live availability. It does not require the original plaintext. The separate DHRF retrieval can operate without a local copy of the ciphertext.

Unit tests exercise saved complete and incomplete receipt sets, independent pins, swapped receipts and operations, missing tickets and read-only behavior. No dependencies added; compilation and physical verification pending.

### Review the historical replica repair plan

Owner: `dh-owner demo-dhrp-repair-plan <private-source-replica-dir> <ticket-hash> <membership-hash> <private-dhdr> <record-hash> <record-length> <nominated-unavailable-peer> <candidate-peer>`. The original retained source target directory must contain its approval, DHOP, DHGT and DHRC. Use independently retained original ticket, membership and ciphertext pins, and the original or verified returned ciphertext. Verify the exact historical source operation/grant and receipt, then draft a single replacement under the initial two-to-five-member Standard laboratory roster. The source must remain in the roster, the nominated unavailable peer must be a different member, and the candidate must be outside the roster and distinct from the original source transfer sender. The draft preserves count and all retained permissions. It prints an unsigned proposed next-epoch member list only. No signing, writes, network calls, membership activation, grants, revocation, key release, live source or candidate validation. A timeout is not proof of failure; this command accepts explicit operator nominations, not authenticated monitoring. No execution or automatic repair is enabled. Later stages must separately establish current membership and payload state, admission, live source availability, candidate readiness and safe activation. Tests cover two and five members, exact evidence, bad pins and contradictory peer choices.

### Verify an owner-local replica replacement draft

After reviewing both nominated PeerIds and all proposed roles in `demo-dhrp-repair-plan`, retain its **Repair plan BLAKE3** in trusted owner state. This digest binds the exact pinned source ticket, historical source, outgoing and incoming peers, proposed epoch and canonical member permissions. Anyone can compute a digest. Trust comes from the owner's independent review and retention of that exact value.

```text
dh-owner demo-dhrp-repair-draft <private-source-replica-dir> <ticket-hash> <original-membership-hash> <private-dhdr> <record-hash> <record-length> <nominated-unavailable-peer> <candidate-peer> --expect-plan <reviewed-plan-hash> --membership <private-batch/membership.dhrm> --membership-journal <private-transition-dir> --expect-current-membership <current-roster-hash> --descriptor <owner.dhti> --expect-fingerprint <owner-fingerprint> --freshness <private-key-freshness-dir> --expect-checkpoint-hash <current-key-checkpoint-hash> [--verify <private-draft-file>]
```

Use the owner's established directories and independently retained current pins. Keep the inputs quiescent during review. The membership transition directory must already exist and belong to this roster. For an initial roster with no transitions it is empty. The command rechecks the signed DHRM, scoped DHGT, DHOP, DHRC and exact encrypted DHDR, replays the local DHMT membership history, and checks the signed DHTI descriptor and current DHKR key checkpoint against the workload, key epoch and envelope digest. A newer local membership head or key epoch invalidates the historical plan. The tenant reference is the descriptor fingerprint, which binds the Tenant ID. The global Tenant ID stays out of the draft.

The default output is the complete unsigned `DHRP-REPAIR-DRAFT-1` review text on stdout. To retain it, capture the exact bytes in an owner-private regular file (ASCII, LF including the final newline, no BOM). Windows PowerShell redirection may transcode native output. With `--verify`, the command reconstructs the draft from the same evidence and current pins and compares the entire file byte for byte. Both modes are read-only.

The draft covers one operator-nominated replacement in the initial Standard roster of two to five storage members. The candidate must have a canonical, non-weak Ed25519 PeerId compatible with storage receipts and receives only a proposed Store role. Operator nomination and an offline key check cannot establish a live outage, candidate possession of the key, capacity, physical independence or readiness. Freshness depends on the owner's pins and local journal snapshots. The diagnostic has no network, signing, key release, decryption, activation or failover step.

### Experimental owner-local replica repair authorization (Windows / Linux)

These diagnostics approve **preparation only** for a reviewed initial Standard
storage roster. They do not issue a DHRM successor, DHMT transition, storage
grant, execution permission, DEK, or network request.

Create a new, dedicated private device-state directory using the trusted
owner terminal (the directory itself must not already exist):

```text
dh-owner demo-dhrp-repair-device-state init <descriptor> <fingerprint> <new-private-state-dir>
dh-owner demo-dhrp-repair-device-state revoke <descriptor> <fingerprint> <private-state-dir> <current-epoch> <current-state-hash> <device-public-key-to-revoke>
```

The root-signed DHRV journal starts at epoch 1. Retain the returned epoch and
BLAKE3 state hash independently after initialization and every revocation.
Revocation is permanent in this journal; every new epoch invalidates all
prior repair approvals, even those signed by retained devices. The bounded
journal accepts at most 1024 events. Do not initialize a replacement journal
to bypass a missing or damaged history. Missing entries, extra entries,
invalid signatures, wrong pins and a busy lock fail closed. The lock marker
is persistent; verification never creates it.

Use the same arguments as `demo-dhrp-repair-draft` (omit its optional
`--verify` flag), followed in this exact order:

```text
dh-owner demo-dhrp-repair-authorize <draft-arguments> --draft <private-draft-file> --expect-draft <independent-draft-BLAKE3> --device-state <private-state-dir> --expect-auth-epoch <epoch> --expect-state <independent-state-hash> --expect-device <enrolled-device-public-key> --device-file <private-device-custody-file>

dh-owner demo-dhrp-repair-verify-authorization <draft-arguments> --draft <private-draft-file> --expect-draft <independent-draft-BLAKE3> --device-state <private-state-dir> --expect-auth-epoch <epoch> --expect-state <independent-state-hash> --expect-device <enrolled-device-public-key> --authorization <private-DHPA-file>
```

Retain the hash of the exact reviewed draft independently (ASCII, LF and
final newline, no BOM). Use an existing enrolled device with platform
custody and an independently trusted public key. The state directory must
be separate from the entire original batch (the source target's parent
directory), ciphertext, membership, descriptor and freshness journals.
Do not place device-state initialization in any evidence or replica
directory. Keep all evidence and current pins quiescent and independently
trusted. Do not publish custody files, journals, draft files or DHPA files
in a repository or logs; DHPA includes the tenant ID.

Issuance requires the enrolled device signature and the owner-derived
replication authority of the current predecessor, checked against that
roster. It requires recovery input in a trusted terminal and local device
custody. The distinct DHPA preparation domain covers the exact reconstructed
draft, tenant identity, device enrollment, authorization epoch and journal
head, random authorization ID and issue time. The draft itself binds the
workload, epochs, roster, key checkpoint, ciphertext and proposed roles.
The output is exclusively published under `issued/<id>.dhpa`. Both
signatures and the current pinned context are reverified before publication.
Verification needs no recovery phrase, device custody or DEK and does not
consume the authorization.

The current laboratory validity interval is 300 seconds from issue time;
verification rejects future issue times and expired approvals. This assumes
a trusted local clock, current independently retained pins, a quiescent
snapshot of owner evidence and cooperating processes. A rolled-back copy of
all state and pins, a compromised owner account or clock, and global
distributed freshness are not solved. Device enrollment alone does not grant
workload authority; both signatures are mandatory. The diagnostics provide
no candidate liveness, key possession or capacity evidence. They are not a
production authorization protocol and cannot activate membership. A future
activation design must recheck current authority and readiness and
atomically fence the predecessor and consume the authorization ID; that
transaction and automatic repair are not implemented. Windows and Linux
compilation, full test results and real Linux device custody remain to be
verified for this WIP revision.

### Pre-transfer candidate consent for replica repair (laboratory)

This step is deliberately separate from post-storage DHRQ/DHRA readiness.
It verifies possession of the nominated existing node's Ed25519 key and a
signed statement of consent for one reviewed DHPA; it does not demonstrate
available disk space, reservation, admission, live transport, storage,
retention or independent physical operation.

Owner: use the same arguments as `demo-dhrp-repair-verify-authorization`
(including `--authorization <private-DHPA-file>`):

```text
dh-owner demo-dhrp-repair-challenge <verify-authorization-arguments>
```

This revalidates the draft, current pins, device revocation state and DHPA,
then prints the fixed-length DHPC challenge hex and its BLAKE3 hash.
Retain that exact hash independently. The challenge contains an opaque
commitment to the exact DHPA bytes, candidate Ed25519 public key, random
nonce, issuance time and deadline; it does not contain the tenant ID,
ciphertext, DEK, recovery phrase or a storage grant.

Candidate: independently confirm the challenge hash and the expected
protected laboratory PeerId, then explicitly run:

```text
rust demo-dhrp-repair-candidate-consent <existing-lab-instance> --expect-peer-id <trusted-peer> <challenge-hex> --expect-challenge <trusted-challenge-hash>
```

The existing laboratory identity loader is reused (DPAPI on Windows,
bound systemd credentials on Linux); no new identity or raw fallback is
created by this command. The laboratory lock is held during signing
(and its persistent marker may be provisioned). The output is a
domain-separated Ed25519 signature as hex. Do not share the owner's
private DHPA or draft merely to get this signature. This manual diagnostic
requires a trusted out-of-band exchange of the challenge and pins.

Owner: revalidate the same authorization and exact challenge and verify
the candidate's response:

```text
dh-owner demo-dhrp-repair-verify-candidate <verify-authorization-arguments> --challenge <challenge-hex> --expect-challenge <independent-hash> --candidate-signature <signature-hex>
```

The challenge is valid for at most 60 seconds and never beyond the DHPA's
300-second deadline. Both parties require a trusted, sufficiently
synchronized local clock. If expired, obtain a new current challenge
(and a new authorization if required). A response to an old nonce cannot
answer a different challenge. Repeating verification of the same
unexpired proof is read-only and does not consume any permission.
There is no network listener, automatic negotiation, capacity reservation,
transfer, grant issuance, key release, membership transition or failover.
A future activation transaction must separately enforce one-time consumption
and current state. Do not use a consent signature as evidence that the node
is online at a particular network address. No new dependencies are added;
compilation and physical verification of this stage remain pending.

### Candidate capacity and private write probe (laboratory)

The owner challenge command also prints the verified DHDR ciphertext length.
The candidate may extend the consent command with:

```text
--probe-directory <existing-empty-private-directory> --record-length <required-ciphertext-bytes>
```

Choose a dedicated empty directory on the intended storage volume, not an
identity, journal or workload directory. The node checks its existing
protected identity and challenge pin before probing. The directory must pass
the normal platform private-path checks. Free bytes available to the caller
are queried on that filesystem (Linux fstatvfs, Windows GetDiskFreeSpaceExW).
The probe requires at least twice the requested length initially; it writes
random bytes of the exact requested length using the existing exclusive
synced publisher, reads them back, checks remaining space and removes only
its newly published file. Length is bounded by the existing DHDR v1 limit
(approximately 16 MiB). No tenant data, key or grant is used. Do not run
concurrent writers in the probe directory. If interrupted or cleanup fails,
inspect any leftover probe or pending files manually; no automatic deletion
of existing files is performed.

On success the candidate prints the usual consent signature and a separate
DHCP capacity proof. Append the following to the owner's candidate
verification command:

```text
--capacity-proof <candidate-capacity-proof-hex>
```

The owner rechecks current DHPA, challenge and consent as before, and verifies
the signed claim against the exact ciphertext length from the verified
historical transfer evidence, challenge hash, observation time and candidate
identity. A supplied invalid proof fails closed. Omitting it verifies consent
only. Old consent formats remain unchanged.

This is a signed local observation, not remote proof of honest hardware or
storage behavior, and not a persistent reservation. Space can be consumed
after the probe; the actual transfer must recheck capacity. No persistent
allocation or automatic expiry cleanup, transfer, admission, activation,
key release or durability guarantee is implemented here. Future reservation
must be bound to the transfer's authorization, atomically accounted for and
safely released or reconciled after expiry and restart. Windows/Linux
compilation and physical validation of this stage remain pending.

### Persistent candidate reservation (laboratory)

The candidate can explicitly reserve one bounded DHDR-sized allocation for
a current owner-pinned challenge. The laboratory instance must already
have a protected identity. The reservation directory is fixed at
`node-<instance>/repair-reservation` under the normal node state root;
no arbitrary path or identity generation is accepted. Initialize it once:

```text
rust demo-dhrp-repair-reservation init <existing-lab-instance> --expect-peer-id <trusted-peer>
```

With a fresh challenge and independently checked pin and ciphertext length:

```text
rust demo-dhrp-repair-reservation reserve <existing-lab-instance> --expect-peer-id <trusted-peer> <challenge-hex> --expect-challenge <trusted-challenge-hash> --record-length <required-ciphertext-bytes>
```

One slot per instance, on the node state volume, is supported. Cooperating
processes take the existing laboratory identity lock and a persistent
reservation-directory OS lock. Free-space checks allow for the record,
metadata and an extra 1 MiB headroom. The allocation writes bounded random
padding (the exact ciphertext length, at most approximately 16 MiB), not
a sparse length-only file, together with the challenge and signed DHPS
proof. It is published exclusively using the existing synced private-file
helper and reread and authenticated. A retry of the identical current
challenge and length returns the existing proof, without allocating again;
other challenges or sizes are refused while the slot is live.

The owner appends `--reservation-proof <candidate-reservation-proof-hex>`
to `demo-dhrp-repair-verify-candidate` and supplies the consent signature
printed by the candidate. A capacity proof is optional and may also be
verified. All supplied proofs must verify before success is reported.
DHPS binds the exact challenge hash, candidate signature, length,
observation time and padding hash. The current DHPA and challenge still
need to pass the owner's independent checks. The reservation has no
separate longer lifetime: its deadline is the challenge deadline.

After restart or expiry, reopen and reconcile using:

```text
rust demo-dhrp-repair-reservation sweep <existing-lab-instance> --expect-peer-id <trusted-peer>
```

The reserve command also reconciles an expired slot before a new allocation.
Only a correctly signed, canonical placeholder with matching complete
padding hash and expired deadline is removed. Unknown, corrupt or foreign
entries and leftovers from interrupted publication fail closed and need
manual inspection; do not delete them automatically. Live reservations
are retained. The lock marker is never unlinked. A trusted local clock,
cooperating processes and uncompromised private storage are assumed.
There is no background sweeper yet; an expired allocation can remain
on disk until the next reserve or sweep command.

This is a local written placeholder, not a guarantee of physical allocation
on every compressed, deduplicating, thin-provisioned or remote filesystem.
The remote owner only verifies the node's signed claim, not the actual
allocation. The candidate must explicitly approve local commands and the
trusted challenge pin. One slot per instance is not a global machine
quota or network abuse policy. The placeholder cannot be treated as a replica or storage receipt. The
separate manual staging diagnostic below can publish a distinct checked
ciphertext bundle and then release the matching placeholder. The future transfer path must
consume/reconcile the reservation atomically, enforce volume and quota
policy, recheck authorization, and prevent overwriting or deleting actual
ciphertext. Windows/Linux compilation and real multi-node tests are pending.

### Manual repair ciphertext staging and receipt recovery (laboratory)

The owner may prepare a DHPT handoff ticket only after revalidating the
current signed DHPA, independent draft and membership pins, device state,
candidate challenge, consent and reservation proof. Use the same arguments
as `demo-dhrp-repair-verify-candidate`, with exactly the reservation proof
(and without the optional capacity proof):

```text
dh-owner demo-dhrp-repair-transfer-ticket <verify-authorization-arguments> --challenge <challenge-hex> --expect-challenge <independent-hash> --candidate-signature <signature-hex> --reservation-proof <DHPS-proof-hex>
```

Retain the resulting DHPT BLAKE3 independently and communicate it through
a trusted out-of-band channel. The ticket contains the exact challenge,
reservation proof, ciphertext hash and length. It is not independently
owner-signed or a bearer grant: the candidate must establish trust in the
exact ticket pin through the owner/operator. Do not send the private DHPA,
descriptor, device journal, recovery phrase, DEK or plaintext to the
candidate. The owner uses the original verified ciphertext or the exact
ciphertext previously retrieved through authenticated DHRF. Deliver the
DHDR via a separate trusted channel into a private file on the candidate.

Before the challenge expires, on the nominated protected laboratory node:

```text
rust demo-dhrp-repair-stage import <existing-lab-instance> --expect-peer-id <trusted-peer> --expect-ticket <independent-DHPT-hash> --ticket <DHPT-hex> --ciphertext <private-DHDR-file>
```

The existing identity and reservation locks serialize local operations.
The exact signed and live reservation must be present. The candidate
checks the ciphertext length, BLAKE3 and Standard DHDR framing. It publishes
a new private immutable `staged.dhpt` bundle in the reservation directory,
containing the ticket, separate node-signed DHPR receipt and ciphertext.
The bundle is reopened and checked before removing the authenticated
matching placeholder. The source and caller's input are not deleted.
To keep the placeholder intact until publication succeeds, this method
requires extra free space for the staged record, metadata and 1 MiB
headroom; it is not an in-place conversion or a guarantee of zero extra
allocation. No existing stage is overwritten. A retry of the identical
live ticket returns the same saved receipt.

If publication succeeded but its response or reservation cleanup failed,
recover the historical receipt (even after expiry) with:

```text
rust demo-dhrp-repair-stage recover <existing-lab-instance> --expect-peer-id <trusted-peer> --expect-ticket <independent-DHPT-hash>
```

Recovery authenticates the complete saved bundle and retained independent
ticket pin before cleaning up a matching placeholder, if present. Unknown,
corrupt, mismatched and partial pending files are preserved for inspection.
The old reservation sweep/reserve commands refuse directories containing
a staged bundle; they do not delete stored ciphertext or start a new
reservation. A new stage in that directory is not supported until a future
explicit transition/retirement design. A crash before successful atomic
publication may leave pending files; no automatic adoption or deletion
of those files is attempted.

Owner: before expiry, recheck current authorization and all original
ticket inputs using the transfer-ticket arguments above:

```text
dh-owner demo-dhrp-repair-verify-staging <transfer-ticket-arguments> --expect-ticket <independent-DHPT-hash> --staging-receipt <DHPR-hex>
```

The DHPR signature is domain-separated and binds the exact ticket and
observation time; the candidate only reports it after checked publication
and reread. The recorded time is not a trusted external commit timestamp.
Expired historical recovery is not a renewed authorization. This is a
signed statement of staging, not proof of durable retention, current
availability or honest remote storage. It is not DHRC, DHGT, DHMT or
DHRM and cannot activate membership or authorize execution. Direct
authenticated source-to-candidate network transfer, independently
verifiable network authorization, fresh post-storage proof, distributed
fencing, restart integration and activation remain separate work.
Windows/Linux compilation and physical verification of this stage remain
pending.

### Direct repair network handoff (one-shot LAN laboratory)

The owner runs the same `demo-dhrp-repair-transfer-ticket` command as above.
In addition to DHPT and its independent pin, the command prints the retained
source PeerId, original source multi-ticket hash and a domain-separated
network handoff BLAKE3 pin. This commits to the exact DHPT (including the
candidate, reservation and ciphertext), original source ticket and retained
source identity. Both operators must obtain and compare these values from
the trusted owner out of band. The hash is not an owner signature or a
self-authenticating network grant. Do not accept a pin from a remote session.

Use existing protected laboratory identities only. On the candidate:

```text
rust demo-dhrp-repair-network receive <candidate-instance> --expect-peer-id <candidate-peer> --source-peer <source-peer> --source-ticket-hash <original-source-ticket-hash> --ticket <DHPT-hex> --expect-ticket <independent-DHPT-hash> --expect-network <independent-network-hash> --port <port> [--lan-ip <candidate-private-ip> --source-ip <source-private-ip>]
```

On the retained source:

```text
rust demo-dhrp-repair-network send <source-instance> --expect-peer-id <source-peer> --source-peer <source-peer> --source-ticket-hash <original-source-ticket-hash> --ticket <DHPT-hex> --expect-ticket <independent-DHPT-hash> --expect-network <independent-network-hash> --port <port> --journal <private-original-source-journal> [--candidate-ip <candidate-private-ip>]
```

The source prompts for its original multi-replica ticket and independent
ticket hash, checks them against the handoff, replays the locked journal
at the exact original committed head and reads the matching ciphertext.
No export or journal modification is performed. The source checks the
candidate's Noise PeerId before sending data. The candidate accepts one
connection from the approved source IP and Noise PeerId, checks the exact
network pin and live reserved slot before READY, accepts only the bounded
DHDR length, explicit END and EOF, and rechecks the approved data and live
reservation before publication. The existing immutable staging and signed
receipt recovery path is reused. The source verifies the DHPR response
and EOF. Replaying a successful live handoff returns the existing receipt,
not another allocation. If response delivery fails, recover the original
receipt with the local staging recovery command. A failed transfer before
publication must not release the reserved slot.

The default is loopback; opt-in LAN uses literal RFC1918 IPv4 addresses
and a single explicit nonzero port. No public listener or daemon RPC is
registered. Both commands require independent local approval, matching
clock and a live challenge; use the existing protected identity and
reservation locks. The source exchange has a 40-second outer timeout and
the receiver a 60-second outer timeout; challenge expiry may be earlier.
Blocking filesystem operations are not interrupted by those timeouts.
No resume of partial bytes is supported: retry the exact live handoff
or reconcile a committed stage, never automatically extend authorization.
The extra space requirement of staging still applies.

Owner verification uses `demo-dhrp-repair-verify-staging` unchanged.
DHPR proves only the candidate's signed statement about the staged DHPT,
not the transport path, live retention or a distributed commit. The
owner need not relay the ciphertext during this manual network exchange,
but ticket preparation still requires the verified ciphertext locally.
Remote independently signed authorization, revocation delivery during an
active exchange, fresh post-storage proof, activation and production
routing are not implemented. No new dependencies are added. Compilation,
loopback tests and physical LAN validation of this revision are pending.

### Fresh read-only staging attestation (laboratory)

The historical DHPT/DHPR pair and independently retained staging pin are
required. The expected candidate PeerId must also be independently trusted.
This new request has its own format (DHRY), random nonce, receipt hash,
DHPT hash, candidate key, issue time and 60-second deadline. It does not
extend or renew DHPA or grant storage/activation permissions.

```text
dh-owner demo-dhrp-repair-fresh-challenge --ticket <DHPT-hex> --expect-ticket <independent-DHPT-hash> --receipt <DHPR-hex> --expect-peer-id <candidate-peer>
rust demo-dhrp-repair-fresh-read <existing-lab-instance> --expect-peer-id <candidate-peer> --expect-ticket <independent-DHPT-hash> --challenge <DHRY-hex> --expect-challenge <independent-DHRY-hash>
dh-owner demo-dhrp-repair-fresh-verify --ticket <DHPT-hex> --expect-ticket <independent-DHPT-hash> --receipt <DHPR-hex> --expect-peer-id <candidate-peer> --challenge <DHRY-hex> --expect-challenge <independent-DHRY-hash> --response <DHRZ-hex>
```

The node takes its existing protected identity and reservation locks, accepts
only a reconciled canonical stage, verifies the complete saved ticket, receipt
and exact ciphertext again, and signs a fresh domain-separated DHRZ response
binding the request hash and observation time. No stage or placeholder is
created, removed or modified. A wrong pin, different candidate or receipt,
expired challenge, corrupted stage or unknown entry fails closed. The owner
checks the historical pair at its original observation time and validates the
new nonce, context, deadline and signature at the current time. A response to
one request cannot answer another. Identical live verification is read-only,
not single-use consumption. Independently trusted request and stage pins,
trusted clocks, uncompromised local custody and cooperating processes are
assumed. This is a node-signed local observation, not a proof of honest
storage, independent remote retrievability, admission, current distributed
membership, current owner authority, quorum, fencing or activation. The
separate activation transaction must revalidate current authorization and
consume an activation-specific intent. No old DHPA can be revived here.

### Owner-local prepare-transition intent (laboratory)

`demo-dhrp-repair-prepare-transition` and
`demo-dhrp-repair-verify-transition-intent` take the same review, draft and
current device-state arguments as `demo-dhrp-repair-authorize`, through
`--expect-device`. Then supply these fields in order:

```text
--preparation <private-DHPA> --expect-preparation <independent-DHPA-hash>
--ticket <DHPT-hex> --expect-ticket <independent-DHPT-hash>
--receipt <DHPR-hex> --candidate-signature <original-DHPC-signature-hex>
--challenge <DHRY-hex> --expect-challenge <independent-DHRY-hash>
--response <DHRZ-hex>
```

Finish the prepare command with `--device-file <existing-device-custody>`;
finish verification with `--intent <private-DHPI> --expect-intent <independent-DHPI-hash>`.
Preparation requires a trusted interactive owner terminal and recovery
credentials. Have all inputs ready before starting the fresh 60-second
challenge. This is a new domain-separated DHPI v1 authorization signed by
both the enrolled device and current predecessor replication authority.
The canonical draft binds the exact proposed member list, roles and epochs.
The historical DHPA is verified at the DHPR observation time, with original
consent, exact candidate, record hash/length and reservation checked. Its
expiry is never extended. For this conservative initial implementation the
historical and current DHRV epoch, head and device must match exactly;
changed revocation or checkpoint state fails closed. All trusted pins must
come from independently retained owner evidence, not reconstructed trust
from received bytes. Fresh DHRY/DHRZ is checked at the current time. DHPI
binds the entire evidence chain, draft, tenant, predecessor, next epoch,
current DHRV state, enrollment, random operation ID and deadline. It expires
at the original DHRY deadline (never a new window). Signatures and evidence
are rechecked before exclusive private publication in `device-state/issued`
and readback; expiry during publication can leave retained but unusable
evidence. Verification is read-only and repeatable while live. There is no
single-use consumption, DHMT emission, membership append, grant, admission,
TEE proof, consensus, fencing, activation or execution. A future transition
transaction must recheck current authority and atomically consume its own
operation; a DHPI alone does not permit that transition. Use quiescent owner
membership/key journals, trusted clocks and uncompromised local custody.
No automatic recovery from changed DHRV history is implemented.

### Experimental owner data staging

`stage-rotation-data` uses the arguments of `verify-prepared-rotation`, followed in order by `--data-kind <payload|state> --sequence <u64> --record-id <64 hex> --expect-source-hash <64 hex> --expect-prepared-hash <64 hex> --source <private-record> --output <new-private-record>`. The exact source and prepared package hashes must be independently trusted. Only DHDR v1 records are accepted; the legacy SealedWorkload format is not supported or converted. The local payload commands above can create DHDR payload records; there is still no deployment/import CLI. This stage re-encrypts one bounded record (maximum 16 MiB plaintext) in the owner process, validates the result, exclusively publishes a new ciphertext file and prints its hash. The current key, registry, source ciphertext and replica state are never modified. No activation, deployment, full dataset migration, or automatic freshness is implemented. Plaintext exists in owner process memory during staging; no claim of complete memory isolation is made.


### Experimental rotation inventory

`sign-rotation-inventory` and `verify-rotation-inventory` take the arguments of `verify-prepared-rotation`, then `--expect-prepared-hash <64 hex> --expect-inventory-hash <64 hex> --inventory <private-json> --source-dir <private-dir> --staged-dir <private-dir> --report <private-report>`. Supply an independently trusted, frozen source inventory (BLAKE3 of its exact JSON bytes), with shape `{"version":1,"records":[{"record_id":"<64 hex>","kind":"payload","sequence":0,"source_hash":"<64 hex>"}]}`. Each directory must contain the corresponding lowercase record-ID `.dhdr` files. The owner checks all listed sources against their hashes, authenticates both records with their appropriate DEKs, checks plaintext equality, and signs a canonical sorted report containing both ciphertext hashes and the exact rotation context. Verification rebuilds the report from files and verifies the signature. Empty inventories, duplicates, unknown fields, missing or mismatched records fail closed. Max 1024 records and 256 KiB source JSON; one record pair is handled at a time. Extra directory files are not included or activated. This proves completeness only relative to the independently trusted list, not the live application or database. No automatic snapshot acquisition, replica acknowledgement, activation or freshness authority is implemented.


### Node identity storage hardening

The node now uses the same checked private-file operations as the owner vault for `node-<instance>/identity.ed25519`: protected directory creation, verified owner/permissions and no-follow reads, exact 32-byte bounded reads, exclusive temporary creation, file sync and no-clobber publication. The 32-byte Ed25519 seed format and PeerId derivation are unchanged. Existing protected identities are reused; a corrupt or permissive key or directory stops startup rather than generating a replacement or silently repairing ACLs. Legacy `node_<port>.key` migration still preserves the original, but the source must now be in a verified private directory with private permissions. Existing Windows installations with inherited ACLs and legacy sources in ordinary directories may need an explicit permission migration before they can start; back up the original key securely, preserve its bytes, and never delete it to bypass the check. No automatic ACL migration is implemented; the explicit offline maintenance command below can tighten compatible existing node identity permissions. An unsuccessful competing first start can retry; it cannot overwrite another identity. Pending `.owner-*.pending.dhwe` files in a **node identity directory contain raw secret key material**, not encrypted owner envelopes, and must be treated as private; they are not automatically promoted. Windows power-loss durability and hostile same-account/privileged processes remain outside the verified boundary. Do not commit the identity or pending files. The raw-file mechanism described here remains the Linux path and the Windows legacy permission-repair/import path. Current Windows startup uses the DPAPI record described below instead.


### Private filesystem test fixtures

Windows owner-vault and node-identity unit tests create separate private fixture directories with the production directory initializer. The fixture helper tries `LOCALAPPDATA`, `USERPROFILE`, then the operating-system temporary directory; each candidate must pass the full production ancestor and DACL checks. If no candidate is acceptable, tests fail with diagnostic errors rather than relaxing the policy. To select a specific already existing trusted local base, set `DH_TEST_PRIVATE_ROOT` for the test process (Windows only); an invalid override fails without fallback. The helper does not change `TEMP`/`TMP`, modify an existing base ACL, or require elevated privileges. Successfully created fixtures are removed on normal scope exit; abrupt process termination may leave private test directories. Other tests that use ordinary temporary files for non-secret fixtures continue to use their existing paths. Linux fixture behavior is unchanged.


### Offline node identity permission migration (Linux and Windows)

Stop the node and other processes using its state directory. Keep a secure backup of the existing identity and obtain its expected PeerId independently from an earlier trusted record. Run `cargo run --bin rust -- protect-node-identity <instance-id> --expect-peer-id <trusted-peer-id>` (instance ID is the usual listening port). This targets only the existing `node-<instance>/identity.ed25519` in the normal platform state directory. It does not create, copy, replace or regenerate key bytes or start the network. The maintenance path checks ancestors, current-user ownership, regular non-link/reparse file, single hard link and absence of untrusted mutation grants; it rejects a mismatched PeerId before changing permissions. It then restricts the key and dedicated node state directory on opened handles and rechecks the PeerId through the normal private reader. The two ACL/mode updates are not a transaction: a failure can leave partially tightened permissions and the same command can be retried after inspection. Windows directory ACL changes may affect inherited permissions of child entries. Never run this concurrently with the node. It cannot revoke access through already-open handles or undo past disclosure; a potentially stolen key needs separate incident response. Unsafe writable ancestors, unsupported ACLs, absent/corrupt keys and legacy working-directory key imports are not repaired by this command. Windows power-loss durability is unverified. No privileged override or permission-check bypass exists.


### Windows node identity DPAPI storage

New Windows node identities are stored in `node-<instance>/identity.ed25519.dpapi`, a bounded DHNI v1 record (magic/version, big-endian blob length, user-scoped DPAPI blob). DPAPI receives a seed and corresponding public key, and additional context containing the node instance ID and versioned purpose label. The context is not a password. No machine-wide flag or interactive prompt is used. The output is reopened and checked before startup, with the existing verified private DACL and atomic no-clobber publication; transient DPAPI output buffers are wiped before LocalFree. The Ed25519 seed and PeerId derivation do not change. On Windows, an existing raw identity with no protected record stops startup instead of silently importing or generating a different key. With the node stopped, and an independently trusted old PeerId, use `cargo run --bin rust -- migrate-node-identity-dpapi <instance-id> --expect-peer-id <trusted-peer-id>`. It prefers the existing raw state identity, otherwise the working-directory `node_<instance>.key`; both must pass the strict private reader. For an existing state identity with permissive ACLs, first use the offline permissions command above. Legacy files in ordinary directories need secure manual staging. Migration verifies the pin before creating a record, preserves the original, and refuses to replace an existing protected record. An already protected record is verified against the pin. After confirming the original PeerId and a secure recovery plan, move any raw originals to an appropriately encrypted offline backup; leaving them accessible undermines disk protection. Do not start an older binary with the same state directory. A corrupt or inaccessible DPAPI record fails closed, without raw fallback. Loss of all identity files is not detectable by this mechanism; keep independent PeerId and recovery records. DPAPI normally depends on the same Windows account and machine/profile, with platform recovery/roaming exceptions. It does not protect against a hostile process running as the same user, privileged compromise, prior disclosure or rollback of all state. Portable backups, Linux OS key storage, owner custody and DPAPI execution on Windows remain separate validation/work items. No new Cargo dependencies are introduced.


### Linux service-managed node identity (experimental)

Linux headless deployments may supply a 32-byte Ed25519 seed using systemd LoadCredentialEncrypted=decentralhost-node-9001:/path/to/encrypted.cred in a unit running as the node account; change the instance name with the port. Provision the encrypted credential using the administrator's trusted systemd-creds workflow, explicitly selecting a supported host/TPM protection mode (never null-key or plaintext LoadCredential for production). The service manager decrypts the credential and provides CREDENTIALS_DIRECTORY; DH does not itself encrypt or verify the origin of that environment. System and user service managers have distinct encryption modes and version requirements. Use the same state root and service account for offline enrollment and startup. With the normal node stopped, run rust bind-node-identity-systemd 9001 --expect-peer-id <trusted-peer-id> in a maintenance unit with the same credential and state configuration. For existing identities obtain the pin independently and protect the old file first. New installations require external provisioning of a seed and an independently trusted PeerId; a self-contained enrollment utility is not yet provided. The command checks any existing raw source and refuses conflicts, atomically saves a private canonical identity.systemd-peer pin, and leaves original files intact. After binding, run the usual node command in the service with Environment=DH_NODE_IDENTITY_BACKEND=systemd-credential; the local pin enforces that backend even if the environment is later absent. Missing, writable, linked, malformed or wrong-PeerId credentials fail closed. No raw fallback after binding. Unbound ordinary Linux starts without either environment variable retain the legacy mode-0600 path with a warning; this is compatibility, not OS encryption. Keep the backend configured independently: removing the pin and service configuration together defeats downgrade detection. Systemd encryption strength, real mount permissions, service integration, Secret Service desktop support, provisioning UX and portable backups remain open. No secrets are put in command-line arguments or environment variables by this implementation. Unit tests use synthetic files and do not prove systemd encrypted storage or TPM protection. Do not retain unencrypted originals after secure recovery/backup has been established.


### Offline preparation of encrypted Linux node credentials

Stop the node and other processes using the instance state before preparation and binding. The CLI prepare-node-identity-systemd <instance-id> --scope <system|user> --with-key <host|host+tpm2> (--new | --expect-peer-id <trusted-peer-id>) prepares identity.systemd.cred in the normal private node state directory. Use --new only for an unused instance; migration reads the existing private raw identity and independently verifies its expected PeerId (including any legacy source). The CLI uses the trusted distro binary /usr/bin/systemd-creds, with explicit credential name, scope and encryption mode; null, auto, and implicit downgrade modes are not accepted. The key is passed in anonymous pipes, never a command-line argument, environment variable or plaintext output file. Decryption with the same credential name must reproduce the exact seed before publishing the bounded encrypted record with the existing exclusive, synced private publication. A pre-existing prepared or bound identity is not overwritten. A prepared record without a pin also stops ordinary node startup, even without service environment variables. Save the reported PeerId independently, configure the service manager's LoadCredentialEncrypted with the prepared file and same credential name, then run bind-node-identity-systemd with that trusted PeerId; preparation itself does not bind or start the service. Original raw files remain until explicitly retired after secure recovery planning. If preparation fails after creating the state directory, inspect it rather than deleting existing state. If publication succeeded but the PeerId was not recorded, recovery from the staged credential requires a separately trusted administrative procedure; no automatic adoption is implemented.

System scope requires the privileges needed by systemd-creds; the node account's private state policy is not bypassed by running as root. User scope requires systemd 256 or later and may need distribution-specific IPC/polkit support; the subprocess environment is deliberately minimal. The host mode uses a secret on the host filesystem and does not by itself protect against theft of the entire unencrypted disk including that secret. The host+tpm2 mode requires the configured TPM and may be affected by platform changes; no fallback is attempted. The subprocess output is bounded and diagnostics suppressed, but a stalled system utility has no application timeout yet. No installer/unit activation, desktop Secret Service, portable backup, or real systemd/TPM test has been completed. Synthetic unit tests verify preparation and no-clobber behavior, not the cryptographic implementation of systemd-creds. Ordinary unbound Linux starts with neither a prepared record nor a binding nor the configured credential environment still use the explicitly warned legacy backend.


### Portable encrypted node identity backup (DHNB v1)

This is a node identity backup only; it is not the tenant mnemonic, a workload backup, or a reputation/ledger backup. Stop the node and other state-using processes on the source and destination; never run two copies of the same network identity concurrently. Obtain the expected PeerId from an independent trusted record and keep it separately. The backup works across Windows/Linux and machine changes; export requires an existing accessible DPAPI identity on Windows or an existing bound systemd credential (or explicitly legacy private state identity) on Linux. It never creates a key merely to export it. A Linux prepared-but-unbound credential must be bound before export. Existing Windows raw keys must first be migrated to DPAPI.

Use a trusted local interactive terminal without recording, transcript, screen sharing, or redirected streams. Prepare a private backup directory using the existing dh-owner init-vault-directory command. The new rust CLI commands are:

- export-node-identity <instance-id> <backup.dhnb> --expect-peer-id <trusted-peer-id>
- verify-node-identity-backup <backup.dhnb> --expect-peer-id <trusted-peer-id>
- restore-node-identity-backup <instance-id> <backup.dhnb> --expect-peer-id <trusted-peer-id> (on Linux also append --scope <system|user> --with-key <host|host+tpm2>).

Export generates a fresh 256-bit random recovery code, displays its 64 hexadecimal characters once, and requires hidden re-entry before publishing anything. This is not a human-chosen password; do not substitute a password or a tenant mnemonic. Store the code offline separately from the encrypted backup. Keep the independent PeerId too. Backup and code together allow anyone to impersonate the node. Losing the code makes this backup unrecoverable. A copied backup must be placed in a private directory with the destination OS's checked private permissions before verification/restoration. No recovery code is accepted in argv or environment. Local terminal history, privileged processes, same-account compromise, memory dumps and complete state rollback are outside this protection boundary.

The 78-byte DHNB v1 record consists of ASCII DHNB, big-endian u16 version 1, 24 random nonce bytes, 32 encrypted Ed25519 seed bytes and a 16-byte Poly1305 tag. The key is BLAKE3 derive_key with context DecentralHost Node Identity Portable Backup v1 and the 32 random code bytes as input. XChaCha20-Poly1305 authenticates the 30-byte header as associated data. A strict fixed-length parser rejects other versions and trailing bytes; successful decryption is insufficient without matching the trusted PeerId. Plaintext work buffers and the recovery code are held in zeroizing wrappers. Export uses exclusive synced private publication and reopens the exact saved record for authentication. Verify does not install a key.

First restore requires an unused destination instance directory and no legacy key; subsequent retries must match the durable restore intent described below. It checks the backup and PeerId before creating state, then wraps the recovered seed in destination-account DPAPI on Windows or prepares an encrypted systemd credential under the explicitly selected Linux scope and key mode; no raw seed file is written. On Linux configure LoadCredentialEncrypted and run the existing bind command with the trusted PeerId before startup. The old instance number need not be reused. Restore never overwrites an existing directory or backup. After authentication, a durable restore intent is published before directory creation. Startup with that intent only loads a matching protected identity; it cannot regenerate a missing key. Directory creation and protected-file publication are still separate operations, but the same authenticated restore can be retried. Successful recovery does not itself transfer reputation, host offers, replica metadata, workload data or revoke a compromised old identity. No external dependencies added. Real cross-machine and cross-OS restore, Linux systemd/TPM, and GUI backup ceremonies remain to be tested/integrated.


### Durable node identity restore intent (DHNR v1)

Before creating the destination directory, the offline restore publishes restore-node-<instance>.dhnr under the existing normal node state root. This root must satisfy the strict private directory policy; no automatic permissions repair is performed. The record contains only version, selected destination protection mode, BLAKE3 hash of the exact encrypted DHNB backup, instance name and canonical expected PeerId. It contains no seed or recovery code. A malformed record, cross-instance record, wrong OS, missing protected key or mismatched PeerId blocks startup instead of selecting legacy storage or generating an identity. The intent remains permanently after success, so loss of the node directory alone also blocks rekeying. Keep it with local state. With all competing node/maintenance processes stopped, repeat the original restore command with the same backup bytes, recovery code, independent PeerId, and destination protection mode. A pre-existing journal is checked before resuming; an already-published DPAPI record is decrypted and checked, and an existing Linux credential is decrypted and checked against the recovered seed. No overwrite or raw fallback is permitted. Linux still requires successful systemd binding before startup; binding checks the restore pin. No automatic cleanup or abort/delete mechanism is provided. If restore predates this feature and left an empty directory with no intent, it is not automatically recognized. A restore interrupted before intent publication leaves no newly created node directory, though its parent state root or temporary file may remain. This is a local offline recovery mechanism, not distributed anti-rollback or a guarantee against simultaneous same-account processes, removal of both state and intent, or physical power loss on Windows. Do not start older binaries against restored state. Real crash and platform integration testing remain necessary.


### Windows tenant device custody (DHDC v1)

The separate dh-owner executable now enrolls an independent random Ed25519 device key under a verified DHTI v2 descriptor and stores the seed and existing root-signed DeviceAuthorization together in one user-scoped DPAPI record. It uses the same bounded DPAPI primitive as the node, but a distinct format and entropy context containing the owner fingerprint, root public key and device public key. DHNI node records retain their existing encoding and entropy context. No tenant root key, recovery phrase, BIP-39 passphrase, owner X25519 private key or workload DEK is stored by this feature. The device record is owner-only and must never be supplied to a host. DPAPI is not a hardware non-exportable key or protection against same-account or privileged processes.

Create a private vault directory with dh-owner init-vault-directory. Enroll using dh-owner enroll-device <descriptor> <new-private-device-file.dhdc> --expect-fingerprint <32 hex>. The descriptor fingerprint must be obtained independently. A trusted interactive terminal is required for the hidden recovery inputs. Root authorization is generated only after verifying recovery, and a complete DPAPI record is atomically published without replacing any existing destination. Save the reported device public key independently. Use dh-owner verify-device <descriptor> <private-device-file.dhdc> --expect-fingerprint <32 hex> --expect-device-key <64 hex> to verify the local stored key and enrollment without entering recovery words. This check is not a current revocation or workload permission check. The DHDC v1 record contains magic/version, 16-byte descriptor fingerprint, 32-byte device public key, big-endian u32 ciphertext length, and the DPAPI blob; encrypted plaintext contains the 32-byte device seed and the existing JSON DeviceAuthorization. Parser is bounded; the root signature and recovered public key are checked before success. The complete record is private, including its public metadata. Lost device custody requires new enrollment using the recovery materials; revocation freshness, device replacement policy, network authorization, Linux Secret Service and GUI integration are not implemented here. Linux uses the distinct Secret Service backend described below; neither backend falls back to plaintext. No new dependencies are introduced. Windows compilation and tests for this change are pending.


### Linux tenant device custody (DHDS v1, experimental)

The same dh-owner enroll-device and verify-device commands now select a Linux Secret Service backend. Install the distribution's libsecret tool package providing /usr/bin/secret-tool and use a trusted logged-in desktop session with a persistent, unlocked default Secret Service collection (for example GNOME Keyring or a compatible provider). The application does not configure or attest that collection's encryption, persistence, unlock policy or D-Bus service identity. Do not select an ephemeral or unencrypted collection for production. A provider may display an unlock prompt. Headless owner sessions without a working keyring fail closed; this is separate from systemd credentials used by landlord nodes.

The Linux file uses DHDS v1 magic, the same owner fingerprint and device-public-key fields and bounded length as DHDC, but the blob comprises a 32-byte random opaque keyring slot, a 24-byte random nonce, XChaCha20-Poly1305 ciphertext and 16-byte tag. A separate fresh random 256-bit wrapping key is stored under the slot in Secret Service. The key is passed as hex through anonymous pipes (not argv or environment) and lookup output is bounded and zeroized. The authenticated context includes the owner fingerprint, root public key, device public key and slot with distinct domain labels. Readback of the wrapping key, AEAD authentication and root enrollment verification must succeed before the new file is exclusively published; the published file is reopened and checked. Windows DHDC remains unchanged and is not accepted by Linux. No root key, phrase, passphrase or workload DEK is stored. The record is not a network credential or a revocation check.

Keep the local file private; its slot is not a secret. The keyring and local file are separate stores, not a single transaction. Failure or competing enrollment may leave an orphan wrapping key; random 256-bit slots avoid practical accidental replacement, but secret-tool store itself supports replacement by attributes. No automatic deletion or cleanup is performed. Retain the record and keyring together, or enroll a new device using recovery materials. The trusted local user session, same-account processes, provider behavior and OS compromise are outside the protection boundary. A locked/unavailable keyring never causes plaintext fallback. The subprocess has no timeout yet. Real keyring integration, restart persistence, device revocation, and GUI handling remain unverified. Synthetic tests exercise cryptographic context, tampering and error propagation without requiring a live keyring. No Cargo dependencies added.


### Local key freshness journal

The owner-local journal uses existing DHKR records in a separate directory and requires the independently pinned exact current epoch/hash. The complete scoped chain is checked from epoch 1, rejecting gaps, forks, malformed entries and a supplied pin older than the journal head. Enumeration is bounded to 65,536 directory entries and 4,096 checkpoints per workload; reaching the limit fails closed. The journal currently enrolls epoch 1 only: tests simulate later committed records, but no production command can append a successor or activate rotation. Preparation and signed inventory remain insufficient to prove distributed commitment. Use offline single-owner maintenance without concurrent mutation of the registry/journal; same-account manipulation and full rollback are outside this local mechanism. Production advancement, fencing and an independent distributed freshness authority remain to be implemented. No new dependencies.


### Owner-local rotation selection (DHRD v1)

After preparing a DHRT package, staging every record and signing the DHRI inventory, run `dh-owner select-key-rotation` with all `verify-rotation-inventory` arguments (including `--registry`, `--freshness`, independent current checkpoint, package and source inventory pins) followed by `--expect-report-hash <64 hex>`. Freeze source and staged data and stop competing maintenance processes. The command recomputes the signed report from the actual source and staged ciphertext, verifies both envelope signatures and HPKE contexts, compares plaintexts, checks the independently trusted exact report hash, and rechecks the current local freshness head. The existing scoped old and new workload authorities sign a distinct decision transcript (DecentralHost/OwnerRotation/decision/v1, NUL, workload ID, big-endian epoch, body). DHRD v1 contains magic/version, 32-byte current checkpoint hash, 122-byte exact successor checkpoint, 32-byte package hash, 32-byte source inventory hash, 32-byte signed report hash, then the two 64-byte signatures. Exclusive publication at the canonical owner/workload/old-epoch .dhrd name in the registry selects one package. Exact retry is allowed; conflicting selections cannot replace it. `verify-rotation-decision` accepts the same arguments and checks the existing record without writing it. Both commands require recovery material to derive the scoped signers. No successor DHKR is registered or made current, no new DEK released, no old authorization revoked, no source data erased. A selected rotation is not a replica acknowledgement, distributed consensus or writer fencing certificate. Separate registry copies, deletion or rollback of the decision file and same-account manipulation are outside the local guarantee. A future distributed commit must verify the selected decision and authenticated replica/fencing evidence before advancing either journal. No new dependencies. Tests exercise decision signature tampering, conflict and exact retry; compilation and execution pending.


### Offline replica ciphertext readiness (DHRQ / DHRA v1)

After selecting a rotation with select-key-rotation, the owner can run request-replica-readiness with all verify-rotation-decision arguments followed by --replica-key <64 hex Ed25519 public key> --membership <private-roster.json> --expect-membership-hash <64 hex> --writer-epoch <u64> --request <new-private-file.dhrq>. This rechecks the selected DHRD decision, freshness, signed inventory and actual staged records. Obtain the intended node key, writer epoch and membership commitment independently from the trusted membership state. The command now verifies the independently pinned roster and member key at the supplied writer epoch; it does not yet authenticate a distributed membership authority or compute the roster from live replica state. The owner must use the node identity public key associated with the intended admitted member, not an arbitrary untrusted key. The node command node-readiness-public-key <instance> displays the existing node PeerId and Ed25519 public key without generating a new identity. No tenant root public key, tenant ID, descriptor, recovery secret or DEK is included in the request.

DHRQ v1 is a bounded binary record: magic/version, 32-byte workload ID, big-endian next key epoch u32, writer epoch u64, 32-byte decision hash, 32-byte membership commitment, 32-byte intended node public key, 32-byte random challenge, count u32, and sorted unique pairs of record ID and staged ciphertext hash (64 bytes per entry, 1..1024 entries). Transfer the request and its independently authenticated BLAKE3 hash to the intended node by a trusted mechanism. The request itself is not a signed network authorization. Copy only the staged encrypted records into a checked private directory, named by lowercase record-ID hex plus .dhdr. The node must be stopped or its source directory frozen, with no concurrent writer.

Run rust attest-replica-readiness <instance> <request.dhrq> <private-staged-dir> <new-receipt.dhra> --expect-request-hash <64 hex>. The command loads the existing protected node identity without generation or legacy import; a mismatched public key, missing record, overlong record or ciphertext hash mismatch fails closed. It reads each bounded file with the private filesystem reader and hashes bytes without decrypting them. DHRA v1 contains magic/version, exact DHRQ hash, node Ed25519 public key and 64-byte signature over the distinct DecentralHost/ReplicaRotation/readiness/v1 NUL-prefixed transcript. The output is exclusively published and reopened for signature verification.

Run dh-owner verify-replica-readiness <request.dhrq> <receipt.dhra> --expect-request-hash <64 hex> with the original independently trusted request hash. A receipt from a different node, request, challenge, epoch or rotation is rejected when verified against that request. The owner must choose only its currently outstanding request and deduplicate by membership identity; verification against an old trusted request does not establish current freshness. The verifier does not yet consult the live membership store, track consumed challenges or aggregate quorum. Receipts are transferable signed statements of observed ciphertext readiness, not proof of durable storage, current availability, trusted execution, or agreement; a malicious node may lie. No RPC, writer fence, distributed consensus, payment, activation, epoch advancement or key release is enabled by these commands. No new dependencies. Tests exercise signature binding, tampered/missing ciphertext, wrong node, duplicate entries and request hash pins; real multi-node integration is pending.


### Local readiness threshold aggregation (DHRG v1)

To check the current receipt set without creating or reading a DHRG file, use `dh-owner replica-readiness-status`. Supply the same positional arguments and options as `verify-rotation-decision`, then append these options in order

```text
--membership <private-roster.json> --expect-membership-hash <64 hex>
--outstanding <private-request-list.json> --expect-outstanding-hash <64 hex>
--receipt-dir <private-directory>
```

For machine-readable output, put `--json` immediately after `replica-readiness-status` and before the descriptor path. All remaining arguments and owner authentication requirements stay the same. Capture stdout separately from the interactive terminal. This option does not enable unattended access.

| Exit code | Example of the single JSON line on stdout |
| --- | --- |
| 0 | `{"version":1,"status":"ready","verified":4,"total":5,"required":4,"missing":0}` |
| 1 | `{"version":1,"status":"insufficient","verified":3,"total":5,"required":4,"missing":1}` |
| 2 | `{"version":1,"status":"error"}` |

`missing` is the number of additional verified receipts needed to reach the threshold. Only a fully checked input set produces counts. Invalid arguments, authorization failures and verification errors omit counts and diagnostics. Treat missing or malformed output, an unsupported version or a status inconsistent with the exit code as an error. Field order is insignificant. A ready result describes this rotation only and grants no activation rights.

Omit `--aggregate`. The command rejects an output path. It requires the same local owner authentication, independent pins, freshness journal, existing decision and staged data as verification. Keep the inputs stable while it runs. The command checks every issued request and every available receipt. It leaves the private files unchanged. An older aggregate may differ from the current receipt set and must be checked separately with `verify-readiness-aggregate`.

In text mode exit code 0 means the current set meets the threshold. For example, stdout includes

```text
Replica readiness: 4/5 verified, 4 required, 0 more needed. No aggregate checked or written. No consensus or activation.
```

A shortfall or a verification error returns a nonzero exit code. All three commands report the same shortfall after checking all pinned requests and all available receipts. For example, with three verified receipts from a five-member roster and a threshold of four, stderr includes

```text
Replica readiness: 3/5 verified, 4 required, 1 more needed.
```

The command exits with failure and leaves the aggregate untouched. Only one additional valid receipt is needed to reach this threshold. Invalid signatures or mismatched requests stop the check without a progress summary. On success the collection and aggregate verification commands report zero more needed after checking the aggregate against the verified receipts. These counts describe the selected rotation only. They do not measure live availability or authorize activation.

Use a private roster JSON with exactly the fields version (1), workload_id (64 hex), membership_epoch (positive u64), writer_epoch (positive u64), required (integer threshold), and members (array of distinct node Ed25519 public keys as 64 hex strings). The roster must come from an independently trusted membership source; this CLI does not establish admission, live membership, operator independence or consensus. The exact JSON bytes are pinned with BLAKE3. The provisional readiness threshold is explicit in the trusted roster, strictly greater than half and no greater than the member count (1..1024). For example five nodes can require four receipts; this is not a BFT voting or activation threshold. The membership epoch is bound by the exact roster hash. Requests now require --membership and reject keys outside the roster, wrong workload or writer epoch. No tenant root data is included.

Issue one DHRQ per member using request-replica-readiness and save its exact hash independently. Keep an outstanding JSON with version (1), membership_hash (64 hex), decision_hash (64 hex), and requests (array of objects each with replica_key and request_hash, both 64 hex). Every roster member must occur exactly once, with distinct request hashes. Pin the exact outstanding JSON bytes independently; this selects the currently outstanding challenge for each member. Do not construct it from received untrusted receipts or reuse a stale batch. Put all pinned request files in one private directory as lowercase node public-key hex plus .dhrq, and received receipts with matching .dhra names. Missing receipts are permitted but malformed or mismatched ones fail; missing requests fail. Unknown files are not counted.

Run dh-owner collect-replica-readiness with all verify-rotation-decision arguments plus --membership <private-roster.json> --expect-membership-hash <64 hex> --outstanding <private-request-list.json> --expect-outstanding-hash <64 hex> --receipt-dir <private-directory> --aggregate <new-private-file.dhrg>. The owner revalidates the selected decision, local freshness, pinned inventory, actual staged data, every issued request's exact context and record list, and every present receipt signature. Each trusted key counts once; receipts for a different request, rotation, workload, membership or writer epoch cannot count. Below threshold the command fails without creating an aggregate. Output is DHRG magic/version, roster hash, outstanding list hash, decision hash, required u32, count u32, and complete receipts in sorted node-key order. The exact record is published exclusively and read back; retries accept only identical bytes. Use verify-readiness-aggregate with identical arguments to recompute and verify the existing aggregate without writing. Freeze the receipt set and all input directories before either operation; additional receipts change the aggregate and require a different output file. Old batches cannot establish freshness merely by retaining their old pins; independent pin management is still required. Neither command changes the key epoch, fences a writer, activates a workload, releases a DEK, or proves durable data possession. No new dependencies. Tests cover missing receipts, reaching and exceeding the threshold, invalid signatures, aggregate creation and verification, duplicate keys, wrong membership and replay across members.


### Local fenced writer log (DHFW v1, experimental)

The legacy P2P DeploySealed and SyncEncryptedState write requests are now rejected for production workloads: their existing wire formats carry neither workload authority nor a fencing token, and a deployment could overwrite a slot. Explicit demo actions retain their separate demo namespace. Demo synchronization now rejects a failed storage write rather than returning a successful state receipt. Existing files are not removed or migrated. This intentionally disables legacy production deployment and replication writes until the authorized transaction path exists.

The new writer_fence module implements a local append-only ciphertext event store in a dedicated checked private directory. Genesis binds workload ID, independently trusted scoped authority public key, and initial writer public key, at writer epoch 1, data sequence 0, log position 0. Every DHFW record binds kind, workload, next log position, previous event hash, writer epoch, data sequence, writer public key, evidence commitment, payload length, ciphertext and Ed25519 signature. Integers are big endian. Signatures use the dedicated DecentralHost/FencedWriter/event/v1 NUL-terminated domain. A write requires the current writer signature, current epoch and exactly next data sequence. A fence requires the authority signature, exactly next writer epoch, unchanged data sequence, valid next writer key, no payload and nonzero external evidence commitment. A fence may keep the same writer identity when changing epochs. Both event types use the same next canonical filename and exclusive durable publication; a competing write and fence cannot both win the same position in one local store. Ciphertext is part of the committed write record, not a second file written after authorization. The log checks contiguous positions, signatures, hashes, epoch transitions and an independently trusted exact head before accepting new events. Missing or corrupt records fail closed. Boundaries: 4096 events per log, 16 MiB per ciphertext, 8192 directory entries; no compaction yet, full history is rechecked and may be expensive.

This is a storage primitive, not a network protocol: it is not connected to P2P or a tenant DB adapter yet. The evidence commitment is only bound by the authority signature; its underlying quorum/fencing proof is NOT verified here. Do not equate the local authority signature with a distributed commit, or the local log with a quorum. Independent genesis/head pin management, scoped authority rotation, authenticated admission and membership, consensus, writer enforcement at every real storage boundary and crash/power-loss tests remain necessary. An isolated or malicious old node can still modify its own storage; only a future quorum-backed authoritative commit path can exclude such writes across machines. No CLI activates a fence, releases a key or advances the owner's registry. Full rollback of the log and trusted pins and same-account manipulation remain outside this primitive. No new dependencies. Tests exercise stale epoch/old key rejection, tampering, replay, history gaps and competing write/fence publication; they have not been executed in this environment.


### Crash-releasing local state locks (v2)

HostOfferStore and ReplicaSetStore now retain `host-offers.lock` and `replica-sets.lock` as permanent, private, versioned markers. Exclusive non-blocking OS file locks (`File::try_lock`, available since Rust 1.89) protect the checked open handles; process exit releases the lock, not the marker. No PID-based liveness guessing or automatic unlink is performed. New markers are published exclusively using the existing private publication helpers. On Windows the checked directory chain is held without delete sharing, and the marker handle allows competing read/write lock attempts but not delete sharing. Linux rejects linked or non-private markers. This is local exclusion on supported local filesystems, not distributed fencing. Same-account or privileged manipulation, network filesystems and power-loss durability are outside the guarantee. A crash during initial publication can leave an orphan temporary file; inspect any malformed or multiply-linked marker offline, never replace it while processes are running.

**Upgrade:** stop every old/new binary using the state directory before upgrading. An existing legacy `pid=...` lock is intentionally rejected, even when stale; after independently confirming that all processes using the directory are stopped, remove only that legacy lock once. Preserve identity files, JSON state and encrypted credentials. Never remove v2 markers during normal operation or while any node may use the directory. Old versions cannot acquire a persistent v2 marker with their create-new protocol; do not run old and new binaries against the same directory or downgrade without an explicit offline procedure. Existing state must meet the private directory policy. No schema or Cargo.lock changes. Tests cover exclusive access, marker preservation, legacy rejection, Linux link rejection and abrupt child termination. Actual Windows/Linux runs pending.


### Reconnecting to an explicitly configured bootstrap peer

A bootstrap multiaddress ending in `/p2p/<expected PeerId>` is retried when disconnected. The first attempt is immediate on the periodic event loop; subsequent attempts use monotonic 2, 4, 8, 16, 32 and at most 60-second delays. libp2p's disconnected-and-not-dialing condition prevents parallel bootstrap attempts, and the explicit peer ID pins the Noise-authenticated identity. After the last connection to that peer closes, a new retry sequence starts after two seconds. A bootstrap address without a terminal PeerId retains legacy one-shot discovery; no automatic trust-on-first-use or address replacement is performed. Closing one of multiple connections does not invalidate the remaining peer connection. Final disconnect clears live capacity/admission and outstanding admission correlation; a new first connection publishes capacity/offer and requests new attestation. Prior or unrelated attestation responses cannot grant admission to the new session. These changes do not implement automatic discovery of changed IP addresses, relay reservation recovery, distributed workload failover or graceful signal shutdown. No new dependencies. Real two-machine reconnection tests pending.


### Pinned Relay reservation recovery

The explicit `p2p <port> <direct-relay-multiaddr>/p2p/<expected PeerId> host-relay` action requires an operator-pinned remote relay. Each attempt needs a live connection to the configured identity. The node confirms a reservation only on a matching `NewListenAddr` for the current listener, the pinned relay and the local destination PeerId. It retires the listener after 30 seconds without confirmation, an error, listener close, loss of the last circuit address or final disconnect. Late events for a retired listener have no effect. Reservation requests retain their independent 2–60 second backoff.

The new tests use the actual HostingBehaviour and reservation event adapter on loopback, including an actual relay refusal and renewed reservation after the authenticated connection is disconnected. No new dependencies or changes to workload authorization, TEE admission, replica membership or economic policy. This is recovery for a single explicitly configured Relay, not automatic discovery of new relays, DHON, global NAT reachability or production deployment authorization. It does not close other peer connections when the configured relay is lost.

### Multiple explicitly pinned Relay candidates

For `host-relay` only, the existing bootstrap argument may contain 1–8 direct Relay multiaddresses (maximum 4096 bytes total), separated by semicolons in one quoted argument. Each must end with its independently configured PeerId. Duplicate PeerIds, self, empty entries, nested circuits and unpinned entries are rejected. Other node actions retain their single-bootstrap behavior. Single-address host-relay remains supported.

The pool keeps one pending or confirmed reservation listener. It selects eligible connected peers in rotating order and keeps a healthy reservation when a higher-priority candidate recovers. It leaves independent direct connections alone. Each 500 ms tick can start at most one new pool dial. A slow handshake leaves other candidates eligible.

The pool tracks each accepted dial by its libp2p `ConnectionId`. Extra ticks, a busy peer and unrelated dial events do not consume retry steps. After a failed connection or loss of the last connection, the next dial for that candidate becomes eligible after 2 seconds, then 4–5, 8–10, 16–20, 32–40 and finally 54–60 seconds. Randomizing the longer intervals spreads retries during an outage. These are cooldowns measured from the failure. Actual attempts also depend on the periodic tick, other eligible peers and the reservation timer. A confirmed reservation resets the transport delay. The single-bootstrap behavior of other node actions is unchanged.

A `peer_id_mismatch` diagnostic identifies the configured candidate by its one-based position. The node keeps the original pin and can try another configured candidate. Loopback tests exercise refusal, wrong identity, early disconnects, silent handshakes and backup reservations. A separate offline transport test simulates an hour with eight unavailable candidates. These checks cover reservation recovery. Workload continuity, discovery, reputation, tenant RPC fallback and connectivity across independent networks require separate validation.

### Node signal shutdown

The P2P node registers SIGINT/SIGTERM on Unix and Ctrl+C/Ctrl+Break on Windows before loading node state. On a delivered signal the network event loop stops, outstanding host-offer control notifications are marked disconnected, and the swarm is dropped before releasing the state lock. No lock marker is removed. Committed synchronous local state updates remain on disk. A bounded local stdin reader (4096-byte UTF-8 frames, 16 queued frames) runs outside Tokio's blocking pool so an idle console or open desktop pipe cannot hold runtime shutdown open. EOF is not a stop command; oversized or invalid UTF-8 input closes the control reader. Tests exercise frame limits and Unix subprocess SIGINT/SIGTERM while the input pipe stays open. Actual CLI signals on Windows and Linux remain to be verified. This is orderly node-loop shutdown, not a drain of active workloads, a replica handoff, a guarantee of peer acknowledgement, or a change to the desktop application's force-kill stop path. Synchronous handlers must finish before the loop can observe the signal; demo gateway tasks are cancelled by runtime shutdown, not drained. No new dependencies.
