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

## Running a node

```bash
cargo run -- p2p 9001
```

A bootstrap multiaddress can be supplied as the next argument, or through
`DECENTRALHOST_BOOTSTRAP`.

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


### Offline demo payload storage (no P2P yet)

The node binary can copy an independently pinned DHDR v1 payload into an explicitly initialized private demo store and copy it back out. Use only disposable test workloads. Example commands (replace paths and the 64-hex digest with the independently trusted digest printed by the owner):

```sh
cargo run --locked -- init-demo-payload-store /private/new-demo
cargo run --locked -- demo-store-payload /private/new-demo /private/incoming.dhdr --expect-record-hash <digest>
cargo run --locked -- demo-fetch-payload /private/new-demo /private/returned.dhdr --expect-record-hash <digest>
```

All input/output files and the store must satisfy the existing private filesystem policy. Use directories outside the repository. The store directory must be new at initialization; a failed initialization may leave a directory requiring offline inspection. The marker is checked on each operation; the immutable slot name is the lowercase BLAKE3 digest. Both directions check exact bytes, DHDR version, payload kind, sequence zero, key epoch, profile, context fields and length (at most 16 MiB plaintext plus 216 bytes framing). Existing destinations are rejected. Only a structurally valid record with the independently provided hash is accepted: the storage node cannot authenticate the AEAD tag, prove encryption, or infer tenant authority from a hash. The trusted local operator authorizes each copy, and the owner must still authenticate the returned file with open-owner-payload. No tenant keys are loaded by these commands. Keep source and output under local trusted account control and do not modify concurrently. Publication errors may leave private temporary files or a complete final file; inspect rather than overwrite.

This is an offline, operator-controlled staging tool, not a network admission or storage service. Transfer the ciphertext manually using a trusted transport. No network RPC, production storage, DHT advertisement, execution, quota accounting, lease, or distributed authorization has been enabled. The offline store now checks a fixed per-directory quota of 16 immutable records and 4 times the maximum DHDR record size (67,109,728 logical bytes). The existing persistent OS lock serializes cooperating store/fetch operations; the lock marker remains after exit. The quota counts committed record lengths, not filesystem allocation, metadata or reserved disk space. Unexpected entries (including crash orphans), invalid file sizes or an over-quota directory block operations until offline inspection; no automatic deletion occurs. Fetch outputs must be outside the store. Existing demo stores acquire a lock on first use; stop all older binaries before upgrading, because they do not respect this lock or quota. Only cooperating processes and a trusted local operator are in scope. Authenticated remote operations and network resource limits must still be implemented before accepting untrusted network uploads.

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

Use a private roster JSON with exactly the fields version (1), workload_id (64 hex), membership_epoch (positive u64), writer_epoch (positive u64), required (integer threshold), and members (array of distinct node Ed25519 public keys as 64 hex strings). The roster must come from an independently trusted membership source; this CLI does not establish admission, live membership, operator independence or consensus. The exact JSON bytes are pinned with BLAKE3. The provisional readiness threshold is explicit in the trusted roster, strictly greater than half and no greater than the member count (1..1024). For example five nodes can require four receipts; this is not a BFT voting or activation threshold. The membership epoch is bound by the exact roster hash. Requests now require --membership and reject keys outside the roster, wrong workload or writer epoch. No tenant root data is included.

Issue one DHRQ per member using request-replica-readiness and save its exact hash independently. Keep an outstanding JSON with version (1), membership_hash (64 hex), decision_hash (64 hex), and requests (array of objects each with replica_key and request_hash, both 64 hex). Every roster member must occur exactly once, with distinct request hashes. Pin the exact outstanding JSON bytes independently; this selects the currently outstanding challenge for each member. Do not construct it from received untrusted receipts or reuse a stale batch. Put all pinned request files in one private directory as lowercase node public-key hex plus .dhrq, and received receipts with matching .dhra names. Missing receipts are permitted but malformed or mismatched ones fail; missing requests fail. Unknown files are not counted.

Run dh-owner collect-replica-readiness with all verify-rotation-decision arguments plus --membership <private-roster.json> --expect-membership-hash <64 hex> --outstanding <private-request-list.json> --expect-outstanding-hash <64 hex> --receipt-dir <private-directory> --aggregate <new-private-file.dhrg>. The owner revalidates the selected decision, local freshness, pinned inventory, actual staged data, every issued request's exact context and record list, and every present receipt signature. Each trusted key counts once; receipts for a different request, rotation, workload, membership or writer epoch cannot count. Below threshold the command fails without creating an aggregate. Output is DHRG magic/version, roster hash, outstanding list hash, decision hash, required u32, count u32, and complete receipts in sorted node-key order. The exact record is published exclusively and read back; retries accept only identical bytes. Use verify-readiness-aggregate with identical arguments to recompute and verify the existing aggregate without writing. Freeze the receipt set and all input directories before either operation; additional receipts change the aggregate and require a different output file. Old batches cannot establish freshness merely by retaining their old pins; independent pin management is still required. Neither command changes the key epoch, fences a writer, activates a workload, releases a DEK, or proves durable data possession. No new dependencies. Tests cover insufficient receipts, a four-of-five example, duplicate keys, wrong membership and replay across members; runtime testing pending.


### Local fenced writer log (DHFW v1, experimental)

The legacy P2P DeploySealed and SyncEncryptedState write requests are now rejected for production workloads: their existing wire formats carry neither workload authority nor a fencing token, and a deployment could overwrite a slot. Explicit demo actions retain their separate demo namespace. Demo synchronization now rejects a failed storage write rather than returning a successful state receipt. Existing files are not removed or migrated. This intentionally disables legacy production deployment and replication writes until the authorized transaction path exists.

The new writer_fence module implements a local append-only ciphertext event store in a dedicated checked private directory. Genesis binds workload ID, independently trusted scoped authority public key, and initial writer public key, at writer epoch 1, data sequence 0, log position 0. Every DHFW record binds kind, workload, next log position, previous event hash, writer epoch, data sequence, writer public key, evidence commitment, payload length, ciphertext and Ed25519 signature. Integers are big endian. Signatures use the dedicated DecentralHost/FencedWriter/event/v1 NUL-terminated domain. A write requires the current writer signature, current epoch and exactly next data sequence. A fence requires the authority signature, exactly next writer epoch, unchanged data sequence, valid next writer key, no payload and nonzero external evidence commitment. A fence may keep the same writer identity when changing epochs. Both event types use the same next canonical filename and exclusive durable publication; a competing write and fence cannot both win the same position in one local store. Ciphertext is part of the committed write record, not a second file written after authorization. The log checks contiguous positions, signatures, hashes, epoch transitions and an independently trusted exact head before accepting new events. Missing or corrupt records fail closed. Boundaries: 4096 events per log, 16 MiB per ciphertext, 8192 directory entries; no compaction yet, full history is rechecked and may be expensive.

This is a storage primitive, not a network protocol: it is not connected to P2P or a tenant DB adapter yet. The evidence commitment is only bound by the authority signature; its underlying quorum/fencing proof is NOT verified here. Do not equate the local authority signature with a distributed commit, or the local log with a quorum. Independent genesis/head pin management, scoped authority rotation, authenticated admission and membership, consensus, writer enforcement at every real storage boundary and crash/power-loss tests remain necessary. An isolated or malicious old node can still modify its own storage; only a future quorum-backed authoritative commit path can exclude such writes across machines. No CLI activates a fence, releases a key or advances the owner's registry. Full rollback of the log and trusted pins and same-account manipulation remain outside this primitive. No new dependencies. Tests exercise stale epoch/old key rejection, tampering, replay, history gaps and competing write/fence publication; they have not been executed in this environment.


### Crash-releasing local state locks (v2)

HostOfferStore and ReplicaSetStore now retain `host-offers.lock` and `replica-sets.lock` as permanent, private, versioned markers. Exclusive non-blocking OS file locks (`File::try_lock`, available since Rust 1.89) protect the checked open handles; process exit releases the lock, not the marker. No PID-based liveness guessing or automatic unlink is performed. New markers are published exclusively using the existing private publication helpers. On Windows the checked directory chain is held without delete sharing, and the marker handle allows competing read/write lock attempts but not delete sharing. Linux rejects linked or non-private markers. This is local exclusion on supported local filesystems, not distributed fencing. Same-account or privileged manipulation, network filesystems and power-loss durability are outside the guarantee. A crash during initial publication can leave an orphan temporary file; inspect any malformed or multiply-linked marker offline, never replace it while processes are running.

**Upgrade:** stop every old/new binary using the state directory before upgrading. An existing legacy `pid=...` lock is intentionally rejected, even when stale; after independently confirming that all processes using the directory are stopped, remove only that legacy lock once. Preserve identity files, JSON state and encrypted credentials. Never remove v2 markers during normal operation or while any node may use the directory. Old versions cannot acquire a persistent v2 marker with their create-new protocol; do not run old and new binaries against the same directory or downgrade without an explicit offline procedure. Existing state must meet the private directory policy. No schema or Cargo.lock changes. Tests cover exclusive access, marker preservation, legacy rejection, Linux link rejection and abrupt child termination. Actual Windows/Linux runs pending.


### Reconnecting to an explicitly configured bootstrap peer

A bootstrap multiaddress ending in `/p2p/<expected PeerId>` is retried when disconnected. The first attempt is immediate on the periodic event loop; subsequent attempts use monotonic 2, 4, 8, 16, 32 and at most 60-second delays. libp2p's disconnected-and-not-dialing condition prevents parallel bootstrap attempts, and the explicit peer ID pins the Noise-authenticated identity. After the last connection to that peer closes, a new retry sequence starts after two seconds. A bootstrap address without a terminal PeerId retains legacy one-shot discovery; no automatic trust-on-first-use or address replacement is performed. Closing one of multiple connections does not invalidate the remaining peer connection. Final disconnect clears live capacity/admission and outstanding admission correlation; a new first connection publishes capacity/offer and requests new attestation. Prior or unrelated attestation responses cannot grant admission to the new session. These changes do not implement automatic discovery of changed IP addresses, relay reservation recovery, distributed workload failover or graceful signal shutdown. No new dependencies. Real two-machine reconnection tests pending.


### Node signal shutdown

The P2P node registers SIGINT/SIGTERM on Unix and Ctrl+C/Ctrl+Break on Windows before loading node state. On a delivered signal the network event loop stops, outstanding host-offer control notifications are marked disconnected, and the swarm is dropped before releasing the state lock. No lock marker is removed. Committed synchronous local state updates remain on disk. A bounded local stdin reader (4096-byte UTF-8 frames, 16 queued frames) runs outside Tokio's blocking pool so an idle console or open desktop pipe cannot hold runtime shutdown open. EOF is not a stop command; oversized or invalid UTF-8 input closes the control reader. Tests exercise frame limits and Unix subprocess SIGINT/SIGTERM while the input pipe stays open. Actual CLI signals on Windows and Linux remain to be verified. This is orderly node-loop shutdown, not a drain of active workloads, a replica handoff, a guarantee of peer acknowledgement, or a change to the desktop application's force-kill stop path. Synchronous handlers must finish before the loop can observe the signal; demo gateway tasks are cancelled by runtime shutdown, not drained. No new dependencies.
