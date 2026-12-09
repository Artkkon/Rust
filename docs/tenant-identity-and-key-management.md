# Tenant identity and cryptographic key management

**Status:** owner-approved architecture; Tenant Recovery and DHTI v2 are implemented as isolated primitives. Integration into owner application, daemon, P2P, workload execution, persistence, and key release is not complete.
**Scope:** tenant identity, workload authorization, key custody, replica permissions, execution-key release, privacy and staged compatibility.
**Normative project requirements:** [`PROJECT_VISION.md`](../PROJECT_VISION.md), especially sections 4–6, 9 and 11.

## 1. Decisions recorded

The following are accepted as the design baseline:

- Node Identity, Tenant Identity and workload keys are different roles and use different key material.
- Ed25519 is used for signatures. X25519 is used only through a reviewed key-encapsulation construction, not as a signature key.
- Every workload has its own random data-encryption key (DEK).
- Tenant recovery uses BIP-39 (24 English words), SLIP-0010 Ed25519, and the separately specified HKDF-SHA512/X25519 derivation below.
- Device signing keys are independently random. Workload authority and replication authorization Ed25519 keys are deterministic, with distinct derivation roles and workload/epoch scopes.
- Workload operations require application-level authorization. Noise authenticates a network peer but does not grant tenant rights.
- Replicas store ciphertext and do not receive a decryption key merely to store or copy data.
- Standard may expose plaintext and its key to the executing host. Confidential requires verified TEE attestation and fails closed.
- Preferred prioritizes verified TEE. It never silently downgrades; an unverified fallback requires a separate, explicit owner policy.
- Platform recovery of tenant secrets is prohibited. Loss of recovery material and all trusted devices means loss of access.
- A host operator must not receive the tenant's global account identity or a stable tenant identifier that links unrelated workloads. The operator receives only the workload-specific identity and permissions needed to host that workload.
- Protecting against malicious participants is required for replica ownership and writes. The consensus protocol is deliberately not selected in this document.
- Admission and key release are separate controls. Passing admission is not itself permission to receive a workload key.

The platform administrator remains a separate operational role. The administrator may perform platform operations under its own authority but cannot impersonate a tenant, sign tenant workload operations, or decrypt tenant data.

These decisions do not assert that the corresponding mechanisms exist in the current branch.

### Incremental implementation status

[`src/tenant_identity.rs`](../src/tenant_identity.rs) contains the owner-side
foundation that generates an independent random Tenant ID and Ed25519 root
key and issues the unchanged descriptor v1. The descriptor can be verified
and serialized. Implementation status of the separately approved recovery
scheme is implemented in `tenant_recovery.rs`, `tenant_derivation.rs`, and
`tenant_identity_recovery.rs`, with the exact DHTI v2 golden vector and
negative recovery/parser tests. The recovery module is not invoked by node
startup, P2P, or workload execution. This does not claim that owner-process
isolation, protected persistence, RPC authorization, or platform key custody
are complete.

## 2. Current implementation boundary

The current code has a node Ed25519 key converted to a libp2p keypair in [`src/identity.rs`](../src/identity.rs) and [`src/main.rs`](../src/main.rs). P2P uses libp2p Noise and derives the PeerId from that keypair in [`src/p2p.rs`](../src/p2p.rs). This remains node transport identity only.

Tenant Identity and owner-signed workload authorization are not implemented in the P2P execution path. `SealedWorkload` in [`src/workload.rs`](../src/workload.rs) uses ChaCha20-Poly1305, while the explicit P2P demo actions now obtain a random local key from `DemoWorkloadKey` rather than the historical fixed `[42u8; 32]` key. Demo keys are not a production authorization mechanism. The P2P request enum has deploy, fetch and state-sync requests, but those requests do not carry the proposed tenant authorization envelope. The current state update applies a greater sequence number; it does not verify owner or replica authority.

[`WorkloadManifest`](../src/manifest.rs) validates declarations but does not authenticate their author. [`ReplicaSetStore`](../src/replica_set_store.rs) stores local replica metadata, and [`replica_scheduler::plan_handoff`](../src/replica_scheduler.rs) returns a plan; they do not establish distributed consensus or enforce a network write lease. The P2P deployment path does not currently use `ReplicaSetStore`.

TEE collection and verification are also incomplete. The current verifier is `UnavailableVerifier` in [`src/tee.rs`](../src/tee.rs); Windows evidence collection is a fail-closed placeholder in [`src/tee_provider.rs`](../src/tee_provider.rs). No Confidential key release is authorized until a real verifier and a separately reviewed release path exist.

## 3. Identity hierarchy and privacy boundary

### 3.1 Tenant identity

The owner creates a 24-word BIP-39 recovery phrase from cryptographically secure randomness. An optional BIP-39 passphrase provides an additional owner-controlled factor. The phrase is never sent to a node or platform service.

Tenant Identity contains:

1. **Tenant ID:** a random, permanent identifier created once. It is not a hash of the root public key and is not included in ordinary P2P workload messages. It is used in the owner's local tenant vault and recovery material.
2. **Root Signing Key:** an Ed25519 identity-management key. It authorizes root-key transitions and device enrollment or revocation. It is not the routine signing key for host RPCs.
3. **Tenant Encryption Key:** a distinct X25519 key used for owner-controlled key recovery and key envelopes. It is not an Ed25519 key reused for encryption.
4. **Device Signing Keys:** independent Ed25519 keys for daily device operations. They are scoped by owner-signed authorization and are revocable.
5. **Per-workload authority keys:** independent workload-scoped signing and encryption identities. A host sees only the authority key and identifiers needed for the workload it hosts, not the tenant root key or a cross-workload tenant identifier.

Global Device Signing Keys are for owner-side identity administration and encrypted device synchronization; they are not sent in host RPCs. To operate a workload remotely, a device uses a distinct per-workload device key authorized by that workload's authority key. The host sees that key only within the workload's authorization state. This prevents a repeated device public key or global device certificate from becoming a cross-workload correlation handle.

#### Recovery derivation schema v1

The 24-word English BIP-39 mnemonic encodes 256 bits of CSPRNG entropy.
The optional passphrase uses BIP-39 normalization and seed generation. The
full 64-byte BIP-39 seed is derivation input; it is never truncated and used
as a private key. A wrong passphrase is syntactically valid and produces
another seed, so recovery succeeds only after public descriptor comparison.

The SLIP-0010 Ed25519 purpose is the DecentralHost-reserved value
`1145589587` (`0x44484F53`, ASCII `DHOS`). This is a private application
namespace, not a registered SLIP-44 coin type. Paths are:

| Purpose | Path |
|---|---|
| Tenant root Ed25519 | `m/1145589587'/tenant_slot'/0'/0'` |
| Workload authority Ed25519 | `m/1145589587'/tenant_slot'/2'/workload_id_chunks…'/key_epoch'` |
| Replication authorization Ed25519 | `m/1145589587'/tenant_slot'/3'/workload_id_chunks…'/replica_epoch'` |

Every path component is hardened. Implementations accept logical indices
`i` in `0..2^31-1`, set the hardened bit once (`i | 0x80000000`), then
serialize as four-byte big-endian. They must not accept an already hardened
encoding as a logical index. For example, purpose `0x44484F53` becomes
`C4 48 4F 53`; slot `0` becomes `80 00 00 00`. A workload ID is split into
16 big-endian `u16` chunks. For bytes `00 01 02 … 1F`, the first, second and
last encoded child indices are `80 00 00 01`, `80 00 02 03`, and
`80 00 1E 1F`. `tenant_slot`, `key_epoch`, and `replica_epoch` are logical
indices below `2^31`. A slot is permanent, defaults to zero, is never
reassigned within the same recovery seed/passphrase namespace, and is stored
in DHTI v2.

Device Identity remains independently random Ed25519 material and is
authorized by a Tenant-root signature; it has no mnemonic derivation path.
Workload DEKs remain independently random 256-bit values for each workload
and key epoch. The derived workload and replication keys are signing keys,
not DEKs or encryption keys.

Tenant X25519 private input uses a separate HKDF-SHA512 derivation. It is not
derived from the Ed25519 private key and this project path is not described
as SLIP-0010 X25519 derivation:

```text
IKM  = full 64-byte BIP-39 seed
salt = ASCII("DecentralHost Tenant Identity HKDF-SHA512 v1")
PRK  = HKDF-Extract-SHA512(salt, IKM)
info = ASCII("DecentralHost/TenantIdentity/X25519/tenant-encryption-key/v1")
       || 0x00 || tenant_slot_be32 || 0x00
       || ASCII("X25519 private input")
OKM  = HKDF-Expand-SHA512(PRK, info, 32)
```

The 32-byte output is used only as X25519 private input with the reviewed
library's standard scalar handling. HKDF and all derivation labels are
versioned; changing any label, index encoding or KDF requires a new schema
version.

**Recovery-secret compromise:** disclosure of the mnemonic and passphrase
allows derivation of the Tenant root, the Tenant X25519 key, and every
workload authority and replication authorization key for known IDs/epochs.
This enables signatures under those keys and, because the root is also
recoverable, creation of new root-authorized credentials. Random device
private keys and random workload DEKs are not derived from the mnemonic,
although a compromised root can authorize replacement credentials. Loss of
the passphrase makes the identity unrecoverable. Loss of the recovery bundle
also prevents reconstruction of the independent random Tenant ID and its
descriptor binding, even if the mnemonic remains available.

The root private key must not be loaded by the node/workload daemon or
returned by an API. Root operations derive/use it only inside a short-lived,
owner-controlled signing/recovery boundary; secret buffers must be zeroized
and excluded from Debug, serialization, logs, crash dumps and ordinary IPC.
Process isolation and authenticated IPC must use platform-appropriate
controls on both Windows and Linux. A Rust type boundary alone does not
isolate a process; this requirement is not fulfilled until an owner-side
application boundary exists and is tested.

### 3.2 DHTI v2 recovery bundle

Descriptor v1 and its serialized representation remain unchanged. DHTI v2
is a separate fixed-width binary format of exactly 194 bytes; all integers
are unsigned big-endian:

| Offset | Field | Size | v2 value |
|---:|---|---:|---|
| 0 | Magic | 4 | ASCII `DHTI` |
| 4 | Bundle format version | 2 | `2` |
| 6 | Derivation schema version | 2 | `1` |
| 8 | Mnemonic profile ID | 2 | `1` = BIP-39 English, 24 words |
| 10 | Root key algorithm ID | 2 | `1` = SLIP-0010 Ed25519 |
| 12 | Encryption key algorithm ID | 2 | `1` = HKDF-SHA512 schema v1 + X25519 |
| 14 | `tenant_slot` | 4 | `u32`, below `2^31` |
| 18 | Tenant ID | 32 | Random, permanent identifier |
| 50 | Root Ed25519 public key | 32 | Public |
| 82 | Tenant X25519 public key | 32 | Public |
| 114 | Root signature | 64 | Ed25519 |
| 178 | Fingerprint | 16 | First 16 bytes of SHA-256 |

The root signs
`ASCII("DecentralHost/TenantRecoveryDescriptor/signature/v2") || 0x00 ||
bytes[0..114]`. The fingerprint is the first 16 bytes of
`SHA-256(ASCII("DecentralHost/TenantRecoveryDescriptor/fingerprint/v2") ||
0x00 || bytes[0..114])`. Signature and fingerprint are excluded from their
own input. Unknown versions/algorithm IDs, wrong length, invalid signature,
and mismatch of recovery-derived public keys are rejected.

The bundle contains no mnemonic, seed, private key or secret recovery
material. It is owner-controlled and must not be sent to hosts, nodes, DHT,
replicas or telemetry. A fixed golden vector must be tested against an
independent RustCrypto implementation and compare exact bytes, signature,
fingerprint and recovery result without printing secret intermediates.

### 3.3 Tenant ID registration and root rotation

An owner-only, versioned `TenantIdentityDescriptor` binds the random Tenant ID to the current root public key. The descriptor is signed by that root key and stored in the owner's encrypted identity vault and recovery package. It is not published to hosts, DHT records, replica metadata or telemetry.

A root transition keeps Tenant ID unchanged and contains the old and new root public keys, a monotonically increasing identity epoch, and signatures proving continuity. The transition updates owner-controlled identity state and device authorizations. It must not create a public directory mapping Tenant IDs to root keys.

The DHTI v2 bundle is the public recovery descriptor and must be kept with the
mnemonic by the owner. It contains the random Tenant ID and its signed binding
to the derived public keys; it contains no recovery secret. Losing the bundle
means the random Tenant ID cannot be reconstructed from the mnemonic alone.
The platform must not hold the bundle or mnemonic on the owner's behalf.

### 3.4 Keeping the tenant private from hosts

Tenant ID, root public key, global device certificates and account identifiers are not sent to a host. Each workload receives a random, independent Workload ID and workload-scoped authority keys. A host pins the authority key for that workload at initial deployment and verifies subsequent commands against it. Cross-device delegation is scoped to the workload and does not disclose the global root key to the host. The owner-side root-to-workload mapping stays in the encrypted tenant vault.

This prevents protocol-level linking by a stable Tenant ID; it does not guarantee anonymity. A host can observe its workload, resource requirements, connection timing and network metadata. A stable client PeerId, IP address, payment record, application behavior or traffic pattern may still correlate activity. DHON is intended to address some network metadata, but it is not implemented and this document makes no anonymity claim. Public Tor is not a dependency or substitute for DHON.

## 4. Workload keys and encrypted data

### 4.1 Key roles

- **Workload DEK:** random 256-bit key, unique to one workload and key epoch. Used only for data encryption.
- **Workload authority signing key:** Ed25519 key, unique to that workload authority. Used to authorize workload control operations or delegate scoped device keys.
- **Workload encryption identity:** X25519 key material used for owner recovery envelopes. Kept distinct from signing keys.
- **Device Signing Key:** device-specific Ed25519 key. Its authority comes from owner-signed, workload-scoped delegation; possession of a Node Identity key is insufficient.
- **Node Identity:** Ed25519 key tied to libp2p PeerId, used for peer authentication and node-signed receipts. It is not a tenant authority or workload DEK.

### 4.2 Encryption and envelopes

The existing ChaCha20-Poly1305 remains the current data-encryption primitive; this design does not remove or replace it. A future version may use only a reviewed, standards-based suite and maintained library. It must not introduce custom cryptographic composition.

Each workload DEK is wrapped for the owner with a reviewed HPKE suite based on X25519, HKDF-SHA-256 and ChaCha20-Poly1305 (RFC 9180). The encapsulated key can be stored with the encrypted workload: it is not decryptable by the host. Confidential execution uses a separate envelope addressed to an attested, ephemeral TEE public key; the owner envelope is never treated as an execution envelope.

The logical versioned workload envelope contains:

- format version, Workload ID and per-workload key ID/epoch;
- privacy profile and hash of the complete validated manifest;
- nonce and ciphertext for payload and state;
- an owner-only wrapped DEK;
- authenticated hashes and monotonic state version.

AEAD associated data binds the version, Workload ID, key epoch, profile, manifest hash, content type and state sequence. The signed authorization covers the same manifest and ciphertext hashes. Tenant ID and root public key are excluded from public workload metadata. Key IDs are workload-scoped and must not be globally stable identifiers.

Payload and state keys are separated by a reviewed, domain-separated KDF. Nonce lifecycle and uniqueness must be explicit and tested. Serialization must have a canonical signed representation; transport encoding and signature encoding must not permit alternate byte encodings of the same authorization object.

### 4.3 Rotation

Rotation creates a fresh random DEK and increments the workload key epoch. The owner decrypts and re-encrypts data locally, or inside an authorized execution boundary, then signs the version transition. Old ciphertext and keys remain available only for the retention period needed to update replicas and support owner-controlled recovery. No host may silently keep using a prior key epoch after the owner has revoked it.

Rotation rules do not authorize a migration of existing workloads. Existing v1 records and tests remain untouched until a separate migration design is approved.

## 5. Workload authorization and replay protection

### 5.1 Signed operation semantics

The logical authorization record must cover:

- operation type: deploy, update, delete, migrate, or scoped delegation;
- Workload ID and workload-scoped authority key ID;
- parent and new state versions, previous-state hash and new ciphertext hash;
- complete manifest hash, including runtime, CPU/RAM/disk/GPU limits, network policy, storage and privacy profile;
- replica-set epoch and writer epoch where applicable;
- random operation ID, authorization epoch and expiration;
- any receiver-issued, single-use challenge.

The owner or an owner-authorized per-workload device key signs a canonical, domain-separated representation. A global tenant root key or global device key is never sent as the RPC signing identity. `Deploy` pins the initial workload authority key. `Update` requires the next state and manifest version. `Delete` writes a signed tombstone. `Migrate` binds the source, target PeerIds, replica-set epoch and ciphertext hash.

This section defines fields and checks, not a wire-format change. It does not authorize replacing all current RPC messages in one step.

### 5.2 Node verification

Noise authenticates the connected libp2p peer. The receiving node separately verifies the workload signature and scoped grant. A peer can be a valid network participant and still have no right to deploy, fetch, update or migrate a particular workload.

For each workload, a node durably records the highest accepted authorization/state epoch and operation IDs, and applies the record atomically with the resulting ciphertext. Duplicate operation IDs are idempotently rejected or answered from a stored result. Older versions, revoked epochs, wrong workload IDs, altered execution parameters and challenges from another node are rejected. Time expiry supplements but never replaces a sequence number and one-time nonce.

Revocation state must be fresh enough for the operation's risk. If the node cannot establish the required authorization epoch, sensitive operations block or wait. Offline acceptance of stale rights is not silently allowed.

### 5.3 Threats and tests

Test signature invalidation for each signed field; cross-workload and cross-tenant replay; duplicate nonce and operation ID; stale and future versions; manifest substitution; wrong target PeerId; expired/revoked device; repeated delete; racing updates; and crash recovery between authorization and durable commit. Fuzz parsing and impose network message size limits before allocating unbounded payloads.

## 6. Replica authorization and split-brain

A tenant-signed, workload-scoped `Replica Grant` names the replica PeerId, Workload ID, allowed operations (such as store or catch-up), replica-set epoch and validity. The receiver compares the grant PeerId with the authenticated Noise PeerId. Storage permission never implies execution permission or access to a DEK.

Replica state remains ciphertext. An authorized writer signs a transition containing the ciphertext hash, previous hash, monotonic sequence, workload key epoch, replica-set epoch and writer epoch. The authorization chain identifies which owner-issued writer delegation permits the signature. For Confidential, writer authority and its signing key must be confined to the verified TEE. For Standard, the executing host may control the delegated writer and can corrupt state; this limitation must be explicit.

The invariant is that two nodes must never both hold a confirmed right to commit for the same workload and writer epoch. The system must reject writes without a current fencing token and must not promote a replica from a local scheduler plan alone.

The threat model requires protection against malicious participants, but the BFT protocol, quorum threshold, economics, and availability behavior are not selected here. `ReplicaSetStore` is local state and `Replica Scheduler` is a planning component; neither is evidence of distributed consensus. No implementation may claim split-brain protection until the owner approves a protocol and its threat assumptions and it passes partition, equivocation, replay and crash tests.

## 7. Privacy profiles and execution-key release

Admission and release are separate state machines. Admission determines whether a node is eligible. Key release occurs only after the owner or its trusted client verifies the applicable release policy and recipient.

| Profile | Key recipient | Guarantee and limitation |
|---|---|---|
| **Standard** | Authorized host execution process, through a protected channel. | The host operator may inspect the key and plaintext in memory. The owner must be told this before deployment. |
| **Preferred** | Prefer a verified TEE. | No automatic downgrade. An unverified host is allowed only after the owner explicitly changes the signed placement policy; once allowed, Standard's host-visibility limitation applies. |
| **Confidential** | Only the ephemeral public key inside a verified TEE execution boundary. | Strict fail-closed. No TEE key envelope or fallback to another profile if verification fails or is unavailable. |

For Confidential, the attestation report must bind a fresh nonce, authenticated node PeerId, workload and manifest hashes, profile, key epoch and an ephemeral recipient public key. The verifier checks evidence authenticity, freshness, revocation, TCB, measurement and tenant-approved policy before an HPKE envelope is created for that recipient. The ordinary host process receives ciphertext only.

Wasmtime alone does not hide memory from the host operator. To meet the Confidential promise, the execution agent and Wasmtime runtime must be inside the measured TEE boundary. The current `UnavailableVerifier` and Windows placeholder mean that key release is not ready; this design explicitly does not authorize enabling it early.

Tests must prove no release before verification; reject stale, replayed, wrong-peer, wrong-measurement or wrong-recipient evidence; and show that changing the profile cannot make a Confidential envelope usable by a Standard host.

## 8. Recovery and multiple devices

The owner backup is a 24-word BIP-39 phrase, with an optional passphrase. The root key authorizes device enrollment and revocation. Each device has its own signing key; root-signed certificates are scoped and versioned. Adding or revoking a device requires root authorization. The owner can restore the root on a replacement device and create a new device key. The platform never escrows the seed, root private key, Tenant Encryption private key or workload DEKs.

Because Tenant ID is independently random, the recovery package must include the signed Tenant Identity Descriptor binding Tenant ID to the current root. The descriptor is owner-only. Recovery phrase plus descriptor must be stored under the owner's control; whether the product presents them as one recovery bundle or two items remains open. A platform directory must not be used to recover the Tenant ID.

Device revocation advances an authorization epoch. Nodes must reject revoked credentials once they have the current epoch; sensitive operations block when epoch freshness cannot be established. The accepted delay and offline policy require owner approval. Losing the recovery package and every trusted device is unrecoverable.

Those are acceptance requirements for future owner-application and custody work. The current tests cover the cryptographic recovery primitives on the available Windows toolchain; they do not establish platform-protected storage, revocation freshness, root-transition workflows, or absence of secrets from future IPC paths.

## 9. DHON and metadata minimization

DHON must not receive or route on a global Tenant ID. The client presents workload-scoped capabilities or opaque handles, not root public keys, global account IDs or cross-workload device credentials. Discovery identifiers should be independently scoped per workload and rotated when authority changes.

Even with these controls, a host sees the workload it executes, its resource declaration and local traffic patterns. Direct libp2p addresses, stable client PeerIds, timing, payment metadata and logs can still correlate activity. The current P2P implementation is not DHON and does not conceal these signals. Any DHON integration must be designed independently of tenant authorization, must not depend on Tor, and must not claim anonymity before protocol and leak reviews.

## 10. Compatibility and staged work

The implementation preserves existing code formats and ChaCha20-Poly1305 behavior. It does not remove legacy v1 support or migrate stored workloads. The historical fixed demo key `[42u8; 32]` is no longer used in the reviewed P2P and workload execution paths. Explicit demo actions use a dedicated random local demo-key provider; ordinary nodes do not fall back to it. This does not integrate tenant authorization or migrate legacy ciphertext.

Implementation status and remaining stages:

1. **Tenant recovery primitives (implemented):** BIP-39 24-word phrase generation/validation, SLIP-0010 Ed25519 root and scoped key derivation, HKDF-SHA512/X25519, DHTI v2 serialization/signature/fingerprint, owner recovery comparison, and root-signed device enrollment. Exact public golden vector, recovery, role-separation and negative parser/passphrase tests pass on the available Windows toolchain. Descriptor v1 and its encoding are unchanged; there is no automatic migration.
2. **Owner application and custody (partial):** tenant recovery modules are compiled into the separate `dh-owner` binary. On Linux it sets `PR_SET_DUMPABLE` to zero before processing commands and exits on failure. This disables ordinary kernel core dumps for the process. On Windows the CLI sets and reads back the process WER NOHEAP flag before handling commands, and exits on failure. This requests heap exclusion from ordinary Windows Error Reporting. Stack contents, separately configured LocalDumps, and third-party dump collectors remain outside this control. Protected persistence, authenticated IPC and isolation of recovery secrets from privileged processes remain open.
3. **Workload key envelope (partially implemented):** random DEK primitive and additive RFC 9180 HPKE owner envelope have round-trip and negative tests. An integration test confirms that a serialized envelope for the DHTI v2 recovery-derived X25519 key opens only inside the bounded owner callback, and rejects invalid recovery and mismatched context. This remains a primitive-level test: there is no owner vault, durable/atomic rotation, connection to existing ciphertext storage, or execution-key delivery. Existing ChaCha mechanism and v1 decoding remain unchanged.
   Experimental owner-side persistence: `dh-owner create-workload-key` and `verify-workload-key` use the existing DHWE format inside a signed DHWS v1 wrapper and trusted DHTI fingerprint, saving the signed encrypted envelope with no-clobber publication. The expected workload ID, epoch, privacy profile and manifest hash must come from trusted owner context. HPKE Base mode alone does not authenticate the sender. DHWS v1 is a fixed 235-byte record: ASCII DHWS, big-endian u16 version 1, the 165-byte DHWE v1 record, and a 64-byte Ed25519 signature. The transcript is ASCII DecentralHost/OwnerEnvelope/signature/v1 followed by NUL, the 32-byte expected Workload ID, the big-endian u32 authority epoch, and the complete 171-byte header plus DHWE. Verification derives the authority from the pinned descriptor and recovery material for the expected workload and epoch (1 through 2147483647); no signer key or Tenant ID is serialized. Signature verification precedes HPKE decapsulation. Existing unsigned files are preserved, not silently migrated or accepted by the signed path. The owner CLI additionally pins the exact DHWS record: BLAKE3 of all 235 bytes including the signature, as 64 hex digits. Creation prints the digest only after successful publication; verification requires `--expect-envelope-hash` and the independently trusted current epoch, comparing the original bytes before parsing, signature checking and decapsulation. A same-epoch valid substitution and stale record are rejected against the current pin. The digest is an identifier, not a proof of freshness. Recomputing a pin from a suspect file, or rolling back both the epoch and hash, defeats this check. Existing signed files are not changed; there is no automatic trust bootstrap for them. New envelope files have Unix owner-only mode and Windows owner/SYSTEM DACL applied at creation. On Windows the owner-vault production creation path supplies an explicit protected descriptor to directory-relative NtCreateFile/FILE_CREATE (no sharing for files), and verifies the returned object before use. No post-creation ACL repair or default-permissions fallback is performed. The existing demo-key helper and test-only temporary-directory setup are separate paths. A regression test creates objects beneath inheritable Everyone grants and verifies that the protected DACL is present without repair. This is not a power-loss durability proof. Unix and Windows reads check ownership and restrictive permissions on opened handles without changing existing files. The immediate parent is checked as well; `init-vault-directory` explicitly initializes a new private directory. Windows requires a protected DACL with only full access for owner/OWNER RIGHTS and SYSTEM. Linux private file access and initialization now use no-follow directory walks from the filesystem root with owner and writable-mode checks for each ancestor, and descriptor-relative creation, publication and cleanup. Root-owned sticky ancestors are allowed; parent traversal is rejected. File data and directory entries are synchronized before success. Cross-platform unit tests now inject abrupt subprocess exit at six publication checkpoints (temporary creation, partial write, data sync, publication, temporary removal, completion), and assert that partial records never appear at the final name, complete records survive process exit, retries cannot overwrite a committed record, and orphans are never automatically selected. Fault hooks are compiled only into test executables. Test execution and actual power-loss validation remain pending; process exit is not equivalent to a storage crash. Windows now locks every directory in the ancestor chain without delete sharing, rejects reparse ancestors and ambiguous or non-local paths, and opens only the drive root by absolute verbatim name; each following directory is opened relative to the previous checked handle. Each opened ancestor additionally undergoes a conservative DACL and owner check. Only the current user, SYSTEM, local Administrators and the specific TrustedInstaller SID are trusted for mutation; other trustees may only read, traverse or create new names. Unknown ACE forms, untrusted owners and broad mutation grants fail closed. Deny entries are not subtracted from broad allows. This blocks ordinary directory renames and removes repeated path resolution within the checked chain; previously opened authorized handles, drive mappings and privileged changes remain outside the boundary. Other Unix targets also require trusted ancestors; hard-link support is required for Unix publication. Windows publication uses NtCreateFile with the checked parent as RootDirectory, a single temporary basename, a protected creation descriptor, FILE_CREATE, no sharing, synchronous non-directory access and FILE_OPEN_REPARSE_POINT. After validating the file handle and syncing its contents, it uses NtSetInformationFile/FileRenameInformation with ReplaceIfExists false, the same parent handle and a single destination basename. No absolute path fallback is allowed. The source handle stays open throughout, so ordinary temporary-name replacement cannot redirect publication. Error cleanup uses FileDispositionInfo on the same handle; if deletion cannot be marked, an orphan is retained. The successful rename consumes the temporary name without a separate unlink. Crash checkpoints account for this difference. Both publication names, private reads, directory creation and ancestor opens below the drive root are native NT directory-handle-relative. Explicit offline node identity repair still reopens its target via the guarded absolute path. Public descriptor reads and unrelated node state/demo storage are separate paths. Native calls, ACL behavior and crash tests require Windows execution; power-loss durability remains unverified. A complete OS-protected vault, crash durability validation, durable index, independently maintained freshness authority, automatic rollback prevention, atomic rotation and execution-key delivery remain open. Cross-platform test execution is pending.

4. **Authorization adapter:** introduce owner-signed operations and replay state behind a versioned compatibility boundary. Do not rewrite all network messages at once. Test old demo/test scenarios and rejection paths.
5. **Replica enforcement:** select and approve a malicious-node consensus/fencing design before connecting ReplicaSetStore and scheduler plans to P2P commits.
6. **TEE release:** only after a real verifier, measured execution boundary and independent review are available. Confidential release stays disabled until then.
7. **Legacy/test-key handling:** separately plan test fixture isolation, random demo provisioning and any v1 workload migration. No migration or removal of legacy encryption is authorized by this document.

## 11. Remaining decisions

1. What freshness window and offline behavior are acceptable for device and workload-key revocation?
2. Which Windows and Linux TEE platforms and measured execution agents are in the first supported set?
3. What malicious-replica model, quorum size, availability tradeoff and storage economics should govern split-brain prevention? The BFT protocol remains unselected.
4. How are payment and abuse-control records kept from joining a host-visible workload handle to a tenant account?
5. What per-workload key-delegation format supports multi-device use without exposing a global root or creating linkable device keys? It must use reviewed constructions, not custom cryptography.
6. What compatibility period is required for legacy ciphertext and demo scenarios? No existing workload migration is authorized yet.

## 12. Acceptance criteria before implementation claims

- Node, tenant, device, workload-authority, encryption and platform-admin keys are distinct by purpose and cannot be substituted across roles.
- Hosts do not receive Tenant ID, root public key, global device certificate, owner recovery material or workload DEK for storage-only operations; they see only workload-scoped authority keys.
- Every workload operation is owner-authorized, manifest-bound, replay-protected and durably versioned.
- A replica cannot decrypt data merely because it stores or replicates it.
- Standard host visibility is disclosed; Preferred fallback is explicit; Confidential fails closed before key release.
- Root recovery and device revocation work without platform escrow and are tested on Windows and Linux.
- Replica split-brain claims are backed by the selected malicious-node protocol, not a local store or scheduler boolean.
- Tests and audits validate actual call paths. Structures, comments and design documents alone do not prove implementation.

### Проверка публичного DHTI v2

Команда `cargo run --locked --bin dh-owner -- verify-descriptor <файл>` проверяет
формат, самоподпись и fingerprint публичного descriptor и выводит fingerprint.
Для автоматической сверки добавьте после пути параметр
`--expect-fingerprint <32 hex-цифры>`. Возьмите ожидаемое значение из ранее
сохранённой доверенной копии владельца. Несовпадение завершает команду с ошибкой.
Модули восстановления и вывода ключей собраны в отдельной цели Cargo
`dh-owner`. Хранилище секретов и авторизованный IPC остаются отдельными этапами.


### Experimental owner-local key checkpoints

DHKR v1 is a fixed 122-byte owner-local record: ASCII DHKR and big-endian u16 version 1 (6 bytes), 16-byte DHTI descriptor fingerprint, 32-byte Workload ID, big-endian u32 key epoch, 32-byte BLAKE3 hash of the complete DHWS envelope, and 32-byte BLAKE3 hash of the preceding DHKR record (zero only at epoch 1). The canonical filename is lowercase hexadecimal fingerprint, hyphen, hexadecimal workload ID, hyphen, eight hexadecimal epoch digits, and .dhkr. A checkpoint is pinned by BLAKE3 of its exact bytes; it is not independently signed and does not establish freshness without a trusted external current epoch and hash. Initial registration requires the previously pinned envelope and successful owner signature and HPKE verification before exclusive publication in a private registry directory. Lookup requires an explicit expected checkpoint epoch/hash, verifies exact bytes and descriptor/workload/epoch scope, then uses the stored envelope hash with the existing envelope verification path. The file format is owner-local, not a P2P protocol. No automatic trust bootstrap, directory scanning for newest records, deletion, or production successor activation is permitted. Tests exercise successor construction (exactly next epoch, new envelope hash, previous checkpoint hash), not an active rotation protocol. Independent freshness storage, actual ciphertext re-encryption, replica commitments, and atomic activation remain open.


### Prepared key rotation (experimental)

DHRT v1 is a fixed 427-byte record: ASCII DHRT + big-endian u16 version 1 (6 bytes), proposed DHKR successor (122 bytes), next signed DHWS envelope (235 bytes), and Ed25519 signature (64 bytes) of the current epoch workload authority. The signature transcript is ASCII DecentralHost/OwnerRotation/prepare/v1 followed by NUL, Workload ID (32 bytes), current epoch (big-endian u32), and the preceding 363 package bytes. This domain is distinct from envelope and RPC signatures. Verification recomputes the exact successor from the independently pinned current checkpoint and next envelope hash, checks the old signature, verifies the next envelope with the derived next-epoch authority, and opens both envelopes for the same trusted workload/profile/manifest context to confirm the DEK changed. The single package uses exclusive private-file publication. No activation, ciphertext migration, host release or modification of the current registry occurs. The package is a proposal, not proof of freshness or replica commitment. Competing preparations, old pins and interrupted publication require a future authoritative transaction; do not activate by scanning files. Actual rotation commit, data re-encryption and distributed fencing remain open.


### Experimental owner data records

DHDR v1 is a separate owner-side prototype, not a replacement for SealedWorkload. AAD is the entire fixed 200-byte header: magic/version (6), workload ID (32), key epoch (u64 BE), profile (u8: 0/1/2), manifest hash (32), kind (u8: payload=1/state=2), sequence (u64 BE), record ID (32), exact DHWS hash (32), random salt (32), random nonce (12), plaintext length (u32 BE). Ciphertext follows with the 16-byte AEAD tag. Plaintext is limited to 16 MiB. HKDF-SHA256 extracts with the random salt and expands one block using the domain DecentralHost/OwnerData/record-key/v1 followed by NUL and the first 152 header bytes; ChaCha20-Poly1305 uses the derived key and random nonce. A fresh salt and nonce are required for every seal; no deterministic nonce reuse. Plaintext buffers are zeroized on drop; complete process-memory isolation is not established. Staging requires the independently pinned source record and DHRT package hashes, validates both epoch-scoped envelopes and the proposed successor, then re-encrypts the same logical record and sequence with the new DEK and envelope hash. Output uses no-overwrite private publication; source data and current registry remain unchanged. No legacy conversion, data completeness proof, authoritative activation, replication or automatic recovery is enabled.


### Experimental signed rotation inventory

DHRI v1 is an owner-local report, not a commit certificate. Its fixed 243-byte header is DHRI + u16 BE version 1 (6), workload ID (32), old key epoch (u64 BE), six 32-byte hashes (current DHKR, DHRT package, exact source inventory JSON, old DHWS, next DHWS, manifest), profile (u8 0/1/2), and count (u32 BE). Each 105-byte entry is record ID (32), kind (u8 payload=1/state=2), sequence (u64 BE), source ciphertext hash (32), staged ciphertext hash (32), sorted by raw record ID. The final 64-byte Ed25519 signature uses the old workload authority over ASCII DecentralHost/OwnerRotation/inventory/v1, NUL, workload ID, old epoch u32 BE, and the complete header/entries. The owner accepts only an independently pinned source inventory (strict version-1 JSON, max 256 KiB and 1024 unique nonzero record IDs), independently pinned prepared package, and trusted current key checkpoint. Both records are authenticated in their exact DHDR contexts and decrypted plaintexts must match before signing. Verification reconstructs the report from the same pinned inputs and checks the signature. Publication is exclusive; no files or active checkpoints are changed. This does not prove that the source inventory covers every live record, that writes were frozen, that all replicas have committed, or that files remain unchanged after inspection. Future activation must independently verify a consistent snapshot, exact report/ciphertext hashes, freshness and replica commitments. No activation is enabled.
