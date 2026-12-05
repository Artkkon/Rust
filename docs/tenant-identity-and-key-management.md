# Tenant identity and cryptographic key management

**Status:** owner-approved architectural baseline; not an implementation specification or authorization to change code or wire protocols.
**Scope:** tenant identity, workload authorization, key custody, replica permissions, execution-key release, privacy and staged compatibility.
**Normative project requirements:** [`PROJECT_VISION.md`](../PROJECT_VISION.md), especially sections 4–6, 9 and 11.

## 1. Decisions recorded

The following are accepted as the design baseline:

- Node Identity, Tenant Identity and workload keys are different roles and use different key material.
- Ed25519 is used for signatures. X25519 is used only through a reviewed key-encapsulation construction, not as a signature key.
- Every workload has its own random data-encryption key (DEK).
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

The current worktree now contains an isolated owner-side foundation in
[`src/tenant_identity.rs`](../src/tenant_identity.rs): it generates an
independent random Tenant ID and Ed25519 root key and issues a versioned,
domain-separated signed descriptor. The descriptor can be verified and
serialized for a future owner-controlled recovery package. This code is not
connected to P2P, workload execution, or host-visible metadata. It does not
implement protected persistence, mnemonic recovery, root rotation, device
enrollment, workload authorization, or workload key envelopes. The root key
exists only in process memory for now. Its tests are source-level additions;
they are not reported as passing until the Rust test toolchain runs them.

## 2. Current implementation boundary

The current code has a node Ed25519 key converted to a libp2p keypair in [`src/identity.rs`](../src/identity.rs) and [`src/main.rs`](../src/main.rs). P2P uses libp2p Noise and derives the PeerId from that keypair in [`src/p2p.rs`](../src/p2p.rs). This remains node transport identity only.

Tenant Identity and owner-signed workload authorization are not implemented in the P2P execution path. `SealedWorkload` in [`src/workload.rs`](../src/workload.rs) uses ChaCha20-Poly1305, while P2P demo paths still contain `[42u8; 32]` and `epoch-1`. The P2P request enum has deploy, fetch and state-sync requests, but those requests do not carry the proposed tenant authorization envelope. The current state update applies a greater sequence number; it does not verify owner or replica authority.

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

Keys derived from recovery material must use a reviewed KDF with separate, versioned domain labels for each purpose. Device and workload DEKs are generated independently with OS cryptographic randomness; they are not all derived directly from one mnemonic. Exact derivation paths and algorithms require cryptographic review before implementation.

### 3.2 Tenant ID registration and root rotation

An owner-only, versioned `TenantIdentityDescriptor` binds the random Tenant ID to the current root public key. The descriptor is signed by that root key and stored in the owner's encrypted identity vault and recovery package. It is not published to hosts, DHT records, replica metadata or telemetry.

A root transition keeps Tenant ID unchanged and contains the old and new root public keys, a monotonically increasing identity epoch, and signatures proving continuity. The transition updates owner-controlled identity state and device authorizations. It must not create a public directory mapping Tenant IDs to root keys.

The recovery package must preserve the descriptor as well as the seed-derived secret. Otherwise, a seed phrase alone cannot reconstruct a separately random Tenant ID. The exact backup presentation (phrase plus descriptor, or an owner-encrypted recovery file) remains a product decision; the platform must not hold either item.

### 3.3 Keeping the tenant private from hosts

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

Tests cover restore on Windows and Linux, root-signed enrollment, invalid and revoked devices, root transition, encrypted local key storage, owner-only recovery, incorrect passphrase and absence of secrets in logs or network messages.

## 9. DHON and metadata minimization

DHON must not receive or route on a global Tenant ID. The client presents workload-scoped capabilities or opaque handles, not root public keys, global account IDs or cross-workload device credentials. Discovery identifiers should be independently scoped per workload and rotated when authority changes.

Even with these controls, a host sees the workload it executes, its resource declaration and local traffic patterns. Direct libp2p addresses, stable client PeerIds, timing, payment metadata and logs can still correlate activity. The current P2P implementation is not DHON and does not conceal these signals. Any DHON integration must be designed independently of tenant authorization, must not depend on Tor, and must not claim anonymity before protocol and leak reviews.

## 10. Compatibility and staged work

This proposal does not authorize changes to current code formats. It preserves ChaCha20-Poly1305 as the existing encryption mechanism and makes no decision to remove legacy v1 support or migrate stored workloads. The test key `[42u8; 32]` remains a known implementation gap; removing it from executable paths is a later, separately planned change. Demo behavior must have a dedicated random demo identity/key provider and must not become a production fallback.

Suggested stages, each requiring its own plan and review:

1. **Identity and threat-model specification:** settle the open questions below and review the data/metadata flows. No source changes.
2. **Types and test vectors:** incrementally define tenant descriptor, device authorization and workload-scoped identities without changing live RPC behavior. The owner-side tenant descriptor, a root-signed owner-only device enrollment proof, random workload-scoped IDs and authority keys, negative tests, and a descriptor known-answer vector are implemented and tested. These types are not wired into RPCs; device authorization does not provide revocation freshness, and workload signatures do not yet define the canonical operation schema or replay state. Platform-independent recovery tests remain outstanding.
3. **Owner vault and recovery:** BIP-39 24-word phrase generation, English phrase validation, standard mnemonic-to-seed conversion, and known-answer tests are implemented as isolated primitives with zeroization enabled. These primitives are not yet connected to Tenant Identity key derivation or a recovery package. The seed-to-key derivation path, recovery package contents, platform-protected local storage for Windows and Linux, device enrollment and owner-only restore remain unimplemented and require review. Test the completed vault on both platforms.
4. **Workload key envelope:** a random 256-bit DEK primitive binds key material to a Workload ID and epoch, zeroizes the DEK on drop, and provides an in-memory rotation primitive that preserves the prior key for re-encryption. An additive fixed-width owner envelope now wraps the DEK with RFC 9180 HPKE using X25519/HKDF-SHA-256/ChaCha20-Poly1305 and authenticates workload ID, key epoch, privacy profile, manifest hash, format version and suite as context. It has round-trip and negative tests. Owner key persistence, recovery, durable/atomic rotation, a connection to existing ciphertext storage, and execution-key delivery are still unimplemented. Existing ChaCha mechanism and v1 decoding remain unchanged pending an explicit compatibility plan.
5. **Authorization adapter:** introduce owner-signed operations and replay state behind a versioned compatibility boundary. Do not rewrite all network messages at once. Test old demo/test scenarios and rejection paths.
6. **Replica enforcement:** select and approve a malicious-node consensus/fencing design before connecting ReplicaSetStore and scheduler plans to P2P commits.
7. **TEE release:** only after a real verifier, measured execution boundary and independent review are available. Confidential release stays disabled until then.
8. **Legacy/test-key handling:** separately plan test fixture isolation, random demo provisioning and any v1 workload migration. No migration or removal of legacy encryption is authorized by this document.

## 11. Open decisions

1. How is the random Tenant ID descriptor represented in the owner recovery package so the recovery phrase can restore identity without a public registry?
2. What freshness window and offline behavior are acceptable for device and workload-key revocation?
3. Which Windows and Linux TEE platforms and measured execution agents are in the first supported set?
4. What malicious-replica model, quorum size, availability tradeoff and storage economics should govern split-brain prevention? The BFT protocol remains unselected.
5. How are payment and abuse-control records kept from joining a host-visible workload handle to a tenant account?
6. What per-workload key-delegation format supports multi-device use without exposing a global root or creating linkable device keys? It must use reviewed constructions, not custom cryptography.
7. What compatibility period is required for legacy ciphertext and demo scenarios? No existing workload migration is authorized yet.

## 12. Acceptance criteria before implementation claims

- Node, tenant, device, workload-authority, encryption and platform-admin keys are distinct by purpose and cannot be substituted across roles.
- Hosts do not receive Tenant ID, root public key, global device certificate, owner recovery material or workload DEK for storage-only operations; they see only workload-scoped authority keys.
- Every workload operation is owner-authorized, manifest-bound, replay-protected and durably versioned.
- A replica cannot decrypt data merely because it stores or replicates it.
- Standard host visibility is disclosed; Preferred fallback is explicit; Confidential fails closed before key release.
- Root recovery and device revocation work without platform escrow and are tested on Windows and Linux.
- Replica split-brain claims are backed by the selected malicious-node protocol, not a local store or scheduler boolean.
- Tests and audits validate actual call paths. Structures, comments and design documents alone do not prove implementation.
