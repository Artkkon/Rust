# Tenant-selected workload privacy profiles

DecentralHost stores privacy requirements on each sealed workload. A tenant chooses the profile when creating the workload; the host operator configures only the minimum policy accepted by that host.

## Profiles

| Profile | Hardware attestation | Placement behavior |
| --- | --- | --- |
| `standard` | Not required by the tenant | May use compatible hosts, subject to the host operator's own admission policy |
| `confidential` | Required | May only be sent to a peer whose hardware-backed attestation was successfully verified; a missing, invalid, expired, or unsupported attestation must never downgrade the workload to `standard` |

The default for newly created workloads and older serialized workload records is `standard`, preserving compatibility.

## Policy precedence

The effective admission requirement is the stricter of:
1. the tenant's workload privacy profile; and
2. the host operator's configured `DECENTRALHOST_TEE_POLICY`.

A host may reject a workload because its own policy is stricter, but it cannot weaken a tenant's `confidential` requirement. A tenant's profile is carried with the sealed workload over P2P.

## Rust API

Use `SealedWorkload::seal_with_privacy_profile(..., PrivacyProfile::Standard, ...)` or `PrivacyProfile::Confidential` when creating a workload. Existing `seal_for_tenant` and `seal_with_capabilities` calls continue to create `standard` workloads.

## Current implementation boundary

This is policy plumbing and fail-closed routing, not production TEE attestation. The current P2P response contains no quote, and `UnavailableVerifier` rejects all evidence. Consequently, `confidential` workloads remain pending or are rejected until a real platform collector and verifier are integrated. The implementation must not claim that a host is confidential merely because it runs Windows, Linux, TPM, Secure Boot, or a TEE-capable CPU.

CPU TEE attestation does not automatically protect GPU execution or GPU memory. Confidential GPU workloads need a separately verified GPU isolation/attestation path; until then, they must not be advertised as confidentially protected by CPU TEE alone.

The tenant-facing product creation UI is not connected yet. The Rust workload API now carries the explicit choice; a later tenant console step must expose it without conflating it with the host's own security settings.
