# Tenant-selected workload privacy profiles

DecentralHost stores privacy requirements on each sealed workload. A tenant chooses the profile independently for every product or workload; the host operator configures only the minimum policy accepted by that host.

## Profiles

| Profile | Hardware attestation | Placement behavior |
| --- | --- | --- |
| `standard` | Not required by the tenant | Broadest host compatibility, subject to the host operator's admission policy |
| `preferred` | Preferred, not mandatory | Prefer attested peers; permit a non-attested fallback when the tenant has not selected strict confidentiality |
| `confidential` | Required | Only peers with successfully verified hardware-backed attestation may receive the workload; missing, invalid, expired, or unsupported evidence must never downgrade it |

The default for newly created workloads and older serialized workload records is `standard`, preserving compatibility.

## Policy precedence

The effective admission requirement is the stricter of:
1. the tenant's workload privacy profile; and
2. the host operator's configured `DECENTRALHOST_TEE_POLICY`.

A host may reject a workload because its own policy is stricter, but it cannot weaken a tenant's `confidential` requirement. The tenant's choice is carried inside the sealed workload and authenticated as AEAD associated data, so changing the profile after encryption breaks authentication.

## Tenant dashboard

The tenant deployment form exposes the privacy choice separately from the product type (web app, bot/parser, or AI workload). The same product can therefore be deployed with different privacy requirements without changing its execution mode.

## Rust API

Use `SealedWorkload::seal_with_privacy_profile(..., PrivacyProfile::Standard, ...)`, `PrivacyProfile::Preferred`, or `PrivacyProfile::Confidential` when creating a workload. Existing `seal_for_tenant` and `seal_with_capabilities` calls continue to create `standard` workloads.

## Current implementation boundary

This is policy plumbing and fail-closed routing, not production TEE attestation. The current P2P response contains no quote, and `UnavailableVerifier` rejects all evidence. Consequently, `confidential` workloads remain pending or are rejected until a real platform collector and verifier are integrated. The implementation must not claim that a host is confidential merely because it runs Windows, Linux, TPM, Secure Boot, or a TEE-capable CPU.

CPU TEE attestation does not automatically protect GPU execution or GPU memory. Confidential GPU workloads need a separately verified GPU isolation/attestation path; until then, they must not be advertised as confidentially protected by CPU TEE alone.
