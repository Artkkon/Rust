# CPU TEE provider integration plan

Status: accepted design for the next implementation stage
Branch: `feat/tee-node-admission-foundation`

## Goals

Implement real evidence collection and verification without treating platform detection or report parsing as proof of trust. The first targets are AMD SEV-SNP and Intel TDX; Intel SGX can reuse the Intel DCAP verification path. Arm CCA remains an explicit future adapter.

A node is admitted under `required` only after all of the following succeed:

1. The evidence format is identified by an authenticated/allow-listed platform provider, not by an untrusted caller-supplied label alone.
2. The report signature and vendor certificate chain validate to pinned vendor roots.
3. Revocation and collateral freshness are checked.
4. TCB status meets the configured minimum policy; revoked, out-of-date, and unsupported states fail closed unless a narrowly documented policy explicitly permits them.
5. The report-data field cryptographically binds the live challenge (nonce and peer identity).
6. The attested measurement matches the expected host agent / runtime policy. Workload-specific measurements must be checked before claiming workload confidentiality or integrity.

## Evidence collection

Use the Linux configfs TSM report ABI as the initial guest-side collection interface where available:

- `inblob`: up to 64 bytes of caller data; use it for the challenge binding.
- `outblob`: provider-specific signed report.
- `auxblob`: optional provider collateral (for example, the SEV-SNP certificate table).
- `provider`: provider identifier used to select a strict parser.

The ABI is provider-specific at the output boundary. Never infer the platform from CPU flags alone, and never pass an unrecognized provider blob to a different platform verifier. Collection must use an isolated report instance per request and enforce size limits on every returned blob.

If configfs TSM is unavailable, the provider reports “unsupported”; it must not fabricate evidence or silently downgrade a `required` policy.

## Verification adapters

### Intel TDX and SGX

Evaluate `dcap-qvl` as the first Rust-native DCAP backend. It documents support for SGX and TDX, quote verification, PCCS collateral retrieval, and offline verification. Before production use, pin a reviewed version and explicitly configure the collateral source, trust roots, network timeouts, collateral cache, revocation behavior, and accepted TCB states. A successful signature check alone is not sufficient.

### AMD SEV-SNP

Evaluate the maintained `sev` Rust crate with its cryptographic verification feature, and compare it with the Microsoft TEE Attestation Verification library. The adapter must validate the report signature, VCEK/VLEK-to-ASK/ARK chain, chip identity and TCB extensions, collateral validity/revocation, report-data binding, and the deployment's measurement policy. Parsing a report is not verification.

### Arm CCA

Keep the platform enum and provider interface extensible, but do not claim support until a RMM token verifier, trust-anchor lifecycle, revocation/freshness policy, and measurement appraisal are implemented and covered by fixtures.

## Internal interface boundaries

Keep collection separate from verification:

- Collector: receives a live `AttestationBinding`, obtains a fresh hardware report, and returns opaque evidence.
- Verifier: accepts only evidence plus the expected binding and appraisal policy; it returns authenticated claims only after all cryptographic and policy checks.
- Admission: consumes a challenge once, invokes the verifier, and records the verified platform, measurement, TCB state, and verifier identity.

The peer identity must be included in the report-data binding. The collector must not be trusted to assert that binding: the verifier extracts report data from the signed quote and compares it with the expected value.

## Required test matrix

Hardware-free tests must use known-good vendor fixtures and negative fixtures, and must cover:

- valid quote + valid collateral + expected report data;
- modified quote/signature;
- wrong nonce and wrong peer identity;
- expired collateral and revoked certificates;
- TCB downgrade / revoked / out-of-date status;
- wrong platform/provider identifier;
- unexpected measurement;
- oversized and malformed quote/collateral;
- stale or replayed challenge.

Mock verifiers may test admission plumbing only. They must never be described as hardware-attestation tests. Hardware-in-the-loop tests are a separate CI tier and must report which platform was actually exercised.

## Current implementation boundary

The existing `UnavailableVerifier` remains the only production verifier until a real adapter passes the above checks. The current P2P probe still returns no evidence. Consequently, `required` must continue to reject peers, while `preferred` may retain its documented compatibility fallback. Do not change these semantics merely to make a demo pass.

## Research references

- Linux configfs TSM ABI: https://www.kernel.org/doc/html/next/admin-guide/abi-testing-files.html
- Linux configfs TSM input/output and provider-specific blobs: https://code.googlesource.com/linux/torvalds/linux/+/826c484166f0f74bd8fc09220f99dc937c9297cf/Documentation/ABI/testing/configfs-tsm
- Intel SGX/TDX DCAP verifier crate: https://docs.rs/dcap-qvl/latest/dcap_qvl/
- AMD SEV-SNP guest API crate and trust-boundary notes: https://docs.rs/sev-snp/latest/sev_snp/
- Microsoft TEE Attestation Verification: https://github.com/microsoft/TEE-Attestation-Verification
