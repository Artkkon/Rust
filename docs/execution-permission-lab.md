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

Implementation order: canonical codec and signature tests; independent scope checks; durable replay lab; fixed-demo integration only after review. No production changes in this proposal.
