# Physical DHRF recovery validation — 2026-12-09

## Scope and evidence

Tested revision: `800df7893d0b95489d856ac0eb3b0a11e153fc1b` (branch `feat/tee-node-admission-foundation`).

Two independent physical machines on a private IPv4 LAN: Windows 11 owner and Ubuntu replica. This report records the project operator's terminal outputs and observed results, not an independently instrumented security audit. It intentionally omits machine identifiers, addresses, local paths, workload identifiers, recovery material and ticket contents.

| Check | Windows | Ubuntu |
|---|---:|---:|
| Owner unit tests | 149 passed | 146 passed |
| Node unit tests | 241 passed | 244 passed |
| Additional test group | 4 passed | 4 passed |
| Integration tests | 8 passed | 8 passed |
| Total | 402 passed | 402 passed |
| Failures | 0 | 0 |

Both offline locked builds required for the experiment succeeded (owner binary on Windows, node binary on Ubuntu). Compiler warnings remain. The platform-specific test group counts differ; the totals are 804 successful test executions across the two systems, not 804 distinct tests.

## Procedure and observed result

1. Reused the earlier Standard single-replica laboratory workload, replica epoch 1, sequence 1. Its 39-byte WASM payload had been encrypted to a 255-byte DHDR and stored on the Ubuntu replica through DHRP v2, with a signed DHRC retained by the owner.
2. Preserved the existing DHCJ journal and protected node identity. The Ubuntu command ran with its existing encrypted systemd credential, using the original pinned PeerId.
3. Recorded SHA-256 digests of the three existing journal files before retrieval. The owner verified the original independently pinned ticket and DHRC, supplied recovery input locally, checked the current signed envelope and generated a fresh DHRF client identity.
4. Resolved a LAN routing problem: the Windows VPN had selected the local subnet route instead of Wi-Fi. After the local route was restored, the owner-to-replica ping succeeded. A temporary firewall rule restricted IPv4 connections to the laboratory port to the approved client address.
5. The node command `demo-dhrf-serve-pinned` accepted the independently compared original ticket, hash and fresh client PeerId before listening. The owner command `demo-dhrf-fetch` received 255 bytes with the exact originally approved BLAKE3 digest and published `returned.dhdr` in a new private directory. The systemd service reported exit status 0 (SUCCESS). No new upload or storage operation was required for recovery.
6. The owner used `open-owner-payload` with the original context, key envelope and independent checkpoint/ciphertext pins. The recovered WASM was compared against the original using `fc.exe /b`; the reported result was no differences.
7. The three post-retrieval journal SHA-256 digests exactly matched the recorded pre-retrieval digests: the committed DHCJ entry, lock marker and journal marker remained byte-identical. The port check showed no listening socket; the temporary firewall table was already absent at the final cleanup attempt.

The replica process reported 114 ms CPU time and a 3M peak memory value for this one-shot service. The service lifetime included manual approval and waiting for the client; these values are not a throughput or scalability benchmark.

## What this establishes

A successful real-LAN storage and later authenticated retrieval cycle across Windows and Linux, reusing the existing protected replica identity and committed journal, with exact ciphertext verification and owner-side authenticated decryption followed by byte-for-byte plaintext comparison. The retrieval did not modify the bytes of the three observed journal files. By design, the replica storage/fetch path receives ciphertext, not the owner recovery secrets or workload DEK; no packet capture or independent secret-exposure audit was performed.

## What remains unverified

- Five-replica placement, distributed membership/freshness, quorum commitment, writer fencing across nodes, automatic failover and resumed application execution.
- Production TEE admission/key release, Confidential execution, DHON anonymity, GPU workloads and public-network availability.
- Recovery with the original owner payload unavailable, sustained load, larger real payloads, hostile network/host conditions, crash/power-loss durability and long-term retention.

The original plaintext was retained for the final comparison. A signed DHRC is a past storage acknowledgement, not proof of continuous retention. This experiment is an isolated manual laboratory demonstration, not production readiness.
