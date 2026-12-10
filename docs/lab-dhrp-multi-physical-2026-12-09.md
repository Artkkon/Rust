# Physical multi-replica storage and recovery validation

**Experiment:** 2026-12-09, private LAN, three physical computers.

**Tested source revision:** `5c6180338a630a2078c97a4cc3334966bcf06b65` on `feat/multi-replica-foundation`.

## Setup

- Windows owner with the existing DHTI recovery identity and a new workload, key epoch 1, replica epoch 1, Standard laboratory profile.
- Ubuntu storage replica with its existing pinned systemd encrypted credential identity.
- Separate Windows storage replica with a new pinned user-scoped DPAPI identity.
- The same 39-byte test WASM was sealed locally into a new 255-byte DHDR. The laboratory manifest hash was synthetic.
- Explicit private IPv4 endpoints and temporary source-restricted firewall rules; no public listeners, routing service or TEE execution used.
- Windows owner automated test result: 169 owner + 249 node + 4 + 8 = 430 passed, zero failed. Ubuntu offline build and protected identity check succeeded; the operator reported completing the Ubuntu build/test step but the detailed Ubuntu test counts were not retained in the transcript. The second Windows host built the node and owner executables.

## Observed results

1. A common signed two-member DHRM roster was issued, with separate independently retained per-target ticket hashes and distinct signed initial operations and grants.
2. The owner sent the exact encrypted record sequentially using `demo-dhrp-multi-send` and the protected multi-replica receivers. Both transfers returned verified DHRC acknowledgements. The owner printed `DHRP multi-replica batch complete: 2/2 exact signed historical acknowledgements.`
3. A separate owner process ran `demo-dhrp-multi-verify` over the saved tickets, operations, grants, receipts, and original ciphertext with independently supplied pins. It reported `Verified historical DHRC acknowledgements: 2/2`.
4. The operator shut down the Ubuntu machine. With the second Windows host selected explicitly, the owner ran `demo-dhrf-multi-fetch` and the host ran `demo-dhrf-multi-serve-pinned` with the original second target ticket, its pin, common roster pin and a fresh client PeerId.
5. The owner reported `DHRF retrieval complete: 255 bytes` with the exact originally approved BLAKE3 hash, and published a new private returned.dhdr file.
6. `open-owner-payload` authenticated and decrypted that returned record into a new private WASM file. Windows binary comparison (`fc.exe /b`) found no differences for either the original versus returned DHDR or the original versus restored WASM. The original and restored plaintext SHA-256 values were identical.

The second Windows host's temporary firewall rule was removed after the experiment. Ubuntu was already powered off; its temporary runtime nftables rule should be checked on the next boot. Local evidence and protected identities were retained. No private paths, host identifiers, recovery material, or per-workload pins are published here.

## Limits

This is operator-reported physical laboratory evidence, not an independent audit. The original ciphertext remained on the owner computer; the retrieval path received and verified the network response into a new directory. No test of total owner device loss, prolonged storage retention, power-loss durability, automatic replica selection/replacement, replica epoch transition, distributed quorum, split-brain prevention, application execution, GPU execution, or confidential key release was performed. The successful recovery was explicitly selected and manually approved. A signed historical receipt is not a live availability guarantee. The Ubuntu shutdown was operator-controlled, not an uncontrolled crash.

## Next development boundary

Safe repair of a degraded replica set must distinguish missing observations from proven failures. A proposed replacement must be bound to the exact independently pinned current membership and payload state, pass placement policy, receive only narrowly authorized encrypted data, and provide verifiable readiness before any separately authorized activation. Existing DHMT membership transitions are signed proposals/local journal primitives, not distributed activation. Do not silently create a competing epoch-one roster, treat a timeout as a revocation, release execution keys, or change writer ownership based on historical receipts. Start with read-only planning and rejection tests; keep activation disabled until its safety conditions are defined and tested.
