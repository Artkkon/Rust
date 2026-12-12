# CometBFT engine smoke results

See the [lab procedure](cometbft-smoke-lab.md) and
[control plane ADR](adr-cometbft-replica-control.md).

## Windows amd64 — 2026-12-12

The operator reported exit code 0 for the
[smoke script](../scripts/cometbft-smoke.py) at revision
`8b8a094df37d74fe254d3832df3001d2004df329`.
Reported environment: Python 3.12.4, Go 1.27.4 and CometBFT module
v0.38.27 (executable version string 0.38.26).

Evidence available for this entry is the operator report. The final
console output and node logs were not independently reviewed. No block
heights, hashes or measured stall duration are recorded.

The script checks five-validator progress, a synthetic transaction with
four validators, a bounded pause with three, then restart and catch-up.
These are checks of the upstream example KV application over local RPC.
The result establishes no DH membership change, writer activation,
independent signature verification or cross-machine fault tolerance.

## Ubuntu amd64 — 2026-12-12

The operator supplied the terminal transcript for Python 3.14.4,
Go 1.26.8 and CometBFT module v0.38.27 (version string 0.38.26).
The script was transferred separately from the Windows checkout.
Its CRLF copy passed SHA-256 verification before execution
(`3d4b84cf6b494d511ff9fbe0db789b92d805c39c40d4466a579da7500ed27796`).
The corresponding Git blob at the Windows revision above is
`e4695f7be80827552f43f0aaa42ef2498b4ca886`.

| Running validators | Observations from local RPC |
| --- | --- |
| 5 | Common block ID at height 3 |
| 4 | Progress to 6, synthetic transaction at 7 and successful reads on all four |
| 3 | Height stayed at 8 during the bounded observation window |
| 4, then 5 | Common block ID at 11 with four, then at 14 with five. All five returned the synthetic value. |

All four checks printed PASS. The script reported stopping all five
processes and printed `LAB SUCCESS: upstream engine smoke only`.
Exit code was 0. Evidence is limited to the supplied transcript.
Five processes shared one host. The bounded pause does not establish
Byzantine safety. Neither run tested DH authorization, independent
commit verification, state proofs or failover at a database write boundary.

## Linux prerequisites for future experiments

Check the target as an ordinary user before selecting an online or
offline setup. This inventory does not start validators or run a
discovered CometBFT executable.

```bash
uname -m
python3 --version
if command -v go >/dev/null; then GOTOOLCHAIN=local go version; else echo "Go missing from PATH"; fi
command -v cometbft || echo "CometBFT missing from PATH"
if test -f "$HOME/go/bin/cometbft"; then echo "Found ~/go/bin/cometbft"; fi
```

Use Python 3.8+, Go on PATH for build metadata inspection, and a
separately verified Linux build of the same pinned module. Follow the
lab procedure with a fresh directory. Record the revision, versions,
exit code and available PASS and LAB SUCCESS lines. Keep validator
directories, private keys and machine-specific paths off GitHub.
