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

## Linux — pending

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
