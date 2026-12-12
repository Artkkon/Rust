# CometBFT engine smoke lab (no DecentralHost activation)

Run from the repository root with Python 3.8+, Go (on PATH), and a
separately built upstream CometBFT v0.38.27 executable. Use the module
installation command (network access and a supported Go toolchain required):

    go install github.com/cometbft/cometbft/cmd/cometbft@v0.38.27

The lab requires module-version metadata from this pinned installation.
On Windows, for example:

    py -3 scripts/cometbft-smoke.py --exe "C:\path\to\cometbft.exe"

On Linux:

    python3 scripts/cometbft-smoke.py --exe "$HOME/go/bin/cometbft"

Build instructions are upstream:
https://github.com/cometbft/cometbft/tree/v0.38.27
Use the pinned module/tag with a supported Go toolchain; verify origin and
integrity, do not download and execute arbitrary binaries. The script does
not install software, modify firewall settings, or access the DH lab.
It checks the module path and exact pinned version using `go version -m`,
and accepts the v0.38.26 fallback version string still present in the
v0.38.27 source. These metadata checks do not authenticate a malicious
binary. Use the Go module checksum verification and trusted toolchain;
review upstream provenance. Do not run elevated.

Five fresh validator directories and logs are created under a random
DH-CometBFT-Lab-* directory in LOCALAPPDATA (Windows) or the user's home
(Linux). Never upload the directory: it contains disposable private keys.
Only loopback TCP ports 28656–28660 (P2P) and 28670–28674 (RPC) are used.
If those ports are already in use, stop and investigate rather than
terminating unknown processes. No external peers are configured.
Run on a trusted local machine: the example KV application and local
RPC are NOT protected from other local processes.

The script checks common genesis bytes and five unique equal-power
validators, pins genesis SHA256 in each process, and tests:
- all five advance and report the same commit at an observed height;
- stop node4, four advance and commit a unique synthetic KV transaction;
- stop node3, three remain responsive and do not advance for a bounded
  observation interval after an initial settling period;
- restart node3, observe progress, then restart node4 and verify catch-up,
  common commit and the synthetic value on all five.

Shutdown is limited to child processes started by the script. On Windows
termination may be abrupt; no existing process or data is deleted.
Keep the printed directory and logs on success or failure. Never restart
a failed experiment by resetting any generated validator state; start
a separate fresh lab instead. No external availability claim follows.

A successful run ends with `LAB SUCCESS: upstream engine smoke only`.
Failure returns nonzero. This uses trusted local RPC observations, not
independent verification of commit signatures or state proofs. A short
stall is not a proof of permanent safety. Five processes on one machine
are not five independent failure domains. No real DH evidence, membership
transition, fencing, activation, distributed DH state or financial
authorization is tested. The actual Rust ABCI application is future work.
