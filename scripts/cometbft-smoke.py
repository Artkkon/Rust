#!/usr/bin/env python3
"""Disposable loopback-only CometBFT experiment; never use real DH data."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

VERSION = "0.38.27"
N = 5
P2P = 28656
RPC = 28670
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def wait_for(label, check, timeout=120):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (OSError, ValueError) as exc:
            last = exc
        time.sleep(0.5)
    raise RuntimeError(f"timeout: {label}; last transport error: {last}")


class Lab:
    def __init__(self, exe):
        self.exe = exe
        # Do not let inherited CometBFT/Tendermint environment override
        # configuration, home or endpoints. No external peers or proxy.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.upper().startswith(("CMT", "TM_", "TMHOME"))}
        parent = Path(os.environ["LOCALAPPDATA"]) if os.name == "nt" else Path.home()
        self.root = Path(tempfile.mkdtemp(prefix="DH-CometBFT-Lab-", dir=str(parent)))
        self.nodes = self.root / "nodes"
        self.processes = {}
        self.starts = [0] * N
        print(f"KEEP LAB (private keys; do not share): {self.root}", flush=True)

    def home(self, i):
        return self.nodes / f"node{i}"

    def command(self, *args):
        return subprocess.check_output([str(self.exe), *map(str, args)],
                                       cwd=self.root, env=self.env,
                                       timeout=60, text=True).strip()

    def initialize(self):
        go = shutil.which("go")
        require(go, "Go is required to inspect pinned module build metadata")
        info = subprocess.check_output([go, "version", "-m", str(self.exe)],
                                       cwd=self.root, env=self.env,
                                       timeout=30, text=True)
        modules = [line.split() for line in info.splitlines()
                   if line.strip().startswith("mod\t")]
        require(len(modules) == 1 and len(modules[0]) == 4 and
                modules[0][1:3] == ["github.com/cometbft/cometbft", "v" + VERSION]
                and modules[0][3].startswith("h1:") and
                not any(line.strip().startswith("=>") for line in info.splitlines()),
                "expected go install of the exact pinned CometBFT module, without replacements")
        reported = self.command("version", "--home", self.root / "cli")
        # The v0.38.27 tag still contains the v0.38.26 fallback constant.
        # Neither the displayed version nor module metadata authenticate a
        # malicious binary. Only use an independently trusted build.
        require(reported.split("+", 1)[0] in ("0.38.26", VERSION),
                f"unexpected reported version: {reported}")
        print(f"Module v{VERSION}; reported version {reported}", flush=True)
        # Detect occupied ports without killing any unrelated process.
        sockets = []
        try:
            for port in list(range(P2P, P2P + N)) + list(range(RPC, RPC + N)):
                sock = socket.socket()
                sockets.append(sock)
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.bind(("127.0.0.1", port))
        finally:
            for sock in sockets:
                sock.close()
        self.command("testnet", "--home", self.root / "cli", "--v", N,
                     "--n", 0, "--o", self.nodes, "--populate-persistent-peers=false")
        genesis = (self.home(0) / "config/genesis.json").read_bytes()
        doc = json.loads(genesis)
        validators = doc["validators"]
        require(len(validators) == N and
                len({v["address"] for v in validators}) == N and
                len({v["pub_key"]["value"] for v in validators}) == N and
                all(int(v["power"]) == 1 for v in validators),
                "expected five distinct equal-power validators")
        self.addresses = {v["address"].upper() for v in validators}
        self.chain = doc["chain_id"]
        self.genesis_hash = hashlib.sha256(genesis).hexdigest()
        self.ids = []
        for i in range(N):
            require((self.home(i) / "config/genesis.json").read_bytes() == genesis,
                    "genesis differs across nodes")
            node_id = self.command("show-node-id", "--home", self.home(i))
            require(re.fullmatch(r"[0-9a-f]{40}", node_id), "unexpected node ID")
            self.ids.append(node_id)
        require(len(set(self.ids)) == N, "duplicate P2P identity")
        print(f"Genesis SHA256 {self.genesis_hash}; chain {self.chain}", flush=True)

    def start(self, i):
        require(i not in self.processes, "node already running")
        peers = ",".join(f"{self.ids[j]}@127.0.0.1:{P2P+j}"
                         for j in range(N) if i != j)
        args = ["node", "--home", str(self.home(i)),
                "--genesis_hash", self.genesis_hash,
                "--proxy_app=persistent_kvstore",
                f"--p2p.laddr=tcp://127.0.0.1:{P2P+i}",
                f"--p2p.external-address=127.0.0.1:{P2P+i}",
                f"--p2p.persistent_peers={peers}", "--p2p.seeds=",
                "--p2p.pex=false", "--p2p.seed_mode=false",
                f"--rpc.laddr=tcp://127.0.0.1:{RPC+i}",
                "--rpc.grpc_laddr=", "--rpc.pprof_laddr=", "--rpc.unsafe=false",
                "--priv_validator_laddr=", "--consensus.create_empty_blocks=true"]
        self.starts[i] += 1
        with (self.root / f"node{i}-run{self.starts[i]}.log").open("xb") as log:
            self.processes[i] = subprocess.Popen(
                [str(self.exe), *args], cwd=self.root, env=self.env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        print(f"Started node{i}", flush=True)

    def stop(self, i):
        proc = self.processes[i]
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        del self.processes[i]
        print(f"Stopped node{i}", flush=True)

    def rpc(self, i, method, **params):
        proc = self.processes[i]
        require(proc.poll() is None, f"node{i} exited; inspect its log")
        query = urllib.parse.urlencode(params)
        url = f"http://127.0.0.1:{RPC+i}/{method}?{query}"
        with HTTP.open(url, timeout=20 if method == "broadcast_tx_commit" else 3) as response:
            result = json.load(response)
        require("error" not in result, f"node{i} RPC error: {result.get('error')}")
        return result["result"]

    def height(self, i):
        status = self.rpc(i, "status")
        require(status["node_info"]["network"] == self.chain, "wrong RPC chain")
        require(status["node_info"]["id"] == self.ids[i], "wrong RPC node")
        return int(status["sync_info"]["latest_block_height"])

    def common_height(self, nodes, target):
        def check():
            heights = [self.height(i) for i in nodes]
            return min(heights) if min(heights) >= target else None
        return wait_for(f"all {nodes} reach height {target}", check)

    def common_commit(self, nodes, height):
        hashes = set()
        for i in nodes:
            header_commit = self.rpc(i, "commit", height=height)["signed_header"]
            header = header_commit["header"]
            commit = header_commit["commit"]
            require(header["chain_id"] == self.chain and
                    int(header["height"]) == height and int(commit["height"]) == height,
                    "commit context mismatch")
            # Trusted local RPC diagnostic ONLY. This is not signature
            # verification; flags and addresses are claims from the node.
            signers = {s["validator_address"].upper() for s in commit["signatures"]
                       if int(s["block_id_flag"]) == 2 and s.get("signature")}
            require(len(signers) >= 4 and signers <= self.addresses,
                    "RPC did not report four distinct genesis commit signers")
            block_hash = commit["block_id"]["hash"]
            require(re.fullmatch(r"[0-9A-Fa-f]{64}", block_hash), "invalid block hash")
            hashes.add(block_hash.upper())
        require(len(hashes) == 1, f"conflicting RPC block IDs at {height}")
        print(f"Common commit height {height}, {next(iter(hashes))}", flush=True)

    def value(self, i, key, expected):
        result = self.rpc(i, "abci_query", data="0x" + key.hex())["response"]
        require(int(result.get("code", 0)) == 0, "query failed")
        require(base64.b64decode(result.get("value") or "", validate=True) == expected,
                f"node{i} returned a different synthetic value")

    def run(self):
        self.initialize()
        for i in range(N):
            self.start(i)
        all_nodes = list(range(N))
        h = self.common_height(all_nodes, 3)
        self.common_commit(all_nodes, h)
        print("PASS: five-node progress", flush=True)

        self.stop(4)
        four = [0, 1, 2, 3]
        target = max(self.height(i) for i in four) + 3
        h = self.common_height(four, target)
        self.common_commit(four, h)
        key = ("dh-smoke-" + uuid.uuid4().hex).encode("ascii")
        expected = b"synthetic-only"
        tx = key + b"=" + expected
        result = self.rpc(0, "broadcast_tx_commit", tx="0x" + tx.hex())
        require(int(result["check_tx"].get("code", 0)) == 0 and
                int(result["tx_result"].get("code", 0)) == 0, "synthetic tx rejected")
        tx_height = int(result["height"])
        require(tx_height > h, "unexpected transaction height")
        self.common_height(four, tx_height + 1)
        self.common_commit(four, tx_height)
        for i in four:
            self.value(i, key, expected)
        print("PASS: four-node progress and synthetic transaction", flush=True)

        self.stop(3)
        three = [0, 1, 2]
        # Allow in-flight commit propagation; then sample all live nodes.
        time.sleep(8)
        heights = [self.height(i) for i in three]
        require(len(set(heights)) == 1, "three surviving nodes disagree at settling")
        stalled = heights[0]
        end = time.monotonic() + 15
        while time.monotonic() < end:
            require(all(self.height(i) == stalled for i in three),
                    "height advanced with only three running validators")
            time.sleep(1)
        print(f"PASS: three-node bounded stall at height {stalled}", flush=True)

        self.start(3)
        h = self.common_height(four, stalled + 3)
        self.common_commit(four, h)
        self.start(4)
        h = self.common_height(all_nodes, h + 3)
        self.common_commit(all_nodes, h)
        for i in all_nodes:
            self.value(i, key, expected)
        print("PASS: restart and catch-up", flush=True)

    def close(self):
        errors = []
        for i in list(self.processes):
            try:
                self.stop(i)
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(f"node{i}: {exc}")
        require(not errors, "shutdown incomplete; inspect only lab children: " + "; ".join(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path,
                        help="absolute path to independently verified CometBFT binary")
    args = parser.parse_args()
    require(args.exe.is_absolute() and args.exe.is_file(), "absolute existing --exe required")
    lab = Lab(args.exe.resolve())
    try:
        lab.run()
    finally:
        lab.close()
    print("LAB SUCCESS: upstream engine smoke only", flush=True)


if __name__ == "__main__":
    main()
