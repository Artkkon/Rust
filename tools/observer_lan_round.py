"""Run independent connectivity probes or a signed snapshot or fixture repair round."""
import argparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, wait
import ipaddress
from pathlib import Path
import subprocess
import sys
import time


def endpoint(value, *, local=False):
    host, _, port = value.partition(":")
    try:
        ip = ipaddress.IPv4Address(host)
        if port.isascii() and port.isdigit() and 0 < int(port) < 65536:
            if ip == ipaddress.IPv4Address("127.0.0.1"):
                return f"{ip}:{int(port)}"
            if not local and any(ip in ipaddress.ip_network(net) for net in
                                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                return f"{ip}:{int(port)}"
    except ValueError:
        pass
    raise ValueError("expected an explicit private IPv4 address and TCP port")


def seconds(end):
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError("deadline expired")
    return left


def probe(exe, client, slot, addr, end):
    try:
        result = subprocess.run(
            [exe, "probe", client, str(slot), addr], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=seconds(end),
        )
        expected = f"PASS client authenticated observer {slot}".encode()
        if result.returncode or result.stdout.strip() != expected:
            return "UNCONFIRMED"
        return "OK" if time.monotonic() <= end else "TIMEOUT"
    except (TimeoutError, subprocess.TimeoutExpired):
        return "TIMEOUT"


def ready(child):
    line = child.stdout.readline(128).decode("ascii").strip()
    if not line.startswith("READY "):
        raise RuntimeError("local observer failed before READY")
    return endpoint(line[6:], local=True)


def run_round(exe, base, remote, offline=(), snapshot=False, repair=None, gated=False,
              require_remote=False):
    if (gated or require_remote) and (repair is not None or not snapshot or 0 in offline):
        raise ValueError("physical snapshot requires observer 0 and excludes repair")
    children = {}
    addresses = {}
    client = base / "node5"
    if not client.is_dir():
        raise ValueError("missing node5 client directory")
    pool = ThreadPoolExecutor(max_workers=5)
    try:
        setup_end = time.monotonic() + 25
        for slot in range(5):
            if slot in offline:
                continue
            if slot == 0:
                addresses[slot] = endpoint(remote)
                continue
            mode = "observe-once" if snapshot or repair is not None else "serve-once"
            if slot == repair:
                mode = "repair-once"
            children[slot] = subprocess.Popen(
                [exe, mode, base / f"node{slot}", "127.0.0.1:0"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
        startup = {slot: pool.submit(ready, child) for slot, child in children.items()}
        for slot, future in startup.items():
            addresses[slot] = future.result(timeout=seconds(setup_end))
        if len(set(addresses.values())) != len(addresses):
            raise RuntimeError("duplicate endpoint")
        if snapshot or repair is not None:
            # One Rust client owns the challenge, verification and decision.
            args = [addresses.get(slot, "-") for slot in range(5)]
            if gated:
                args[0] = "gated@" + args[0]
            if gated or require_remote:
                op = "confirm-routed" if gated else "confirm"
                result = subprocess.run(
                    [exe, op, client, *args], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, timeout=30,
                )
                sys.stdout.buffer.write(result.stdout)
                sys.stdout.buffer.flush()
                # Four local matches can satisfy Rust even if slot 0 was unreachable.
                # This experiment also requires the designated remote observation.
                if result.returncode:
                    return result.returncode
                if result.stdout.splitlines().count(b"slot0 Match") != 1:
                    route = "gated" if gated else "direct"
                    print(f"INCOMPLETE {route} snapshot: slot0 did not match", file=sys.stderr)
                    return 1
                return 0
            cmd = [exe, "confirm", client] if snapshot else [exe, "repair", client, str(repair)]
            result = subprocess.run([*cmd, *args], stdin=subprocess.DEVNULL,
                                    timeout=30)
            return result.returncode
        end = time.monotonic() + 20
        jobs = {slot: pool.submit(probe, exe, client, slot, addr, end)
                for slot, addr in addresses.items()}
        wait(jobs.values(), timeout=seconds(end))
        statuses = ["OFFLINE"] * 5
        for slot, job in jobs.items():
            statuses[slot] = job.result() if job.done() else "TIMEOUT"
        for slot, child in children.items():
            if statuses[slot] != "OK":
                continue
            try:
                code = child.wait(timeout=seconds(end))
                expected = f"PASS observer {slot} authenticated client".encode()
                if code or child.stdout.read(128).strip() != expected:
                    statuses[slot] = "UNCONFIRMED"
            except (TimeoutError, subprocess.TimeoutExpired):
                statuses[slot] = "TIMEOUT"
        return statuses
    finally:
        # A failed startup or probe must leave no local listener behind.
        for child in children.values():
            if child.poll() is None:
                child.kill()
            child.wait()
        pool.shutdown(wait=True, cancel_futures=True)
        for child in children.values():
            child.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("observer0", help="observer 0 or gated relay client IPv4:port")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--repair", type=int, choices=range(5), help="repair one synthetic v1 sample")
    mode.add_argument("--snapshot", action="store_true", help="compare signed replica.lab snapshots")
    mode.add_argument("--snapshot-direct", action="store_true",
                      help="require a direct match from slot 0 and a confirmed round")
    mode.add_argument("--snapshot-gated", action="store_true",
                      help="require slot 0 via a snapshot relay and a confirmed round")
    parser.add_argument("--offline", nargs="+", type=int, choices=range(5), default=[])
    args = parser.parse_args()
    physical = args.snapshot_direct or args.snapshot_gated
    if physical and 0 in args.offline:
        parser.error("physical snapshot requires observer 0")
    if args.repair is not None and args.offline:
        parser.error("repair requires all five observers")
    if len(set(args.offline)) != len(args.offline):
        parser.error("duplicate offline slot")
    try:
        statuses = run_round(args.binary.resolve(strict=True), args.base.resolve(strict=True),
                             endpoint(args.observer0), args.offline,
                             snapshot=args.snapshot or physical, repair=args.repair,
                             gated=args.snapshot_gated, require_remote=physical)
        if args.snapshot or physical or args.repair is not None:
            return statuses
    except (OSError, ValueError, RuntimeError, FutureTimeout, subprocess.TimeoutExpired) as error:
        print(f"Setup failed: {error}", file=sys.stderr)
        return 2
    for slot, status in enumerate(statuses):
        print(f"slot{slot} {status}")
    count = statuses.count("OK")
    label = "PASS" if count == 5 else "DEGRADED" if count == 4 else "FAIL"
    print(f"{label} authenticated connectivity {count}/5")
    return 0 if count >= 4 else 1


if __name__ == "__main__":
    sys.exit(main())
