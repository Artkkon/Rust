"""One-host process test of the standalone observer lab. Python 3.9+."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import select
import socket
from pathlib import Path
import subprocess
import sys
import tempfile


def delayed_relay(exe, homes, public, digest, slot):
    children = []

    def launch(*args):
        process = subprocess.Popen(
            [exe, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        children.append(process)
        return process

    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            # Reserve two distinct ports without listening until both retries start.
            with socket.socket() as left, socket.socket() as right:
                left.bind(("127.0.0.1", 0))
                right.bind(("127.0.0.1", 0))
                a = f"127.0.0.1:{left.getsockname()[1]}"
                b = f"127.0.0.1:{right.getsockname()[1]}"
                client = launch("probe-wait", homes[5], str(slot), b)
                observer = launch("join-wait", homes[0], a)
                waiting = [pool.submit(child.stdout.readline) for child in children]
                for line in waiting:
                    if line.result(timeout=15).strip() != "WAITING RELAY":
                        raise RuntimeError("participant failed before waiting")
            relay = launch("relay-gated", a, b, "1", public, digest, "0")
            for child in children:
                child.wait(timeout=20)
                output, err = child.stdout.read(), child.stderr.read()
                if child.returncode != int(slot != 0):
                    raise RuntimeError(f"unexpected delayed status: {output} {err}")
                if child is relay:
                    expected = "ADMISSION_DENIED stage=admit-client" if slot else "SUMMARY forwarded=1 failed=0"
                    if expected not in output:
                        raise RuntimeError(f"unexpected delayed relay: {output}")
                elif (output.count("TCP CONNECTED attempts=") != 1
                      or ("PASS" in output) != (slot == 0) or "WAITING RELAY" in output):
                    raise RuntimeError(f"unexpected participant: {output} {err}")
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()
                child.stdout.close()
                child.stderr.close()


def reject_duplicate_before_dial(run, homes):
    # The final gated endpoint duplicates the first direct endpoint.
    # No earlier slot may start dialing while the list is still being parsed.
    listeners = []
    before = [(home / "replica.lab").read_bytes() for home in homes]
    try:
        for _ in range(4):
            listener = socket.socket()
            listeners.append(listener)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
        addrs = [f"127.0.0.1:{s.getsockname()[1]}" for s in listeners]
        addrs[1] = "gated@" + addrs[1]
        output = run("confirm-routed", homes[5], *addrs, "gated@" + addrs[0], expected=1)
        if output or select.select(listeners, [], [], 0.2)[0]:
            raise RuntimeError("invalid final route produced output or contacted a peer")
        if before != [(home / "replica.lab").read_bytes() for home in homes]:
            raise RuntimeError("rejected routes changed a sample")
    finally:
        for listener in listeners:
            listener.close()
    print("PASS duplicate final route rejected before any direct or gated dial")


def snapshot_observer_retry(exe, homes, public, digest, run):
    """One relay process, two independent admissions on the same listeners."""
    before = [(home / "replica.lab").read_bytes() for home in homes]
    expected = f"slot0 version=1 SHA256 {hashlib.sha256(before[0]).hexdigest()}"
    children = []

    def start(*args):
        child = subprocess.Popen(
            [exe, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        children.append(child)
        return child

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            relay = start("relay-snapshot-gated", "127.0.0.1:0", "127.0.0.1:0",
                          "2", public, digest, "0")

            def line():
                return pool.submit(relay.stdout.readline).result(timeout=10).strip()

            ready, left, right = line().split()
            if ready != "READY" or line() != "ROUND 1/2 WAITING OBSERVER":
                raise RuntimeError("snapshot relay did not start")
            if run("snapshot-join-gated", homes[1], left, expected=1):
                raise RuntimeError("rejected observer produced output")
            denial = "ROUND 1/2 FAILED ADMISSION_DENIED stage=admit-observer (invalid role proof)"
            if line() != denial or line() != "ROUND 2/2 WAITING OBSERVER":
                raise RuntimeError("wrong observer was not rejected before client admission")

            observer = start("snapshot-join-gated", homes[0], left)
            if line() != "WAITING CLIENT":
                raise RuntimeError("correct observer was not admitted")
            verified = run("snapshot-inspect-gated", homes[5], "0", right)
            output, err = observer.communicate(timeout=10)
            if (observer.returncode or output.strip() != f"SIGNED {expected}"
                    or verified != f"VERIFIED snapshot {expected}"):
                raise RuntimeError(f"second snapshot failed: {output} {err} {verified}")
            # A successful second round must not hide the first denial.
            relay.wait(timeout=10)
            remaining = relay.stdout.read().splitlines()
            if relay.returncode != 1 or remaining != [
                "ADMITTED both roles",
                "ROUND 2/2 FORWARDED one snapshot",
                "SUMMARY forwarded=1 failed=1",
            ]:
                raise RuntimeError(f"unexpected relay result: {remaining} {relay.stderr.read()}")
            if before != [(home / "replica.lab").read_bytes() for home in homes]:
                raise RuntimeError("observer retry changed a sample")
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()
                child.stdout.close()
                child.stderr.close()
    print("PASS snapshot relay: observer denied, next round verified on the same process")


def physical_runner_checks(exe, homes, public, digest, runner):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        remote = f"127.0.0.1:{closed.getsockname()[1]}"
        cmd = [sys.executable, runner, exe, homes[5].parent, remote]
        for mode in ("direct", "gated"):
            for invalid in (["--offline", "0"], ["--repair", "1"], ["--snapshot"]):
                result = subprocess.run([*cmd, f"--snapshot-{mode}", *invalid],
                                        capture_output=True, timeout=10)
                if result.returncode != 2:
                    raise RuntimeError(f"incompatible {mode} mode accepted")
        # Same unavailable endpoint: legacy quorum succeeds, physical checks fail.
        for mode in ("", "-direct", "-gated"):
            result = subprocess.run([*cmd, "--snapshot" + mode], capture_output=True,
                                    text=True, timeout=35)
            if (result.returncode != int(bool(mode))
                    or "slot0 Unconfirmed" not in result.stdout.splitlines()
                    or "CONFIRMED snapshot 4/5" not in result.stdout
                    or (mode and f"INCOMPLETE {mode[1:]} snapshot" not in result.stderr)):
                raise RuntimeError(f"unexpected {mode} result: {result.stdout} {result.stderr}")

    # Same mismatch in independent rounds. Rust can confirm four direct votes,
    # but the physical experiment must also prove participation of slot 0.
    routed_round(exe, homes, public, digest, (), "CONFIRMED", 4, wrong_slot=True)
    routed_round(exe, homes, public, digest, (), "CONFIRMED", 4, runner=runner, wrong_slot=True)
    print("PASS wrong snapshot target: admission denied, quorum 4/5, physical check incomplete")

    routed_round(exe, homes, public, digest, (), "CONFIRMED", 5, runner=runner)
    routed_round(exe, homes, public, digest, (1,), "CONFIRMED", 4, runner=runner)
    print("PASS physical runners: missing slot0 despite quorum, legacy 4/5, invalid flags")


def routed_round(exe, homes, public, digest, missing, label, matches, runner=None, *, wrong_slot=False):
    children = []
    before = [(home / "replica.lab").read_bytes() for home in homes]

    def start(marker, *args):
        child = subprocess.Popen(
            [exe, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        children.append((child, marker))
        return child

    def ready(child):
        line = pool.submit(child.stdout.readline).result(timeout=10).split()
        if not line or line[0] != "READY":
            raise RuntimeError("missing listener readiness")
        return line[1:]

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            routes = []
            denied_relay = denied_observer = None
            for i in range(1 if runner else 5):
                if i in missing:
                    routes.append("-")
                elif i == 0 or (i == 4 and not wrong_slot):
                    # Only the relay and its observer change target. The client
                    # still signs for slot 0 and must not count slot 1 twice.
                    target = 1 if wrong_slot else i
                    relay = start(
                        "FORWARDED one snapshot", "relay-snapshot-gated",
                        "127.0.0.1:0", "127.0.0.1:0", "1", public, digest, str(target),
                    )
                    left, right = ready(relay)
                    observer = start(f"SIGNED slot{target}", "snapshot-join-gated",
                                     homes[target], left)
                    if wrong_slot:
                        denied_relay, denied_observer = relay, observer
                    routes.append("gated@" + right)
                else:
                    addr, = ready(start(f"SIGNED slot{i}", "observe-once", homes[i], "127.0.0.1:0"))
                    routes.append(addr)
            if runner:
                cmd = [sys.executable, runner, exe, homes[5].parent,
                       routes[0].removeprefix("gated@"), "--snapshot-gated"]
                if missing:
                    cmd.extend(["--offline", *map(str, missing)])
            else:
                cmd = [exe, "confirm-routed", homes[5], *routes]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
            expected = [f"slot{i} " + ("Offline" if i in missing else
                        "Conflict" if i == 4 and label == "CONFLICT" else "Match")
                        for i in range(5)]
            if wrong_slot:
                expected[0] = "slot0 Unconfirmed"
            expected.append(f"{label} snapshot {matches}/5 version=1 SHA256 {hashlib.sha256(before[5]).hexdigest()}")
            incomplete = wrong_slot and runner is not None
            if incomplete and result.stderr.strip() != "INCOMPLETE gated snapshot: slot0 did not match":
                raise RuntimeError(f"missing physical rejection: {result.stderr}")
            expected_code = int(incomplete or label != "CONFIRMED")
            if result.returncode != expected_code or result.stdout.splitlines() != expected:
                raise RuntimeError(f"routed result: {result.stdout} {result.stderr}")
            for child, marker in children:
                # Use the same buffered reader as ready() for the short,
                # bounded participant logs, including lines prefetched with READY.
                child.wait(timeout=10)
                output, err = child.stdout.read(), child.stderr.read()
                if child is denied_relay:
                    # READY was already consumed. A closed port or observer
                    # rejection must never pass as a client proof failure.
                    if child.returncode != 1 or output.splitlines() != [
                        "ROUND 1/1 WAITING OBSERVER",
                        "WAITING CLIENT",
                        "ROUND 1/1 FAILED ADMISSION_DENIED stage=admit-client (invalid role proof)",
                        "SUMMARY forwarded=0 failed=1",
                    ]:
                        raise RuntimeError(f"wrong relay rejection: {output} {err}")
                elif child is denied_observer:
                    if child.returncode != 1 or "SIGNED" in output + err:
                        raise RuntimeError(f"unexpected gated observer result: {output} {err}")
                elif child.returncode or marker not in output:
                    raise RuntimeError(f"routed participant: {output} {err}")
            if before != [(home / "replica.lab").read_bytes() for home in homes]:
                raise RuntimeError("routed confirmation changed a sample")
        finally:
            for child, _ in children:
                if child.poll() is None:
                    child.kill()
                child.wait()
                child.stdout.close()
                child.stderr.close()


def main(binary, rounds=False):
    exe = str(Path(binary).resolve(strict=True))

    def run(*args, expected=0):
        result = subprocess.run([exe, *args], capture_output=True, text=True, timeout=30)
        if result.returncode != expected:
            raise RuntimeError(f"{args[0]} returned {result.returncode}: {result.stderr}")
        return result.stdout.strip()

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        homes = [base / f"node{i}" for i in range(6)]
        public = base / "public"
        public.mkdir()
        cards = []
        for i, home in enumerate(homes):
            fingerprint = run("init", home, str(i))
            exported = run("export", home, public)
            card = (public / f"slot{i}.pub").read_bytes()
            if len(card) != 133 or fingerprint != exported or not exported.endswith(
                hashlib.sha256(card).hexdigest()
            ):
                raise ValueError(f"unexpected public card for {i}")
            cards.append(card)
        digest = hashlib.sha256(b"".join(cards)).hexdigest()
        if len(list(public.iterdir())) != 6 or not run("inspect", public).endswith(
            f"ROSTER {digest}"
        ):
            raise ValueError("invalid exported roster")
        if run("pinned-roster", homes[0], expected=1) or (homes[0] / "lan-roster").exists():
            raise RuntimeError("uninitialized roster accepted or created")
        for home in homes:
            run("pin", home, public, digest)
        for file in public.iterdir():
            file.unlink()
        public.rmdir()
        for i, home in enumerate(homes):
            roster = home / "lan-roster"
            original = roster.read_bytes()
            modified = roster.stat().st_mtime_ns
            for _ in range(2):
                if run("pinned-roster", home) != f"PINNED slot{i} ROSTER {digest}":
                    raise RuntimeError(f"wrong local pin for slot{i}")
            if roster.read_bytes() != original or roster.stat().st_mtime_ns != modified:
                raise RuntimeError("local inspection rewrote the pin")
        # Only corrupt a disposable test fixture, then restore it for the network tests.
        try:
            damaged = original[:-1] + bytes([original[-1] ^ 1])
            roster.write_bytes(damaged)
            if run("pinned-roster", homes[5], expected=1) or roster.read_bytes() != damaged:
                raise RuntimeError("corrupt roster accepted or replaced")
        finally:
            roster.write_bytes(original)
        print("PASS pinned roster: all slots, repeat, missing and corrupt pins")
        run("serve-once", homes[5], "127.0.0.1:0", expected=1)
        run("probe", homes[0], "1", "127.0.0.1:1", expected=1)

        def exchange(actual, requested, via=None):
            with subprocess.Popen(
                [exe, "serve-once", homes[actual], "127.0.0.1:0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, stdin=subprocess.DEVNULL,
            ) as child:
                try:
                    line = child.stdout.readline().strip()
                    if not line.startswith("READY 127.0.0.1:"):
                        raise RuntimeError("observer failed before listening")
                    expected = int(actual != requested)
                    args = [homes[5], str(requested), line.split()[1]]
                    if via is None:
                        reply = run("probe", *args, expected=expected)
                    else:
                        reply = run("probe-auto", *args, via, expected=expected)
                        if "ROUTE DIRECT" not in reply or "GATED_RELAY" in reply:
                            raise RuntimeError(f"unexpected direct route: {reply}")
                    output, _ = child.communicate(timeout=15)
                    if child.returncode != expected:
                        raise RuntimeError("unexpected observer status")
                    if not expected and ("PASS" not in reply or "PASS" not in output):
                        raise RuntimeError("missing mutual authentication")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()

        for i in range(5):
            exchange(i, i)
        exchange(0, 1)
        exchange(0, 0)
        if rounds:
            run("relay-once", "0.0.0.0:0", "127.0.0.1:0", expected=1)
            run("join-once", homes[5], "127.0.0.1:1", expected=1)
            def relay_test(mode, slots, direct=None):
                children = []

                def start(*args):
                    child = subprocess.Popen(
                        [exe, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        stdin=subprocess.DEVNULL, text=True,
                    )
                    children.append(child)
                    return child

                try:
                    gated = mode == "relay-gated"
                    count = [str(len(slots))] if mode != "relay-once" else []
                    if gated:
                        count.extend([relay_public, digest, "0"])
                    relay = start(mode, "127.0.0.1:0", "127.0.0.1:0", *count)
                    ready, left, right = relay.stdout.readline().split()
                    if ready != "READY" or left == right:
                        raise RuntimeError("invalid relay endpoints")
                    failures = 0
                    for requested in slots:
                        if requested is None:
                            run("join-gated", homes[1], left, expected=1)
                            failures += 1
                            continue
                        observer = start("join-gated" if gated else "join-once", homes[0], left)
                        code = int(requested != 0)
                        failures += code
                        if direct is None:
                            reply = run("probe-gated" if gated else "probe", homes[5],
                                        str(requested), right, expected=code)
                        else:
                            reply = run("probe-auto", homes[5], str(requested), direct,
                                        right, expected=code)
                            if ("DIRECT UNAVAILABLE" not in reply
                                    or reply.count("ROUTE GATED_RELAY") != 1):
                                raise RuntimeError(f"expected gated fallback: {reply}")
                        answer, err = observer.communicate(timeout=15)
                        if observer.returncode != code:
                            raise RuntimeError(f"observer status: {answer} {err}")
                        if code:
                            if (not gated and "AUTH_FAILED" not in err) or "PASS" in answer + reply:
                                raise RuntimeError("missing wrong-slot rejection")
                        elif ("PASS observer 0 authenticated client" not in answer
                              or "PASS client authenticated observer 0" not in reply):
                            raise RuntimeError("missing relayed authentication")
                    relay.wait(timeout=15)
                    forwarded, err = relay.stdout.read(), relay.stderr.read()
                    successes = len(slots) - failures
                    if (relay.returncode != int(failures > 0)
                            or forwarded.count("FORWARDED one probe") != successes):
                        raise RuntimeError(f"unexpected relay result: {forwarded} {err}")
                    if count:
                        summary = f"SUMMARY forwarded={successes} failed={failures}"
                        if summary not in forwarded.splitlines():
                            raise RuntimeError(f"unexpected summary: {forwarded}")
                        if gated:
                            if (forwarded.count("ADMITTED both roles") != successes
                                    or forwarded.count("ADMISSION_DENIED stage=admit-observer") != slots.count(None)
                                    or forwarded.count("ADMISSION_DENIED stage=admit-client") != slots.count(1)):
                                raise RuntimeError(f"unexpected admission results: {forwarded}")
                        elif forwarded.count("FAILED PEER_CLOSED stage=observer-hello") != failures:
                            raise RuntimeError(f"unexpected diagnostics: {forwarded}")
                finally:
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                        child.wait()
                        child.stdout.close()
                        child.stderr.close()

            for requested in (0, 1, 0):
                relay_test("relay-once", [requested])
            print("PASS relay: mutual authentication, wrong slot rejected, fresh session")
            relay_test("relay-rounds", [0, 1, 0])
            relay_test("relay-rounds", [0, 0])
            print("PASS relay rounds: recovery after rejection, clean batch")
            relay_public = base / "relay-public"
            relay_public.mkdir()
            for i, card in enumerate(cards):
                (relay_public / f"slot{i}.pub").write_bytes(card)
            wrong_pin = ("0" if digest[0] != "0" else "1") + digest[1:]
            run("relay-gated", "127.0.0.1:0", "127.0.0.1:0", "1",
                relay_public, wrong_pin, "0", expected=1)
            relay_test("relay-gated", [None, 0, 1, 0])
            relay_test("relay-gated", [0])
            print("PASS gated relay: pin, observer and client denials, fresh admission")
            for slot in (0, 1):
                delayed_relay(exe, homes, relay_public, digest, slot)
            print("PASS delayed relay: both participants wait, no retry after denial")
            # A listening sentinel must receive no connection, even on a wrong slot.
            with socket.socket() as sentinel:
                sentinel.bind(("127.0.0.1", 0))
                sentinel.listen()
                via = f"127.0.0.1:{sentinel.getsockname()[1]}"
                exchange(0, 0, via)
                exchange(0, 1, via)
                run("probe-auto", homes[5], "0", via, via, expected=1)
                if select.select([sentinel], [], [], 0)[0]:
                    raise RuntimeError("unexpected relay contact after direct connection")
            with socket.socket() as closed:
                closed.bind(("127.0.0.1", 0))
                direct = f"127.0.0.1:{closed.getsockname()[1]}"
                relay_test("relay-gated", [0, 1, 0], direct)
            print("PASS auto route: direct, wrong slot stops, gated fallback, denial")
            # Exercise the actual CLI with a separately started slot 0.
            runner = Path(__file__).with_name("observer_lan_round.py")
            for remote, missing, label in [
                (0, (), "PASS"), (0, (1,), "DEGRADED"), (0, (1, 4), "FAIL"),
                (2, (), "DEGRADED"), (0, (), "PASS"),
            ]:
                with subprocess.Popen(
                    [exe, "serve-once", homes[remote], "127.0.0.1:0"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, stdin=subprocess.DEVNULL,
                ) as child:
                    try:
                        line = child.stdout.readline().strip()
                        if not line.startswith("READY 127.0.0.1:"):
                            raise RuntimeError("standalone observer failed before READY")
                        args = [sys.executable, runner, exe, base, line.split()[1]]
                        if missing:
                            args.extend(["--offline", *map(str, missing)])
                        check = subprocess.run(args, capture_output=True, text=True, timeout=55)
                        count = 5 - len(missing) - int(remote != 0)
                        expected = [f"slot{i} " + ("OFFLINE" if i in missing else
                                    "UNCONFIRMED" if i == 0 and remote else "OK")
                                    for i in range(5)]
                        expected.append(f"{label} authenticated connectivity {count}/5")
                        if check.returncode != int(count < 4) or check.stdout.splitlines() != expected:
                            raise RuntimeError(f"unexpected round: {check.stdout} {check.stderr}")
                        child.communicate(timeout=10)
                        if child.returncode != int(remote != 0):
                            raise RuntimeError("unexpected external observer result")
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
            print("PASS simultaneous probes 5/5, 4/5, 3/5, wrong slot, 5/5")
            for home in homes:
                run("sample", home)
                run("sample", home, expected=1)
            path = homes[0] / "replica.lab"
            saved = path.read_bytes()
            if any((home / "replica.lab").read_bytes() != saved for home in homes):
                raise ValueError("different initial snapshots")
            for version, altered, missing, label, matches in [
                (1, False, (), "CONFIRMED", 5),
                (1, False, (1,), "CONFIRMED", 4),
                (1, False, (1, 4), "INSUFFICIENT", 3),
                (1, True, (), "CONFLICT", 4),
                (2, False, (), "CONFLICT", 4),
                (1, False, (), "CONFIRMED", 5),
            ]:
                data = bytearray(saved)
                data[4:12] = version.to_bytes(8, "big")
                if altered:
                    data[-1] ^= 1
                path.write_bytes(data)
                with subprocess.Popen(
                    [exe, "observe-once", homes[0], "127.0.0.1:0"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, stdin=subprocess.DEVNULL,
                ) as child:
                    try:
                        line = child.stdout.readline().strip()
                        if not line.startswith("READY 127.0.0.1:"):
                            raise RuntimeError("snapshot listener failed")
                        flag = "--snapshot-direct" if missing or (not altered and version == 1) else "--snapshot"
                        args = [sys.executable, runner, exe, base, line.split()[1], flag]
                        if missing:
                            args.extend(["--offline", *map(str, missing)])
                        check = subprocess.run(args, capture_output=True, text=True, timeout=60)
                        expected = f"{label} snapshot {matches}/5 version=1 SHA256 {hashlib.sha256(saved).hexdigest()}"
                        output, _ = child.communicate(timeout=10)
                        if (check.returncode != int(label != "CONFIRMED")
                                or expected not in check.stdout.splitlines()
                                or child.returncode != 0 or "SIGNED slot0" not in output
                                or path.read_bytes() != data):
                            raise RuntimeError(f"snapshot round failed: {check.stdout} {check.stderr}")
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
            print("PASS direct snapshots 5/5, 4/5, 3/5, fork veto, newer veto, 5/5")
            damaged = saved[:-1] + bytes([saved[-1] ^ 1])
            newer = saved[:4] + (2).to_bytes(8, "big") + saved[12:]
            reject_duplicate_before_dial(run, homes)
            snapshot_observer_retry(exe, homes, relay_public, digest, run)
            physical_runner_checks(exe, homes, relay_public, digest, runner)
            last = homes[4] / "replica.lab"
            for data, missing, label, matches in [
                (saved, (), "CONFIRMED", 5),
                (saved, (1,), "CONFIRMED", 4),
                (saved, (1, 2), "INSUFFICIENT", 3),
                (damaged, (), "CONFLICT", 4),
                (newer, (), "CONFLICT", 4),
            ]:
                last.write_bytes(data)
                routed_round(exe, homes, relay_public, digest, missing, label, matches)
            last.write_bytes(saved)
            print("PASS mixed snapshots: two gated slots, 5/5, 4/5, 3/5, fork and newer veto")
            peer = homes[1] / "replica.lab"
            backup = path.with_name("replica.lab.before-" + hashlib.sha256(damaged).hexdigest())
            for before, witness, status in [
                (newer, saved, None), (saved[:-1], saved, None),
                (damaged, newer, None), (damaged, damaged, None),
                (damaged, saved, "REPAIRED"), (saved, saved, "UNCHANGED"),
            ]:
                path.write_bytes(before)
                peer.write_bytes(witness)
                with subprocess.Popen(
                    [exe, "repair-once", homes[0], "127.0.0.1:0"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    stdin=subprocess.DEVNULL,
                ) as child:
                    try:
                        line = child.stdout.readline().strip()
                        if not line.startswith("READY 127.0.0.1:"):
                            raise RuntimeError("repair listener failed")
                        check = subprocess.run(
                            [sys.executable, runner, exe, base, line.split()[1], "--repair", "0"],
                            capture_output=True, text=True, timeout=60,
                        )
                        output, err = child.communicate(timeout=10)
                        code = int(status is None)
                        if (check.returncode != code or child.returncode != code
                                or path.read_bytes() != (saved if status else before)
                                or peer.read_bytes() != witness):
                            raise RuntimeError(f"repair mismatch: {check.stdout} {check.stderr} {err}")
                        if status:
                            if (f"{status} slot0" not in output or backup.read_bytes() != damaged
                                    or "VERIFIED slot0 witnesses=4/4" not in check.stdout):
                                raise RuntimeError("missing receipt or backup")
                        elif backup.exists() or "VERIFIED" in check.stdout:
                            raise RuntimeError("unexpected repair")
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
            # Exercise the opposite placement with slot 0 as a witness.
            local = homes[4] / "replica.lab"
            local.write_bytes(damaged)
            with subprocess.Popen(
                [exe, "observe-once", homes[0], "127.0.0.1:0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                stdin=subprocess.DEVNULL,
            ) as child:
                try:
                    line = child.stdout.readline().strip()
                    if not line.startswith("READY 127.0.0.1:"):
                        raise RuntimeError("external witness failed")
                    check = subprocess.run(
                        [sys.executable, runner, exe, base, line.split()[1], "--repair", "4"],
                        capture_output=True, text=True, timeout=60,
                    )
                    child.communicate(timeout=10)
                    if (check.returncode or child.returncode or local.read_bytes() != saved
                            or local.with_name(backup.name).read_bytes() != damaged
                            or "VERIFIED slot4 witnesses=4/4" not in check.stdout):
                        raise RuntimeError(f"local repair failed: {check.stdout} {check.stderr}")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            print("PASS repair vetoes, backup, readback, idempotent retry, slots 0 and 4")
        print("PASS five observers, wrong slot rejected, restart without public files")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--rounds"):
        raise SystemExit("usage: observer_lab_smoke.py PATH_TO_DH_OBSERVER_LAB [--rounds]")
    main(sys.argv[1], len(sys.argv) == 3)
