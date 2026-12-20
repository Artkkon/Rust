"""Rehearse the manual DHRP experiment with three isolated processes on loopback.

Use the exact node/owner test executables from cargo test --no-run. This
conductor has no LAN mode. Only public control fields cross role boundaries.
No journals are deleted, including those from failed or incomplete runs.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid


IMPORT = "dhrp_physical::common::import_public"
LOCAL = "127.0.0.1"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def command(exe, name):
    return [str(exe), "--ignored", "--exact", name, "--nocapture", "--test-threads=1"]


class Role:
    def __init__(self, path, exe, name, **settings):
        self.path = path
        self.exe = exe
        self.name = name
        self.proc = None
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("DH_DHRP_")}
        self.env["DH_DHRP_RUN"] = str(path)
        self.env.update({"DH_DHRP_" + k: str(v) for k, v in settings.items()})
        self.test = "dhrp_physical::" + ("owner" if name == "owner" else "receiver")
        found = subprocess.run([str(exe), "--list", "dhrp_physical::"],
                               env=self.env, check=True, timeout=15,
                               stdout=subprocess.PIPE, text=True).stdout.splitlines()
        for test in (self.test, IMPORT):
            check(found.count(test + ": test") == 1, "wrong or outdated test executable")

    def start(self):
        self.proc = subprocess.Popen(command(self.exe, self.test), env=self.env,
                                     stdin=subprocess.DEVNULL)

    def send(self, fields):
        check(self.proc.poll() is None, self.name + " exited before operator input")
        data = b"".join(k.encode("ascii") + b"=" + v + b"\n" for k, v in fields.items())
        subprocess.run(command(self.exe, IMPORT), env=self.env, input=data, timeout=15,
                       stdout=subprocess.DEVNULL, check=True)

    def output(self, name):
        until = time.monotonic() + 55
        while time.monotonic() < until:
            try:
                with (self.path / name).open("rb") as file:
                    value = file.read(4097)
                check(0 < len(value) <= 4096 and all(32 <= x <= 126 for x in value),
                      "invalid public control value")
                return value
            except (FileNotFoundError, PermissionError):
                # Allow publication just before exit, without spinning on denied access.
                if self.proc.poll() is not None and not (self.path / name).is_file():
                    break
                time.sleep(0.05)
        raise RuntimeError(self.name + " missing " + name)

    def finish(self):
        code = self.proc.wait(timeout=55)
        print(f"{self.name} exit={code}", flush=True)
        check(code == 0, self.name + " failed")
        return self.output("complete")

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def rehearse(args):
    check(args.parent.is_absolute() and args.parent.is_dir(), "expected an existing absolute parent")
    check(0 < args.port1 <= 65535 and 0 < args.port2 <= 65535 and args.port1 != args.port2,
          "expected two distinct nonzero ports")
    prefix = "dh-physical-" + uuid.uuid4().hex
    print("Local run prefix", prefix, flush=True)
    hosts = [Role(args.parent / f"{prefix}-host{i}", args.node, f"host{i}",
                  SLOT=i, BIND=LOCAL, SOURCE=LOCAL, PORT=port)
             for i, port in enumerate((args.port1, args.port2), 1)]
    owner = Role(args.parent / (prefix + "-owner"), args.owner, "owner",
                 IP1=LOCAL, IP2=LOCAL, PORT1=args.port1, PORT2=args.port2)
    first, second = hosts
    roles = [first, second, owner]
    try:
        for role in roles:
            role.start()
        check(owner.output("lab.role") == b"owner", "owner directory mismatch")
        owner.send({"host1.peer": first.output("ready.peer"),
                    "host2.peer": second.output("ready.peer"), "issue": b"both-ready"})
        owner.output("expires")
        for host in hosts:
            # The pins come from independent owner outputs, never from
            # parsing or hashing a ticket on the receiving side.
            fields = {"ticket": owner.output(host.name + ".ticket"),
                      "roster.pin": owner.output("roster.pin"),
                      "approve.pin": owner.output(host.name + ".pin")}
            if host is second:
                fields["fetch.peer"] = owner.output("fetch.peer")
            host.send(fields)
        owner.send({host.name + ".ready": host.output("upload.ready") for host in hosts})
        stopped = first.finish()
        owner.send({"first.stopped": stopped, "replay.ready": second.output("replay.ready")})
        owner.send({"fetch.ready": second.output("fetch.ready")})
        fetched = owner.finish()
        check(fetched != stopped and fetched == second.finish(), "final operation pins disagree")
        print("LOOPBACK ONLY receipts=2/2 first=stopped replay=rejected alternate=verified")
    finally:
        for role in roles:
            role.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("node", "owner", "parent"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("port1", "port2"):
        parser.add_argument("--" + name, type=int, required=True)
    args = parser.parse_args()
    try:
        args.node = args.node.resolve(strict=True)
        args.owner = args.owner.resolve(strict=True)
        rehearse(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Keep local paths and captured program input out of the report.
        print("INCOMPLETE", str(error) if isinstance(error, RuntimeError)
              else type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
