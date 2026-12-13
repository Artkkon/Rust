"""One-host process test of the standalone observer lab. Python 3.9+."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    exe = str(Path(binary).resolve(strict=True))

    def run(*args, expected=0):
        result = subprocess.run([exe, *args], capture_output=True, text=True, timeout=30)
        if result.returncode != expected:
            raise RuntimeError(f"{args[0]} returned {result.returncode}: {result.stderr}")
        return result.stdout.strip()

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        homes = [base / f"station{i}" for i in range(6)]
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
        for home in homes:
            run("pin", home, public, digest)
        for file in public.iterdir():
            file.unlink()
        public.rmdir()
        run("serve-once", homes[5], "127.0.0.1:0", expected=1)
        run("probe", homes[0], "1", "127.0.0.1:1", expected=1)

        def exchange(actual, requested):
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
                    reply = run("probe", homes[5], str(requested), line.split()[1],
                                expected=expected)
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
        print("PASS five observers, wrong slot rejected, restart without public files")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: observer_lab_smoke.py PATH_TO_DH_OBSERVER_LAB")
    main(sys.argv[1])
