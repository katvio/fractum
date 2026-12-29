"""Secrets left in the memory of a finished fractum command.

A child process runs one command, stops itself with SIGSTOP, and this script
reads every readable mapping of it through /proc/PID/mem and counts the copies
of each secret. Needs root and CAP_SYS_PTRACE: the child sets
PR_SET_DUMPABLE=0, which is precisely what keeps another process of the same
user out.

  docker run --rm --network none --user root --cap-add SYS_PTRACE \
    --ulimit memlock=-1 --entrypoint python3 fractum-v2-tests -I checks/memscan.py

Each scenario runs twice. First as a control, with secure_clear disabled: the
scan must find every secret, otherwise it is blind and its zero means nothing.
Then for real: any copy fails the run. The words of a share are str, which
Python cannot wipe; they are counted and printed, not failed on (accepted in
the threat model).
"""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP))

from src.crypto import fileformat  # noqa: E402
from src.shares import archive, shamir, words  # noqa: E402

# The control keeps every buffer it was asked to wipe. A plain no-op would not
# do: a freed 1 MiB buffer goes back to the system through munmap, and the scan
# would find nothing whether it had been wiped or not.
NO_WIPE = (
    "import src.crypto.memory as M, src.crypto.fileformat as F, src.shares.shamir as S, src.cli.main as C\n"
    "KEPT = []\n"
    "M.secure_clear = F.secure_clear = S.secure_clear = C.secure_clear = KEPT.append\n"
)

SCENARIOS = {
    "decrypt -s": "from src.cli import main as m\nm.decrypt('doc.zip.enc', shares_dir='shares', output='out.zip')\n",
    "decrypt --words": (
        "import sys\nfrom src.cli import main as m\nfrom src.shares.shamir import Share\n"
        "from src.shares.words import from_words\n"
        "def typed(t):\n"
        "    out = []\n"
        "    for _ in range(t):\n"
        "        n, phrase = sys.stdin.readline().split(':')\n"
        "        out.append(Share(int(n), from_words(phrase.split()), source='typed'))\n"
        "    return out\n"
        "m.decrypt('doc.zip.enc', words=True, output='out.zip', read_words=typed)\n"
    ),
    "encrypt": "from src.cli import main as m\nm.encrypt('doc.zip', 2, 2, 'scan', out_dir='new', no_image=True)\n",
}


def prepare(d: Path) -> bytes:
    marker = os.urandom(48)
    with zipfile.ZipFile(d / "doc.zip", "w", zipfile.ZIP_STORED) as z:
        # Several 1 MiB blocks, the marker inside the last one: it is what the
        # reused plaintext buffer still holds when the stream ends.
        z.writestr("a.bin", os.urandom(3 << 20) + marker + os.urandom(4096))
    subprocess.run([sys.executable, "-I", "-c",
                    f"import sys; sys.path.insert(0, {str(APP)!r})\n"
                    "from src.cli import main as m; m.encrypt('doc.zip', 2, 2, 'scan', no_image=True)"],
                   cwd=d, check=True, capture_output=True)
    return marker


def secrets_of(d: Path, shares_dir: str, marker: bytes) -> dict:
    found, _ = archive.collect_shares(d / shares_dir)
    out = {f"share {s.number}": bytes(s.data) for s in found}
    key = shamir.recover(found, 2).key
    with open(d / "doc.zip.enc", "rb") as f:
        info = fileformat.read_enc_info(f, os.fstat(f.fileno()).st_size)
    out["master key"] = bytes(key)
    out["file key"] = bytes(fileformat.derive_file_key(key, info.salt))
    out["plaintext"] = marker
    return out


def scan(pid: int, needles: dict) -> dict:
    hits = {k: 0 for k in needles}
    with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        for line in maps:
            addr, perms = line.split()[:2]
            if "r" not in perms:
                continue
            a, b = (int(x, 16) for x in addr.split("-"))
            try:
                mem.seek(a)
                data = mem.read(b - a)
            except (OSError, OverflowError, ValueError):
                continue
            for k, n in needles.items():
                hits[k] += data.count(n)
    return hits


def run(name: str, control: bool) -> dict:
    d = Path(tempfile.mkdtemp(prefix="memscan-"))
    try:
        marker = prepare(d)
        if name == "encrypt":
            os.rename(d / "doc.zip.enc", d / "first.enc")
        stdin = b""
        if name == "decrypt --words":
            found, _ = archive.collect_shares(d / "shares")
            stdin = "".join(f"{s.number}:{' '.join(words.to_words(s.data))}\n" for s in found[:2]).encode()
        code = f"import os, signal, sys\nsys.path.insert(0, {str(APP)!r})\n" + (NO_WIPE if control else "")
        code += SCENARIOS[name] + "os.kill(os.getpid(), signal.SIGSTOP)\n"
        child = subprocess.Popen([sys.executable, "-I", "-c", code], cwd=d, stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        child.stdin.write(stdin)
        child.stdin.close()
        _, status = os.waitpid(child.pid, os.WUNTRACED)
        if not os.WIFSTOPPED(status):
            raise SystemExit(f"{name}: the command failed: {child.stderr.read().decode()[-600:]}")
        try:
            if name == "encrypt":
                os.rename(d / "doc.zip.enc", d / "second.enc")
                os.rename(d / "second.enc", d / "doc.zip.enc")
                needles = secrets_of(d, "new", marker)
            else:
                needles = secrets_of(d, "shares", marker)
            phrases = {}
            if name == "decrypt --words":
                phrases = {"typed words (str)": l.split(":")[1].encode() for l in stdin.decode().splitlines()[:1]}
            return scan(child.pid, {**needles, **phrases})
        finally:
            child.kill()
            child.wait()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    failed = False
    for name in SCENARIOS:
        ctl = run(name, control=True)
        real = run(name, control=False)
        print(f"\n{name}")
        for k in real:
            accepted = k.endswith("(str)")
            blind = ctl[k] == 0 and not accepted
            bad = real[k] > 0 and not accepted
            mark = "BLIND" if blind else ("LEAK" if bad else ("accepted" if accepted else "ok"))
            print(f"  {k:<20} control {ctl[k]:>2}   real {real[k]:>2}   {mark}")
            failed |= blind or bad
    print("\nFAIL" if failed else "\nPASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
