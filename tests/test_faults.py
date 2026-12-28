"""Every system call of the streaming code fails once, in turn.

Invariant: either the command succeeds with an exact result, or it raises and
leaves nothing behind: no plaintext, no .part, no .enc, no partial archive.
The number of calls is counted on a real run, not written by hand, so a new
call added to fileformat is covered without editing this file.
"""

import os
import types
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from src.cli import main as cli
from src.crypto import fileformat, machine
from src.shares import archive

OPS = ("open", "write", "fsync", "readinto", "link", "rename", "unlink", "close")


class FaultyOS(types.SimpleNamespace):
    """os, as seen by fileformat, with the n-th call to `op` failing."""

    def __init__(self, op=None, n=0):
        super().__init__()
        self.calls = Counter()
        self.op, self.n = op, n

    def __getattr__(self, name):
        real = getattr(os, name)
        if name not in OPS:
            return real

        def wrapped(*a, **k):
            self.calls[name] += 1
            if name == self.op and self.calls[name] == self.n:
                raise OSError(5, f"injected failure of {name} #{self.n}")
            return real(*a, **k)

        return wrapped


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "cpuinfo").write_text("flags : aes pclmulqdq\n")
    (proc / "swaps").write_text("Filename\n")
    (proc / "cmdline").write_text("init_on_free=1\n")
    (tmp_path / "net").mkdir()
    monkeypatch.setattr(machine, "PROC", proc)
    monkeypatch.setattr(machine, "SYS_NET", tmp_path / "net")
    with zipfile.ZipFile("doc.zip", "w") as z:
        z.writestr("a", os.urandom(3 * 1024 * 1024 + 123))  # several 1 MiB blocks
    return tmp_path


def _count(monkeypatch, fn):
    spy = FaultyOS()
    monkeypatch.setattr(fileformat, "os", spy)
    fn()
    monkeypatch.setattr(fileformat, "os", os)
    return spy.calls


def _left_behind(d: Path):
    return sorted(p.name for p in d.rglob("*") if p.suffix in (".part", ".enc") or p.name == "out.zip"
                  or (p.parent.name == "shares" and p.suffix == ".zip"))


def test_decrypt_survives_every_injected_failure(work, monkeypatch):
    cli.encrypt("doc.zip", 2, 2, "faults", no_image=True)
    original = Path("doc.zip").read_bytes()
    calls = _count(monkeypatch, lambda: cli.decrypt("doc.zip.enc", shares_dir="shares", output="out.zip"))
    Path("out.zip").unlink()
    assert calls["write"] >= 4 and calls["readinto"] == 0  # decrypt reads through FileIO
    tried = 0
    for op, total in calls.items():
        for n in range(1, total + 1):
            monkeypatch.setattr(fileformat, "os", FaultyOS(op, n))
            try:
                res = cli.decrypt("doc.zip.enc", shares_dir="shares", output="out.zip")
            except Exception:
                res = None
            monkeypatch.setattr(fileformat, "os", os)
            tried += 1
            if res:
                assert Path("out.zip").read_bytes() == original, (op, n)
                part = Path("out.zip.part")
                if part.exists():  # only allowed as a second name, and said
                    assert part.samefile("out.zip") and any("second name" in w for w in res.warnings), (op, n)
                    part.unlink()
                Path("out.zip").unlink()
            assert not Path("out.zip").exists(), (op, n)
            assert not Path("out.zip.part").exists(), (op, n)
    assert tried >= 8


def test_encrypt_survives_every_injected_failure(work, monkeypatch):
    calls = _count(monkeypatch, lambda: cli.encrypt("doc.zip", 2, 3, "faults", no_image=True))
    for p in [Path("doc.zip.enc"), *Path("shares").iterdir()]:
        p.unlink()
    assert calls["readinto"] >= 4
    for op, total in calls.items():
        for n in range(1, total + 1):
            monkeypatch.setattr(fileformat, "os", FaultyOS(op, n))
            try:
                cli.encrypt("doc.zip", 2, 3, "faults", no_image=True)
                ok = True
            except Exception:
                ok = False
            monkeypatch.setattr(fileformat, "os", os)
            left = _left_behind(work)
            if ok:
                assert len([x for x in left if x.endswith(".zip")]) == 3, (op, n)
                for p in [Path("doc.zip.enc"), *Path("shares").iterdir()]:
                    p.unlink()
            else:
                assert left == [], (op, n, left)


def test_encrypt_failure_on_nth_archive_removes_everything(work, monkeypatch):
    real = archive.write_share_archive
    for k in range(1, 4):
        seen = []

        def flaky(*a, **kw):
            seen.append(1)
            if len(seen) == k:
                raise OSError(28, "No space left on device")
            return real(*a, **kw)

        monkeypatch.setattr(archive, "write_share_archive", flaky)
        with pytest.raises(OSError):
            cli.encrypt("doc.zip", 2, 3, "faults", no_image=True)
        assert _left_behind(work) == [], k
