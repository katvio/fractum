"""Every parser of untrusted input, fed mutated input.

The rule under test: bad input ends in a FractumError (exit codes 1 to 3) or,
for recover.py, in a return code. Any other exception is a crash a holder would
see as a traceback, and has twice hidden a real defect (negative ciphertext
size, header fields of the wrong type).
"""

import io
import json
import os
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from src.config import MAGIC
from src.crypto import fileformat
from src.errors import FractumError
from src.shares import archive, shamir, words
from src.shares.shamir import Share

ROOT = Path(__file__).resolve().parent.parent
# 300 on every PR; the pre-release campaign of fractum-tests raises it.
EXAMPLES = int(os.environ.get("FRACTUM_FUZZ_EXAMPLES", "300"))
FUZZ = settings(max_examples=EXAMPLES, derandomize=True, deadline=None,
                suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])

GOOD_HEADER = fileformat.Header("x", "2026-12-02 10:00", "00112233aabbccdd", 2, 3, "2.0.0").to_json()


def mutate(data: bytes, edits) -> bytes:
    b = bytearray(data)
    for pos, val in edits:
        if b:
            b[pos % len(b)] = val
    return bytes(b)


edits = st.lists(st.tuples(st.integers(0, 10**6), st.integers(0, 255)), max_size=8)


def enc_bytes(header: bytes, tail: bytes) -> bytes:
    return struct.pack(">8sHI", MAGIC, 2, len(header)) + header + tail


@FUZZ
@given(e=edits, cut=st.integers(0, 400), tail=st.binary(max_size=120))
def test_enc_header_mutations(e, cut, tail):
    raw = mutate(enc_bytes(GOOD_HEADER, os.urandom(44) + tail), e)[: cut or None]
    try:
        fileformat.read_enc_info(io.BytesIO(raw), len(raw))
    except FractumError:
        pass


json_values = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=8),
                           lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=5), c, max_size=3),
                           max_leaves=6)


@FUZZ
@given(fields=st.dictionaries(st.sampled_from(["label", "created", "share_set_id", "threshold", "total",
                                               "fractum_version", "x"]), json_values))
def test_enc_header_json_fields(fields):
    base = json.loads(GOOD_HEADER)
    base.update(fields)
    try:
        h = fileformat.Header.from_json(json.dumps(base).encode())
    except FractumError:
        return
    assert isinstance(h.threshold, int) and 2 <= h.threshold <= h.total <= 16


def _good_share_txt() -> str:
    data = bytearray(os.urandom(32))
    return words.render_share_txt(Share(2, data, set_id="00112233aabbccdd", threshold=2, total=3, label="l"),
                                  "2026-12-02 10:00")


SHARE_TXT = _good_share_txt()


@FUZZ
@given(e=edits, extra=st.text(max_size=40), cut=st.integers(0, 2000))
def test_share_txt_mutations(e, extra, cut):
    text = mutate(SHARE_TXT.encode(), e).decode("utf-8", "replace")[: cut or None] + extra
    try:
        s = words.parse_share_txt(text)
    except FractumError:
        return
    assert 1 <= s.number <= s.total <= 16 and len(s.data) == 32


@FUZZ
@given(ws=st.lists(st.text(max_size=12), max_size=30))
def test_from_words_arbitrary(ws):
    try:
        assert len(words.from_words(ws)) == 32
    except FractumError:
        pass


def _zip_with(share_txt: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("share.txt", share_txt)
        z.writestr("machine.json", b"{}")
    return buf.getvalue()


ZIP = _zip_with(SHARE_TXT.encode())


@FUZZ
@given(e=edits, cut=st.integers(0, 3000))
def test_received_zip_mutations(tmp_path, e, cut):
    p = tmp_path / "s.zip"
    p.write_bytes(mutate(ZIP, e)[: cut or None])
    try:
        archive.read_share_from_zip(p)
    except FractumError:
        pass


@FUZZ
@given(parts=st.lists(st.tuples(st.integers(-3, 20), st.binary(min_size=0, max_size=40)), max_size=6),
       threshold=st.integers(-1, 18))
def test_recover_arbitrary_shares(parts, threshold):
    shares = [Share(n, bytearray(d), f"s{i}") for i, (n, d) in enumerate(parts)]
    try:
        shamir.recover(shares, threshold)
    except FractumError:
        pass


# ---------------------------------------------------------------- recover.py


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    from src.cli import main as cli
    from src.crypto import machine

    d = tmp_path_factory.mktemp("rec")
    cwd = os.getcwd()
    os.chdir(d)
    proc = d / "proc"
    proc.mkdir()
    (proc / "cpuinfo").write_text("flags : aes pclmulqdq\n")
    (proc / "swaps").write_text("Filename\n")
    (proc / "cmdline").write_text("init_on_free=1\n")
    (d / "net").mkdir()
    saved = machine.PROC, machine.SYS_NET
    machine.PROC, machine.SYS_NET = proc, d / "net"
    try:
        with zipfile.ZipFile("doc.zip", "w") as z:
            z.writestr("a", os.urandom(5000))
        cli.encrypt("doc.zip", 2, 2, "rec", no_image=True)
    finally:
        os.chdir(cwd)
        machine.PROC, machine.SYS_NET = saved
    return d


@settings(max_examples=max(40, EXAMPLES // 8), derandomize=True, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
@given(e=edits, cut=st.integers(0, 6000))
def test_recover_py_on_damaged_enc(sample, tmp_path, e, cut):
    enc = tmp_path / "doc.zip.enc"
    enc.write_bytes(mutate((sample / "doc.zip.enc").read_bytes(), e)[: cut or None])
    shares = [str(p) for p in sorted((sample / "shares").iterdir())]
    r = subprocess.run([sys.executable, str(ROOT / "recover.py"), str(enc), *shares],
                       capture_output=True, text=True, timeout=60)
    assert "Traceback" not in r.stderr, r.stderr[-800:]
    assert r.returncode in (0, 1, 2, 3)
    assert not (tmp_path / "doc.zip.part").exists()


@settings(max_examples=max(40, EXAMPLES // 8), derandomize=True, deadline=None,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(e=edits, cut=st.integers(0, 3000))
def test_recover_py_on_damaged_share(sample, tmp_path, e, cut):
    """The same damage as test_received_zip_mutations, through the standalone script."""
    shares = sorted((sample / "shares").iterdir())
    bad = tmp_path / shares[0].name
    bad.write_bytes(mutate(shares[0].read_bytes(), e)[: cut or None])
    enc = tmp_path / "doc.zip.enc"  # the output lands next to it, never in the shared sample
    enc.write_bytes((sample / "doc.zip.enc").read_bytes())
    (tmp_path / "doc.zip").unlink(missing_ok=True)
    r = subprocess.run([sys.executable, str(ROOT / "recover.py"), str(enc), str(bad),
                        *map(str, shares[1:])], capture_output=True, text=True, timeout=60, cwd=tmp_path)
    assert "Traceback" not in r.stderr, r.stderr[-800:]
    assert r.returncode in (0, 1, 2, 3)
