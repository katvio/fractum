"""Tests written for the survivors of the mutation campaign (V2-44).

Each test kills mutants that touched a key, a wipe or a check and that the rest
of the suite let through. Survivors left on purpose are listed in
tests/mutation/equivalent.md with the reason.
"""

import os
import struct

import pytest

from src.config import CHUNK_SIZE, MAX_HEADER_SIZE, MAX_SHARES
from src.crypto import fileformat, memory
from src.crypto.memory import random_key
from src.errors import AuthenticationError, ShareError, UsageError
from src.shares import shamir
from src.shares.shamir import Share

HEADER = fileformat.Header("l", "2026-12-03 10:00", "0123456789abcdef", 2, 3, "2.0.0")


def _enc(tmp_path, data: bytes, key=None):
    key = key or random_key()
    src = tmp_path / "plain.bin"
    src.write_bytes(data)
    enc = tmp_path / "plain.enc"
    fd = os.open(enc, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    fileformat.encrypt_file(key, str(src), fd, HEADER)
    return key, enc


def _info_error(path) -> str:
    with pytest.raises(UsageError) as e:
        fileformat.peek_header(str(path))
    return str(e.value)


# ------------------------------------------------------------------ the key


def test_random_key_fills_every_byte():
    """A loop that never ran, or started at byte 1, left zeros that every round trip accepted."""
    keys = [random_key() for _ in range(64)]
    assert all(len(k) == 32 for k in keys)
    for i in range(32):
        assert any(k[i] for k in keys), f"byte {i} is zero in 64 keys"
    assert len({bytes(k) for k in keys}) == 64


def test_random_key_completes_short_reads_and_refuses_eof(monkeypatch):
    real = os.readv
    monkeypatch.setattr(os, "readv", lambda fd, bufs: real(fd, [bufs[0][:1]]))
    keys = [random_key() for _ in range(8)]
    assert all(len(k) == 32 for k in keys) and any(k[-1] for k in keys)
    monkeypatch.setattr(os, "readv", lambda fd, bufs: 0)
    with pytest.raises(OSError, match="short read"):
        random_key()


def test_key_and_part_descriptors_are_close_on_exec(tmp_path, monkeypatch):
    flags = {}
    real = os.open

    def spy(path, f, *a, **k):
        flags[str(path)] = f
        return real(path, f, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    key, enc = _enc(tmp_path, b"x" * 100)
    assert flags[str(tmp_path / "plain.bin")] & os.O_CLOEXEC
    random_key()
    fileformat.decrypt_file(key, str(enc), str(tmp_path / "out.bin"))
    assert flags["/dev/urandom"] & os.O_CLOEXEC
    part = flags[str(tmp_path / "out.bin.part")]
    for bit in (os.O_WRONLY, os.O_CREAT, os.O_EXCL, os.O_NOFOLLOW, os.O_CLOEXEC):
        assert part & bit == bit


# ------------------------------------------------------------------ Shamir


def test_failed_interpolation_is_wiped(monkeypatch):
    """_try on shares of two different keys: the interpolated bytes are wiped."""
    wiped = []
    real = shamir.secure_clear

    def spy(buf):
        real(buf)
        wiped.append(bytes(buf))

    a = shamir.split(random_key(), 2, 3)
    b = shamir.split(random_key(), 2, 3)
    monkeypatch.setattr(shamir, "secure_clear", spy)
    assert shamir._try([Share(1, a[0], "a"), Share(2, b[1], "b")]) is None
    assert wiped == [bytes(32)]


def test_extra_shares_are_checked_at_threshold_three():
    """Each share beyond the threshold is checked with threshold - 1 others, not fewer."""
    key = random_key()
    good = shamir.split(key, 3, 5)
    bad = shamir.split(random_key(), 3, 5)
    shares = [Share(i + 1, good[i], f"s{i + 1}") for i in range(4)] + [Share(5, bad[4], "s5")]
    rec = shamir.recover(shares, 3)
    assert rec.key == key
    assert [s for s, _ in rec.rejected] == ["s5"]


def test_duplicate_number_first_does_not_hide_the_others():
    key = random_key()
    p = shamir.split(key, 3, 4)
    other = shamir.split(random_key(), 3, 4)
    shares = [Share(1, p[0], "a"), Share(1, other[0], "dup"), Share(2, p[1], "b"), Share(3, p[2], "c")]
    rec = shamir.recover(shares, 3)
    assert rec.key == key
    assert ("dup", "share 1 appears twice with different content") in rec.rejected


def test_share_set_id_is_64_bits():
    ids = {shamir.new_share_set_id() for _ in range(8)}
    assert len(ids) == 8 and all(len(i) == 16 and int(i, 16) >= 0 for i in ids)


# ------------------------------------------------------------------ .part file


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_planted_part_is_never_written_through(tmp_path, kind):
    """A .part prepared in advance, as a link to another file, makes decryption stop."""
    key, enc = _enc(tmp_path, os.urandom(1000))
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep me")
    part = tmp_path / "out.bin.part"
    if kind == "symlink":
        part.symlink_to(victim)
    else:
        os.link(victim, part)
    with pytest.raises(OSError):
        fileformat.decrypt_file(key, str(enc), str(tmp_path / "out.bin"))
    assert victim.read_bytes() == b"keep me"
    assert not (tmp_path / "out.bin").exists()


def test_failed_decryption_zeroes_the_whole_part_first(tmp_path, monkeypatch):
    """Size CHUNK_SIZE + 1: the last byte is where an off-by-one in the wipe loop shows."""
    key, enc = _enc(tmp_path, os.urandom(CHUNK_SIZE + 1))
    raw = bytearray(enc.read_bytes())
    raw[-1] ^= 1
    enc.write_bytes(raw)
    seen = {}
    real = os.unlink

    def spy(p, *a, **k):
        if str(p).endswith(".part"):
            seen[str(p)] = open(p, "rb").read()
        return real(p, *a, **k)

    monkeypatch.setattr(os, "unlink", spy)
    with pytest.raises(AuthenticationError):
        fileformat.decrypt_file(key, str(enc), str(tmp_path / "out.bin"))
    (content,) = seen.values()
    assert len(content) == CHUNK_SIZE + 1 and content == bytes(CHUNK_SIZE + 1)
    assert not (tmp_path / "out.bin.part").exists()


@pytest.mark.parametrize("size", [0, 1, CHUNK_SIZE, CHUNK_SIZE + 1])
def test_round_trip_at_chunk_boundaries(tmp_path, size):
    data = os.urandom(size)
    key, enc = _enc(tmp_path, data)
    fileformat.decrypt_file(key, str(enc), str(tmp_path / "out.bin"))
    assert (tmp_path / "out.bin").read_bytes() == data


def test_publish_falls_back_to_rename_without_hard_links(tmp_path, monkeypatch):
    key, enc = _enc(tmp_path, b"abc")

    def no_link(*a, **k):
        raise PermissionError("no hard links here")

    monkeypatch.setattr(os, "link", no_link)
    fileformat.decrypt_file(key, str(enc), str(tmp_path / "out.bin"))
    assert (tmp_path / "out.bin").read_bytes() == b"abc"
    assert not (tmp_path / "out.bin.part").exists()


def test_missing_source_closes_the_output_descriptor(tmp_path):
    fd = os.open(tmp_path / "x.enc", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with pytest.raises(FileNotFoundError):
        fileformat.encrypt_file(random_key(), str(tmp_path / "missing"), fd, HEADER)
    with pytest.raises(OSError):
        os.fstat(fd)


def test_wipe_of_a_vanished_part_is_silent(tmp_path):
    fileformat._overwrite_and_remove(str(tmp_path / "gone.part"))


def test_header_json_is_canonical():
    """The header bytes are part of the AAD: same fields, same bytes, keys sorted."""
    raw = HEADER.to_json()
    assert raw == (b'{"created":"2026-12-03 10:00","fractum_version":"2.0.0","label":"l",'
                   b'"share_set_id":"0123456789abcdef","threshold":2,"total":3}')


def test_gcm_limit_is_inclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(fileformat, "GCM_MAX_PLAINTEXT", 1000)
    _enc(tmp_path, b"x" * 1000)
    (tmp_path / "plain.enc").unlink()
    with pytest.raises(UsageError, match="GCM"):
        _enc(tmp_path, b"x" * 1001)


# ------------------------------------------------------------------ .enc header


@pytest.mark.parametrize("magic", [b"AAAAAAA\x00", b"zzzzzzz\x00", b"FRACTUM\x01"])
def test_wrong_magic_is_refused(tmp_path, magic):
    _, enc = _enc(tmp_path, b"abc")
    raw = enc.read_bytes()
    enc.write_bytes(magic + raw[8:])
    assert _info_error(enc) == "not a Fractum .enc file"


@pytest.mark.parametrize("version", [1, 3])
def test_other_versions_are_refused(tmp_path, version):
    _, enc = _enc(tmp_path, b"abc")
    raw = bytearray(enc.read_bytes())
    raw[8:10] = struct.pack(">H", version)
    enc.write_bytes(raw)
    assert _info_error(enc) == f"unsupported .enc version {version}"


def test_header_size_limit_is_inclusive(tmp_path):
    p = tmp_path / "h.enc"
    p.write_bytes(fileformat.MAGIC + struct.pack(">HI", 2, MAX_HEADER_SIZE) + b"{}")
    assert _info_error(p) == "truncated .enc file"
    p.write_bytes(fileformat.MAGIC + struct.pack(">HI", 2, MAX_HEADER_SIZE + 1) + b"{}")
    assert _info_error(p) == "the .enc header is too large"


@pytest.mark.parametrize("cut", [1, 15, 16 + 12, 16 + 12 + 32])
def test_cut_files_are_truncated(tmp_path, cut):
    _, enc = _enc(tmp_path, b"")
    raw = enc.read_bytes()
    enc.write_bytes(raw[:-cut])
    assert _info_error(enc) == "truncated .enc file"


def test_total_of_max_shares_is_accepted():
    h = fileformat.Header("l", "c", "s", 2, MAX_SHARES, "2.0.0")
    assert fileformat.Header.from_json(h.to_json()) == h
    h.total = MAX_SHARES + 1
    with pytest.raises(UsageError, match="out of range"):
        fileformat.Header.from_json(h.to_json())


V1 = "this is a Fractum 1.x file; open it with the 1.x tool shipped in its share archive"


@pytest.mark.parametrize("head,v1", [
    (struct.pack("<I", 20) + b'{"version": "1.4.2"}' + bytes(40), True),
    (struct.pack("<I", 1) + b"{}", True),                       # 6 bytes, the shortest 1.x head
    (struct.pack("<I", 1) + b"{", False),                       # 5 bytes
    (struct.pack("<I", MAX_HEADER_SIZE - 1) + b"{" + bytes(20), True),
    (struct.pack("<I", MAX_HEADER_SIZE) + b"{" + bytes(20), False),
    (struct.pack("<I", 0) + b"{" + bytes(20), False),
    (struct.pack("<I", 20) + b"A" + bytes(20), False),
    (struct.pack("<I", 20) + b"}" + bytes(20), False),
    (bytes([20, 0, 0]) + b"{{" + bytes(20), False),
])
def test_v1_detection(tmp_path, head, v1):
    p = tmp_path / "old.enc"
    p.write_bytes(head)
    assert _info_error(p) == (V1 if v1 else "not a Fractum .enc file")


# ------------------------------------------------------------------ process protection


class FakeLibc:
    def __init__(self, dumpable=0, mlock=0):
        self.calls, self.dumpable, self.mlock = [], dumpable, mlock

    def prctl(self, *args):
        self.calls.append(("prctl",) + args)
        return self.dumpable if args[0] == 3 else 0

    def mlockall(self, flags):
        self.calls.append(("mlockall", flags))
        return self.mlock


def test_mlockall_flags_and_result(monkeypatch):
    for ret, expected in ((0, True), (-1, False), (1, False)):
        fake = FakeLibc(mlock=ret)
        monkeypatch.setattr(memory, "_libc", fake)
        assert memory.lock_all_memory() is expected
        assert fake.calls == [("mlockall", 3)]  # MCL_CURRENT | MCL_FUTURE


def test_dumpable_cleared_and_read_back(monkeypatch):
    import resource

    fake = FakeLibc(dumpable=0)
    monkeypatch.setattr(memory, "_libc", fake)
    assert memory.disable_core_dumps() is True
    assert fake.calls == [("prctl", 4, 0, 0, 0, 0), ("prctl", 3, 0, 0, 0, 0)]
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    for failed in (1, -1):  # still dumpable, or prctl itself failed
        monkeypatch.setattr(memory, "_libc", FakeLibc(dumpable=failed))
        assert memory.disable_core_dumps() is False


@pytest.mark.parametrize("exc", [ValueError, OSError])
def test_core_limit_failure_is_reported(monkeypatch, exc):
    import resource

    def refuse(*a):
        raise exc("refused")

    monkeypatch.setattr(resource, "setrlimit", refuse)
    monkeypatch.setattr(memory, "_libc", FakeLibc(dumpable=0))
    assert memory.disable_core_dumps() is False


def test_without_libc_nothing_claims_success(monkeypatch):
    monkeypatch.setattr(memory, "_get_libc", lambda: None)
    assert memory.lock_all_memory() is False
    assert memory.disable_core_dumps() is False


def test_libc_by_soname_then_main_program(monkeypatch):
    tried = []
    real = memory.ctypes.CDLL

    def spy(name, **kw):
        tried.append((name, kw.get("use_errno")))
        return real(name, **kw)

    monkeypatch.setattr(memory, "_libc", None)
    monkeypatch.setattr(memory.ctypes, "CDLL", spy)
    assert memory._get_libc() is not None
    assert tried == [("libc.so.6", True)]

    def no_soname(name, **kw):
        tried.append((name, kw.get("use_errno")))
        if name is not None:
            raise OSError(name)
        return real(name, **kw)

    tried.clear()
    monkeypatch.setattr(memory, "_libc", None)
    monkeypatch.setattr(memory.ctypes, "CDLL", no_soname)
    assert memory._get_libc() is not None
    assert tried == [("libc.so.6", True), (None, True)]
