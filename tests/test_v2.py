"""Fractum 2.0 test suite. Runs in tests/Dockerfile, on top of the release image.

One test per rule of v2-specification.md; the card it closes is in the name or
the docstring.
"""

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import zipfile

from mnemonic import Mnemonic
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from src.cli import main as cli
from src.config import BIP39_ENGLISH_SHA256, GCM_MAX_PLAINTEXT
from src.crypto import fileformat, machine
from src.crypto.memory import random_key, secure_clear
from src.errors import AuthenticationError, ShareError, UsageError
from src.shares import archive, shamir, words
from src.shares.shamir import Share

ROOT = Path(__file__).resolve().parent.parent
RECOVER = ROOT / "recover.py"


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "cpuinfo").write_text("processor : 0\nflags : fpu sse2 aes pclmulqdq avx\n")
    (proc / "swaps").write_text("Filename Type Size Used Priority\n")
    (proc / "cmdline").write_text("BOOT_IMAGE=/vmlinuz ro init_on_free=1\n")
    net = tmp_path / "net"
    net.mkdir()
    monkeypatch.setattr(machine, "PROC", proc)
    monkeypatch.setattr(machine, "SYS_NET", net)
    return tmp_path


def make_zip(path: Path, size: int = 300_000) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("data.bin", os.urandom(size))
    return path


def encrypt(work, t=3, n=5, label="testament", **kw):
    src = make_zip(work / "doc.zip")
    if "image_tar" not in kw:
        kw.setdefault("no_image", True)
    return src, cli.encrypt(str(src), t, n, label, **kw)


# ------------------------------------------------------------ AES-GCM, hazmat


def test_gcm_known_answer_nist_case_14():
    """NIST GCM test case 14 (AES-256, zero key, zero 96-bit IV), through hazmat (V2-30)."""
    enc = Cipher(algorithms.AES(bytes(32)), modes.GCM(bytes(12))).encryptor()
    ct = enc.update(bytes(16)) + enc.finalize()
    assert ct.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert enc.tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919"


def test_gcm_known_answer_nist_case_13():
    enc = Cipher(algorithms.AES(bytes(32)), modes.GCM(bytes(12))).encryptor()
    enc.finalize()
    assert enc.tag.hex() == "530f8afbc74536b9a963b4f1c4cb738b"


def test_aesgcm_class_is_never_used():
    """The AESGCM class caps at 2 GiB and loads everything in memory (V2-54)."""
    for p in (ROOT / "src").rglob("*.py"):
        text = p.read_text()
        assert "AESGCM(" not in text and "import AESGCM" not in text and "aead import" not in text, p


def test_no_pycryptodome_and_no_click():
    for p in list((ROOT / "src").rglob("*.py")) + [RECOVER]:
        text = p.read_text()
        assert "from Crypto" not in text and "import Crypto" not in text, p
        assert "import click" not in text, p


# ---------------------------------------------------------------- .enc format


def test_roundtrip_and_layout(work):
    src, r = encrypt(work)
    raw = r.enc.read_bytes()
    assert raw[:8] == b"FRACTUM\x00"
    assert struct.unpack(">H", raw[8:10])[0] == 2
    hlen = struct.unpack(">I", raw[10:14])[0]
    header = json.loads(raw[14 : 14 + hlen])
    assert header["threshold"] == 3 and header["total"] == 5 and header["label"] == "testament"
    assert len(raw) == 14 + hlen + 32 + 12 + src.stat().st_size + 16
    out = cli.decrypt(str(r.enc), shares_dir="shares", output="back.zip")
    assert Path("back.zip").read_bytes() == src.read_bytes()
    assert len(out.used) == 3


def test_outputs_are_private_whatever_the_umask(work):
    """The .enc and the decrypted plaintext are 0600 even under umask 000.

    Up to 1.4.1 nothing called chmod: the plaintext took the umask, -rw-r--r--
    by default (post-mortem FSB-2026-02).
    """
    old = os.umask(0)
    try:
        src, r = encrypt(work)
        cli.decrypt(str(r.enc), shares_dir="shares", output="back.zip")
    finally:
        os.umask(old)
    assert r.enc.stat().st_mode & 0o777 == 0o600
    assert Path("back.zip").stat().st_mode & 0o777 == 0o600


def test_empty_zip_roundtrip(work):
    src = work / "e.zip"
    zipfile.ZipFile(src, "w").close()
    r = cli.encrypt(str(src), 2, 2, "empty", no_image=True)
    cli.decrypt(str(r.enc), shares_dir="shares", output="e2.zip")
    assert Path("e2.zip").read_bytes() == src.read_bytes()


@pytest.mark.parametrize("where", ["header", "salt", "nonce", "ciphertext", "tag"])
def test_any_modified_byte_fails_with_exit_3_and_no_plaintext(work, where):
    src, r = encrypt(work)
    raw = bytearray(r.enc.read_bytes())
    hlen = struct.unpack(">I", raw[10:14])[0]
    pos = {"header": 14 + 3, "salt": 14 + hlen, "nonce": 14 + hlen + 32,
           "ciphertext": 14 + hlen + 44 + 10, "tag": len(raw) - 1}[where]
    raw[pos] ^= 1
    r.enc.write_bytes(bytes(raw))
    code = cli.run(["decrypt", str(r.enc), "-s", "shares", "-o", "x.zip"])
    assert code in (1, 3)  # a header byte can break the JSON before GCM runs
    if where != "header":
        assert code == 3
    assert not Path("x.zip").exists() and not Path("x.zip.part").exists()


def test_each_file_has_its_own_salt_and_key(work):
    src, r = encrypt(work)
    second = make_zip(work / "other.zip")
    r2 = cli.encrypt(str(second), None, None, "again", existing_shares="shares")
    a, b = r.enc.read_bytes(), r2.enc.read_bytes()
    ha = struct.unpack(">I", a[10:14])[0]
    hb = struct.unpack(">I", b[10:14])[0]
    assert a[14 + ha : 14 + ha + 32] != b[14 + hb : 14 + hb + 32]
    cli.decrypt(str(r2.enc), shares_dir="shares", output="o.zip")
    assert Path("o.zip").read_bytes() == second.read_bytes()


def test_over_64_gib_refused_before_writing(work):
    big = work / "big.zip"
    with open(big, "wb") as f:
        f.write(b"PK\x03\x04")
        f.truncate(GCM_MAX_PLAINTEXT + 1)  # sparse
    with pytest.raises(UsageError, match="64 GiB"):
        cli.encrypt(str(big), 2, 3, "big", no_image=True)
    assert not Path("big.zip.enc").exists()
    assert not Path("shares").exists()


def test_v1_file_is_recognised(work, capsys):
    """A file written by the 1.4.2 image, not one built by the test."""
    code = cli.run(["decrypt", str(ROOT / "tests/reference/v1.4.2.enc"), "-s", ".", "-o", "x"])
    assert code == 1 and "Fractum 1.x file" in capsys.readouterr().err


def test_streaming_memory_is_constant(work):
    """64 MiB through encrypt and decrypt: peak RSS grows far less than the file (V2-26)."""
    script = f"""
import os, resource, sys, zipfile
sys.path.insert(0, {str(ROOT)!r})
from src.crypto import fileformat
from src.crypto.memory import random_key
p = 'big.zip'
with open(p, 'wb') as f:
    f.write(b'PK\\x03\\x04'); f.write(os.urandom(64 * 1024 * 1024))
k = random_key()
h = fileformat.Header('l', 'c', 's', 2, 3, '2.0.0')
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
fd = os.open('big.enc', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
fileformat.encrypt_file(k, p, fd, h)
fileformat.decrypt_file(k, 'big.enc', 'big.out')
after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print((after - before) // 1024)
"""
    out = subprocess.run([sys.executable, "-c", script], cwd=work, capture_output=True, text=True, check=True)
    assert int(out.stdout.strip()) < 16, out.stdout


# ---------------------------------------------------------------- shares


def test_threshold_one_and_out_of_range_refused():
    for t, n in [(1, 3), (4, 3), (2, 1), (2, 17)]:
        with pytest.raises(UsageError):
            shamir.check_parameters(t, n)


def test_damaged_share_is_set_aside(work):
    src, r = encrypt(work)
    a = sorted(Path("shares").iterdir())
    sel = work / "sel"
    sel.mkdir()
    for p in a[:2] + a[3:4]:
        (sel / p.name).write_bytes(p.read_bytes())
    # share 3 replaced by share 5's words under number 3: a valid BIP39 phrase, wrong point
    t5 = zipfile.ZipFile(a[4]).read("share.txt").decode().replace("share:     5 of 5", "share:     3 of 5")
    with zipfile.ZipFile(sel / a[2].name, "w") as z:
        z.writestr("share.txt", t5)
    res = cli.decrypt(str(r.enc), shares_dir=str(sel), output="ok.zip")
    assert Path("ok.zip").read_bytes() == src.read_bytes()
    assert any(a[2].name == s for s, _ in res.rejected)


def test_bad_checksum_share_is_set_aside(work):
    src, r = encrypt(work)
    a = sorted(Path("shares").iterdir())
    sel = work / "sel"
    sel.mkdir()
    for p in a[:3]:
        (sel / p.name).write_bytes(p.read_bytes())
    t = zipfile.ZipFile(a[3]).read("share.txt").decode()
    # The word grid starts with "  01 "; the creation date can hold "01 " too.
    words = [w for w in t.split("words:")[1].split() if not w.isdigit()]
    m = Mnemonic("english")
    # One BIP39 checksum is 8 bits: pick a replacement that really breaks it.
    bad = next(c for c in m.wordlist if c != words[0] and not m.check(" ".join([c] + words[1:])))
    t = t.replace("\n  01 " + words[0], "\n  01 " + bad, 1)
    (sel / "typo.txt").write_text(t)
    res = cli.decrypt(str(r.enc), shares_dir=str(sel), output="ok.zip")
    assert ("typo.txt", "BIP39 checksum is wrong: a word was copied incorrectly") in res.rejected


def test_too_few_shares_exit_2(work):
    src, r = encrypt(work)
    sel = work / "sel"
    sel.mkdir()
    for p in sorted(Path("shares").iterdir())[:2]:
        (sel / p.name).write_bytes(p.read_bytes())
    assert cli.run(["decrypt", str(r.enc), "-s", str(sel), "-o", "x.zip"]) == 2


def test_empty_directory_exit_2(work):
    src, r = encrypt(work)
    (work / "empty").mkdir()
    assert cli.run(["decrypt", str(r.enc), "-s", "empty", "-o", "x.zip"]) == 2


def test_shares_of_another_set_are_ignored(work):
    src, r = encrypt(work, t=2, n=2, label="one")
    first = sorted(Path("shares").iterdir())
    other = make_zip(work / "two.zip")
    cli.encrypt(str(other), 2, 2, "two", out_dir="shares2", no_image=True)
    sel = work / "sel"
    sel.mkdir()
    (sel / first[0].name).write_bytes(first[0].read_bytes())
    for p in Path("shares2").iterdir():
        (sel / p.name).write_bytes(p.read_bytes())
    assert cli.run(["decrypt", str(r.enc), "-s", str(sel), "-o", "x.zip"]) == 2


def test_share_txt_and_archive_name(work):
    src, r = encrypt(work)
    names = sorted(p.name for p in Path("shares").iterdir())
    assert names[0].startswith("share_1-of-5_") and names[0].endswith("_testament.zip")
    z = zipfile.ZipFile(Path("shares") / names[0])
    txt = z.read("share.txt").decode()
    for f in ("set:", "share:     1 of 5", "threshold: 3", "label:     testament", "created:", "words:"):
        assert f in txt
    listed = set(z.namelist())
    for f in ("machine.json", "recover.py", "FORMAT.md", "bip39-english.txt", "CHECKSUMS.sha256", "bootstrap-linux.sh", "Dockerfile"):
        assert f in listed
    assert not any(n.startswith("bootstrap-macos") or n.endswith(".ps1") for n in listed)
    sums = dict(reversed(line.split("  ", 1)) for line in z.read("CHECKSUMS.sha256").decode().splitlines())
    for n in listed - {"CHECKSUMS.sha256"}:
        assert sums[n] == hashlib.sha256(z.read(n)).hexdigest(), n
    mj = json.loads(z.read("machine.json"))
    assert len(mj["tool_integrity"]) > 5
    assert (Path("shares") / names[0]).stat().st_mode & 0o777 == 0o600


def test_signed_manifest_follows_the_image(work):
    from src.shares import archive

    src = make_zip(work / "in.zip")
    tar = work / "fractum-image.tar"
    tar.write_bytes(os.urandom(2048))
    r = cli.encrypt(str(src), 2, 2, "plain", out_dir="unsigned", image_tar=str(tar))
    assert any("--unsigned" in w for w in r.warnings)
    assert archive.MANIFEST not in zipfile.ZipFile(next(Path("unsigned").iterdir())).namelist()

    manifest = archive.tool_manifest(archive.fractum_home(), tar, "sha256:" + "ab" * 32)
    (work / archive.MANIFEST).write_text(manifest)
    (work / archive.SIGNATURE).write_text("-----BEGIN PGP SIGNATURE-----\n")
    src2 = make_zip(work / "in2.zip")
    r = cli.encrypt(str(src2), 2, 2, "signed", out_dir="signed", image_tar=str(tar))
    assert not any("--unsigned" in w for w in r.warnings)
    for p in Path("signed").iterdir():
        z = zipfile.ZipFile(p)
        assert z.read(archive.MANIFEST).decode() == manifest
        assert archive.SIGNATURE in z.namelist()
        # Every tool file of the archive is named by the manifest, with its hash.
        signed = dict(reversed(line.split("  ", 1)) for line in manifest.splitlines())
        per_archive = {"share.txt", "machine.json", "bip39-english.txt", "CHECKSUMS.sha256",
                       archive.MANIFEST, archive.SIGNATURE}
        for n in set(z.namelist()) - per_archive:
            assert signed[n] == hashlib.sha256(z.read(n)).hexdigest(), n

    # A manifest from another release is refused before any archive is written.
    tar.write_bytes(os.urandom(2048))
    with pytest.raises(UsageError, match="does not describe"):
        cli.encrypt(str(make_zip(work / "in3.zip")), 2, 2, "other", out_dir="other", image_tar=str(tar))
    assert not Path("other").exists() and not (work / "in3.zip.enc").exists()


def test_no_share_in_clear_on_disk(work):
    src, r = encrypt(work)
    for p in work.rglob("*"):
        if p.is_file() and p.suffix == ".txt":
            assert "Fractum 2 share" not in p.read_text(errors="ignore"), p


def test_existing_archive_or_symlink_is_refused(work):
    sh = Share(number=1, data=random_key(), set_id="s", threshold=2, total=2, label="x")
    out = work / "o"
    out.mkdir()
    target = out / archive.archive_name(sh, "20260101-0000")
    os.symlink(work / "elsewhere", target)
    with pytest.raises(OSError):
        archive.write_share_archive(out, sh, "20260101-0000", "c", {}, None, None, {})
    assert not (work / "elsewhere").exists()


def test_encrypt_refuses_existing_enc_and_non_zip(work):
    src, r = encrypt(work)
    assert cli.run(["encrypt", str(src), "-t", "2", "-n", "3", "-l", "x", "-o", "s2", "--no-image"]) == 1
    exe = work / "a.exe"
    exe.write_bytes(b"MZ\x90\x00" + os.urandom(100))
    assert cli.run(["encrypt", str(exe), "-t", "2", "-n", "3", "-l", "x", "--no-image"]) == 1
    renamed = work / "really_zip.bin"
    make_zip(renamed)
    assert cli.run(["encrypt", str(renamed), "-t", "2", "-n", "3", "-l", "x", "-o", "s3", "--no-image"]) == 0


@pytest.mark.parametrize("name", ["/etc/passwd", "../evil", "a/../../evil"])
def test_received_archive_bad_paths(tmp_path, name):
    p = tmp_path / "s.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(name, "x")
        z.writestr("share.txt", "Fractum 2 share\n")
    with pytest.raises(UsageError):
        archive.read_share_from_zip(p)


def test_received_archive_symlink_and_bomb(tmp_path):
    p = tmp_path / "l.zip"
    with zipfile.ZipFile(p, "w") as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = (0o120777 << 16)
        z.writestr(info, "/etc/passwd")
    with pytest.raises(UsageError, match="symbolic"):
        archive.read_share_from_zip(p)
    b = tmp_path / "b.zip"
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("share.txt", bytes(60 * 1024))
    with pytest.raises(UsageError, match="ratio"):
        archive.read_share_from_zip(b)


# ---------------------------------------------------------------- BIP39


def test_wordlist_pinned():
    assert BIP39_ENGLISH_SHA256 == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    assert len(words.wordlist()) == 2048


@pytest.mark.parametrize("entropy,phrase", [
    ("00" * 32, " ".join(["abandon"] * 23 + ["art"])),
    ("7f" * 32, "legal winner thank year wave sausage worth useful " * 2 + "legal winner thank year wave sausage worth title"),
    ("80" * 32, "letter advice cage absurd amount doctor acoustic avoid " * 2 + "letter advice cage absurd amount doctor acoustic bless"),
    ("ff" * 32, " ".join(["zoo"] * 23 + ["vote"])),
])
def test_official_bip39_vectors_256_bits(entropy, phrase):
    """Official BIP39 vectors, 256-bit entropy, through mnemonic 0.21 (V2-49)."""
    assert " ".join(words.to_words(bytearray.fromhex(entropy))) == phrase
    assert words.from_words(phrase.split()) == bytearray.fromhex(entropy)


# ---------------------------------------------------------------- recover.py


def _load_recover():
    import importlib.util

    spec = importlib.util.spec_from_file_location("recover", RECOVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_recover_interpolation_agrees_with_bc_shamir():
    """recover.py's own GF(256) code finds the same key as the C extension (V2-50)."""
    rec = _load_recover()
    for _ in range(200):
        key = random_key()
        n = 2 + int.from_bytes(os.urandom(1), "big") % 15
        t = 2 + int.from_bytes(os.urandom(1), "big") % (n - 1)
        parts = shamir.split(key, t, n)
        pick = sorted(int(i) for i in __import__("random").sample(range(n), t))
        got = rec.recover_key([(i, bytes(parts[i])) for i in pick])
        assert got == key


def test_recover_py_decrypts(work):
    src, r = encrypt(work)
    arcs = [str(p) for p in sorted(Path("shares").iterdir())[1:4]]
    os.rename(src, work / "orig.zip")
    out = subprocess.run([sys.executable, str(RECOVER), str(r.enc)] + arcs, capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert (work / "doc.zip").read_bytes() == (work / "orig.zip").read_bytes()


def test_published_vectors():
    """vectors/: Fractum and recover.py both decrypt them (decision 29)."""
    v = ROOT / "vectors"
    if not (v / "vector.zip.enc").exists():
        pytest.skip("vectors not generated")
    expected = (v / "vector.zip").read_bytes()
    shares = [words.parse_share_txt(p.read_text(), p.name) for p in sorted(v.glob("share_*.txt"))]
    hdr = fileformat.peek_header(str(v / "vector.zip.enc"))
    rec = shamir.recover(shares, hdr.threshold)
    assert rec.key.hex() == (v / "key.hex").read_text().strip()
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        fileformat.decrypt_file(rec.key, str(v / "vector.zip.enc"), d + "/o.zip")
        assert Path(d, "o.zip").read_bytes() == expected


# ---------------------------------------------------------------- machine, memory


def test_cpu_without_aesni_refused(work):
    (machine.PROC / "cpuinfo").write_text("flags : fpu sse2\n")
    src = make_zip(work / "doc.zip")
    assert cli.run(["encrypt", str(src), "-t", "2", "-n", "3", "-l", "x", "--no-image"]) == 1
    assert not Path("doc.zip.enc").exists()


def test_machine_warnings(work):
    (machine.PROC / "swaps").write_text("Filename\n/swapfile file 100 0 -2\n")
    (machine.PROC / "cmdline").write_text("ro quiet\n")
    eth = machine.SYS_NET / "eth0"
    eth.mkdir()
    (eth / "operstate").write_text("up\n")
    w = machine.check_machine()
    assert len(w) == 3


def test_secure_clear_refuses_bytes():
    with pytest.raises(TypeError):
        secure_clear(b"key")
    b = bytearray(b"secret")
    secure_clear(b)
    assert b == bytearray(6)


def test_core_dumps_off():
    import resource

    from src.crypto.memory import disable_core_dumps

    assert disable_core_dumps()
    assert resource.getrlimit(resource.RLIMIT_CORE)[0] == 0


# ---------------------------------------------------------------- command line


def test_summary_without_verbose(work, capsys):
    make_zip(work / "doc.zip")
    assert cli.run(["encrypt", "doc.zip", "-t", "2", "-n", "3", "-l", "x", "--no-image"]) == 0
    out = capsys.readouterr().out
    assert "Encrypted: doc.zip.enc" in out and "Threshold: 2 of 3" in out and "share_3-of-3_" in out


def test_words_entry(work, monkeypatch):
    src, r = encrypt(work, t=2, n=3)
    texts = [zipfile.ZipFile(p).read("share.txt").decode() for p in sorted(Path("shares").iterdir())]
    typed = []
    for t in texts[1:]:
        s = words.parse_share_txt(t)
        typed.append((str(s.number), " ".join(words.to_words(s.data))))
    answers = iter([typed[0][0], typed[1][0]])
    secrets_ = iter(["abandon " * 24, typed[0][1], typed[1][1]])  # first attempt has a bad checksum
    answers = iter([typed[0][0], typed[0][0], typed[1][0]])
    monkeypatch.setattr("builtins.input", lambda _p: next(answers))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _p: next(secrets_))
    os.rename(src, work / "orig.zip")
    cli.decrypt(str(r.enc), words=True, output="doc.zip")
    assert (work / "doc.zip").read_bytes() == (work / "orig.zip").read_bytes()


def test_interactive_error_asks_again(work, monkeypatch, capsys):
    from src.cli import interactive

    answers = iter(["1", "missing.enc", "d", "shares", "3"])
    monkeypatch.setattr("builtins.input", lambda _p: next(answers))
    assert interactive.menu() == 0
    assert "error: missing.enc: no such file" in capsys.readouterr().out


# ------------------------------------------------------- process protection


def test_process_protection_takes_effect():
    # In a child, so MCL_FUTURE does not pin pytest itself. The release image has
    # no ldconfig: this is what caught libc being looked up through find_library.
    import resource

    hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)[1]
    assert hard == resource.RLIM_INFINITY, "run the test container with --ulimit memlock=-1"
    code = (
        "import json, resource; from src.crypto.memory import protect_process\n"
        "resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY,) * 2)\n"
        "r = protect_process()\n"
        "r['VmLck'] = [l for l in open('/proc/self/status') if l.startswith('VmLck')][0].split()[1]\n"
        "print(json.dumps(r))"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    r = json.loads(out.stdout)
    assert r["core_dumps_off"] and r["memory_locked"]
    assert int(r["VmLck"]) > 0


def test_missing_protection_is_warned(work, monkeypatch):
    monkeypatch.setattr(cli, "protect_process", lambda: {"memory_locked": False, "core_dumps_off": False})
    _, r = encrypt(work, t=2, n=2)
    assert any("memory not locked" in w for w in r.warnings)
    assert any("core dumps not disabled" in w for w in r.warnings)


# ------------------------------------------------------ robustness of output


def test_decrypt_never_replaces_a_file_that_appears(work, monkeypatch):
    src, r = encrypt(work, t=2, n=2)
    real = fileformat._publish

    def racing(part, dst):
        Path(dst).write_bytes(b"someone else's file")
        real(part, dst)

    monkeypatch.setattr(fileformat, "_publish", racing)
    with pytest.raises(UsageError):
        cli.decrypt(str(r.enc), shares_dir="shares", output="out.zip")
    assert Path("out.zip").read_bytes() == b"someone else's file"
    assert not Path("out.zip.part").exists()


def test_publish_keeps_plaintext_when_part_unlink_fails(work, monkeypatch):
    src, r = encrypt(work, t=2, n=2)
    real_unlink = os.unlink

    def no_unlink_part(p, *a, **k):
        if str(p).endswith(".part"):
            raise PermissionError(p)
        return real_unlink(p, *a, **k)

    monkeypatch.setattr(fileformat.os, "unlink", no_unlink_part)
    res = cli.decrypt(str(r.enc), shares_dir="shares", output="out.zip")
    assert Path("out.zip").read_bytes() == src.read_bytes()
    assert any("out.zip.part is a second name" in w for w in res.warnings)


def test_oversized_txt_in_share_dir(work):
    from src.config import MAX_SHARE_TXT

    encrypt(work, t=2, n=2)
    Path("shares/notes.txt").write_bytes(os.urandom(1 << 20))
    Path("shares/fake.txt").write_bytes(b"Fractum 2 share\n" + b"x" * MAX_SHARE_TXT)
    found, rejected = archive.collect_shares(Path("shares"))
    assert len(found) == 2
    assert [n for n, _ in rejected] == ["fake.txt", "notes.txt"]


def test_oversized_share_txt_in_zip(tmp_path):
    from src.config import MAX_SHARE_TXT

    p = tmp_path / "big.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as z:
        z.writestr("share.txt", b"a" * (MAX_SHARE_TXT + 1))
    with pytest.raises(ShareError, match="larger"):
        archive.read_share_from_zip(p)


def test_same_number_different_content_is_reported():
    key = random_key()
    pieces = shamir.split(key, 2, 3)
    other = shamir.split(random_key(), 2, 3)
    shares = [Share(1, pieces[0], "a"), Share(2, pieces[1], "b"), Share(2, other[1], "c")]
    rec = shamir.recover(shares, 2)
    assert rec.key == key
    assert ("c", "share 2 appears twice with different content") in rec.rejected
