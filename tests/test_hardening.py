"""Recovery with wrong or hostile shares, refusals before anything is written, cleanup on a signal."""

import io
import json
import os
import signal
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from src.cli import main as cli
from src.config import MAX_CANDIDATES, MAX_SHARE_TXT
from src.crypto.memory import random_key
from src.errors import ShareError, UsageError
from src.shares import archive, shamir, words
from src.shares.shamir import Share
from tests.test_v2 import RECOVER, ROOT, encrypt, make_zip, work  # noqa: F401  (fixture)


def share_of(path: Path) -> Share:
    return words.parse_share_txt(zipfile.ZipFile(path).read("share.txt").decode())


def as_txt(share: Share, data=None, **fields) -> str:
    """share.txt of `share`, with other words or other fields."""
    values = dict(number=share.number, data=data or share.data, set_id=share.set_id,
                  threshold=share.threshold, total=share.total, label=share.label)
    return words.render_share_txt(Share(**{**values, **fields}), "2026-12-28 12:00")


def recover_py(*args, **kw):
    return subprocess.run([sys.executable, str(RECOVER), *map(str, args)], capture_output=True, text=True,
                          timeout=60, **kw)


# ------------------------------------------- several contents for one number


@pytest.mark.parametrize("bad_first", [True, False])
def test_bad_duplicate_blocks_nothing_in_either_order(work, capsys, bad_first):
    src, r = encrypt(work, t=2, n=3)
    one, two = (share_of(p) for p in r.archives[:2])
    sel = work / "sel"
    sel.mkdir()
    bad, good = ("a.txt", "b.txt") if bad_first else ("b.txt", "a.txt")
    (sel / bad).write_text(as_txt(one, random_key()))
    (sel / good).write_text(as_txt(one))
    (sel / "c.txt").write_text(as_txt(two))
    assert cli.run(["decrypt", str(r.enc), "-s", "sel", "-o", "ok.zip"]) == 0
    assert Path("ok.zip").read_bytes() == src.read_bytes()
    assert f"Share set aside: {bad}: share 1 appears twice" in capsys.readouterr().out

    os.rename(src, "orig.zip")
    out = recover_py(r.enc, *sorted(sel.iterdir()))
    assert out.returncode == 0, out.stdout + out.stderr
    assert Path("doc.zip").read_bytes() == Path("orig.zip").read_bytes()
    assert f"set aside sel/{bad}: share 1 does not match" in out.stdout.replace(str(work) + "/", "")


def test_too_many_candidates_fail_with_the_reason(work, capsys):
    src, r = encrypt(work, t=2, n=2)
    one, two = (share_of(p) for p in r.archives)
    sel = work / "sel"
    sel.mkdir()
    for i in range(MAX_CANDIDATES):
        (sel / f"bad{i}.txt").write_text(as_txt(one, random_key()))
    (sel / "good.txt").write_text(as_txt(one))
    (sel / "two.txt").write_text(as_txt(two))
    assert cli.run(["decrypt", str(r.enc), "-s", "sel", "-o", "x.zip"]) == 2
    assert f"{MAX_CANDIDATES + 1} different shares claim number 1" in capsys.readouterr().err
    out = recover_py(r.enc, *sorted(sel.iterdir()))
    assert out.returncode == 2 and "too many different shares claim the same number (1)" in out.stdout


def test_combinations_are_bounded():
    """16 numbers with 4 contents each would be 4^8 * C(16, 8) attempts."""
    shares = [Share(n, random_key(), f"{n}-{i}") for n in range(1, 17) for i in range(MAX_CANDIDATES)]
    start = time.monotonic()
    with pytest.raises(ShareError, match="too many combinations"):
        shamir.recover(shares, 8)
    assert time.monotonic() - start < 5


def real_shares(threshold, total):
    key = random_key()
    parts = shamir.split(key, threshold, total)
    return key, [Share(i + 1, bytearray(p), f"s{i + 1}") for i, p in enumerate(parts)]


def test_each_share_outside_the_key_is_named_with_its_reason():
    """The valid share 4 stays, the copy of 2 and the share 5 of another key are set aside."""
    key, (s1, s2, s3, s4, s5) = real_shares(3, 5)
    bad2 = Share(2, random_key(), "bad2")
    other = Share(5, random_key(), "s5")
    got = shamir.recover([s1, s2, s3, s4, bad2, other], 3)
    assert bytes(got.key) == bytes(key)
    assert [s.source for s in got.used] == ["s1", "s2", "s3"]
    assert got.rejected == [("bad2", "share 2 appears twice with different content"),
                            ("s5", "does not match the other shares (damaged or from another key)")]


def test_limits_are_inclusive(monkeypatch):
    key, (s1, s2, s3) = real_shares(2, 3)
    copies = [Share(1, random_key(), f"bad{i}") for i in range(MAX_CANDIDATES - 1)]
    got = shamir.recover([s1, *copies, s2], 2)
    assert bytes(got.key) == bytes(key) and len(got.rejected) == MAX_CANDIDATES - 1
    # sizes 2, 2, 1 with a threshold of 2: 2*2 + 2*1 + 2*1 = 8 combinations
    monkeypatch.setattr(shamir, "MAX_COMBINATIONS", 8)
    shares = [s1, Share(1, random_key(), "b1"), s2, Share(2, random_key(), "b2"), s3]
    assert bytes(shamir.recover(shares, 2).key) == bytes(key)
    monkeypatch.setattr(shamir, "MAX_COMBINATIONS", 7)
    with pytest.raises(ShareError, match="too many combinations"):
        shamir.recover(shares, 2)


def test_an_identical_copy_is_kept_once_and_the_next_shares_still_count():
    key, (s1, s2, _) = real_shares(2, 3)
    got = shamir.recover([s1, Share(1, bytearray(s1.data), "copy"), s2], 2)
    assert bytes(got.key) == bytes(key) and got.rejected == []


def test_too_many_combinations_names_the_numbers_claimed_twice():
    shares = [Share(n, random_key(), f"{n}-{i}") for n in range(1, 17)
              for i in range(MAX_CANDIDATES if n <= 10 else 2 if n <= 12 else 1)]
    with pytest.raises(ShareError, match="claim numbers 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12; remove"):
        shamir.recover(shares, 8)


@pytest.mark.parametrize("sizes,threshold", [([1, 1, 1], 2), ([2, 1, 3], 2), ([4] * 5, 3), ([1], 2), ([1] * 6, 2), ([3] * 8, 4)])
def test_count_combinations(sizes, threshold):
    import itertools
    import math

    expected = sum(math.prod(c) for c in itertools.combinations(sizes, threshold))
    assert shamir.count_combinations(sizes, threshold) == expected


# ------------------------------------------------------- --existing-shares


def two_sets(work):
    encrypt(work, t=2, n=3, label="first")
    r = cli.encrypt(str(make_zip(work / "b.zip")), 2, 2, "second", no_image=True)
    return r, make_zip(work / "new.zip")


def test_two_sets_in_one_directory_are_refused(work, capsys):
    two_sets(work)
    assert cli.run(["encrypt", "new.zip", "-l", "n", "--existing-shares", "shares"]) == 1
    err = capsys.readouterr().err
    assert "first, 2 of 3, 3 found" in err and "second, 2 of 2, 2 found" in err
    assert not Path("new.zip.enc").exists()


def test_share_set_chooses(work, capsys):
    second, src = two_sets(work)
    assert cli.run(["encrypt", "new.zip", "-l", "n", "--existing-shares", "shares",
                    "--share-set", second.share_set_id]) == 0
    out = capsys.readouterr().out
    assert second.share_set_id in out and "label second" in out and "belongs to another share set" in out
    only = work / "only"
    only.mkdir()
    for p in second.archives:
        os.rename(p, only / p.name)
    cli.decrypt("new.zip.enc", shares_dir="only", output="ok.zip")
    assert Path("ok.zip").read_bytes() == src.read_bytes()
    make_zip(work / "c.zip")
    with pytest.raises(ShareError, match="no share of set 0000000000000000"):
        cli.encrypt("c.zip", None, None, "x", existing_shares="shares", share_set="0" * 16)


@pytest.mark.parametrize("options", [["-t", "3", "-n", "5"], ["-o", "out"], ["--with-enc"], ["--image-tar", "x"]])
def test_options_without_effect_on_existing_shares_are_refused(work, capsys, options):
    encrypt(work, t=2, n=2)
    make_zip(work / "new.zip")
    assert cli.run(["encrypt", "new.zip", "-l", "n", "--existing-shares", "shares", *options]) == 1
    assert options[0] in capsys.readouterr().err and not Path("new.zip.enc").exists()


def test_shares_of_a_set_that_disagree_are_refused(work):
    _, r = encrypt(work, t=2, n=3)
    Path("shares/x.txt").write_text(as_txt(share_of(r.archives[0]), threshold=3))
    make_zip(work / "new.zip")
    with pytest.raises(ShareError, match="disagree"):
        cli.encrypt("new.zip", None, None, "x", existing_shares="shares")
    assert not Path("new.zip.enc").exists()


# --------------------------------------------------------------- the image


def image_archive(path: Path, config: str = "11" * 32, index: str = "22" * 32) -> Path:
    with tarfile.open(path, "w") as tar:
        for name, data in (("manifest.json", [{"Config": f"blobs/sha256/{config}"}]),
                           ("index.json", {"manifests": [{"digest": f"sha256:{index}"}]})):
            raw = json.dumps(data).encode()
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    return path


def test_no_image_must_be_asked_for(work, capsys, monkeypatch):
    monkeypatch.delenv("FRACTUM_IMAGE_TAR", raising=False)
    make_zip(work / "doc.zip")
    assert cli.run(["encrypt", "doc.zip", "-t", "2", "-n", "2", "-l", "x"]) == 1
    assert "--no-image" in capsys.readouterr().err
    assert not Path("doc.zip.enc").exists() and not Path("shares").exists()


@pytest.mark.parametrize("running,ok", [("11" * 32, True), ("22" * 32, True), ("33" * 32, False)])
def test_image_archive_must_hold_the_running_image(work, monkeypatch, running, ok):
    """Either ID is right: which one Docker shows depends on its image store."""
    monkeypatch.setenv("FRACTUM_IMAGE_DIGEST", "sha256:" + running)
    tar = image_archive(work / "fractum-image.tar")
    if ok:
        encrypt(work, t=2, n=2, image_tar=str(tar))
    else:
        with pytest.raises(UsageError, match="does not hold the running image"):
            encrypt(work, t=2, n=2, image_tar=str(tar))
        assert not Path("doc.zip.enc").exists()


def test_manifest_of_another_version_is_refused(work):
    tar = image_archive(work / "fractum-image.tar")
    lines = archive.tool_manifest(archive.fractum_home(), tar, "sha256:" + "11" * 32).splitlines()
    lines = ["00" * 32 + "  recover.py" if line.endswith("  recover.py") else line for line in lines]
    (work / archive.MANIFEST).write_text("\n".join(lines) + "\n")
    (work / archive.SIGNATURE).write_text("x")
    with pytest.raises(UsageError, match="running version"):
        encrypt(work, t=2, n=2, image_tar=str(tar))
    assert not Path("doc.zip.enc").exists()


def test_archives_carry_what_a_rebuild_needs(work):
    _, r = encrypt(work, t=2, n=2)
    names = zipfile.ZipFile(r.archives[0]).namelist()
    assert "Dockerfile" in names and "build-deps/CHECKSUMS.sha256" in names
    assert any(n.startswith("build-deps/setuptools-") for n in names)


# ------------------------------------------------------------ large archives


def test_with_enc_archives_have_no_total_size_limit(work, monkeypatch):
    monkeypatch.setattr(archive, "MAX_UNCOMPRESSED_TOTAL", 1 << 20, raising=False)  # the limit before the fix
    with zipfile.ZipFile("doc.zip", "w") as z:
        z.writestr("zeros", bytes(3 << 20))
    r = cli.encrypt("doc.zip", 2, 2, "big", with_enc=True, no_image=True)
    cli.decrypt(str(r.enc), shares_dir="shares", output="ok.zip")
    assert Path("ok.zip").read_bytes() == Path("doc.zip").read_bytes()


def test_ratio_only_counts_for_share_txt(work):
    _, r = encrypt(work, t=2, n=2)
    with zipfile.ZipFile(r.archives[0], "a", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros", bytes(5 << 20))
    assert len(archive.collect_shares(Path("shares"))[0]) == 2


# ------------------------------------------------------- labels and display


@pytest.mark.parametrize("label", ["two\nlines", "bell\a", "\x1b[31mred", "x" * 201, "  ", "line\u2028sep"])
def test_labels_that_would_not_come_back_are_refused(work, label):
    with pytest.raises(UsageError):
        encrypt(work, t=2, n=2, label=label)
    assert not Path("doc.zip.enc").exists()


@pytest.mark.parametrize("label", ["x" * 200, "words:", "\u00e9t\u00e9 2026", "a: b"])
def test_accepted_labels_come_back(work, label):
    _, r = encrypt(work, t=2, n=2, label=label)
    assert share_of(r.archives[0]).label == label
    cli.decrypt(str(r.enc), shares_dir="shares", output="ok.zip")


def test_escape_codes_never_reach_the_terminal(work, capsys):
    _, r = encrypt(work, t=2, n=2)
    evil = share_of(r.archives[0])
    Path("shares/\x1b[2Jx.txt").write_text(as_txt(evil, set_id="\x1b]0;pwned\x07"))
    Path("shares/y.txt").write_text(as_txt(evil, set_id="ab" * 8, label="\x1b[31m"))
    assert cli.run(["decrypt", str(r.enc), "-s", "shares", "-o", "ok.zip"]) == 0
    out = capsys.readouterr()
    assert "\x1b" not in out.out + out.err and "\\x1b[2Jx.txt" in out.out
    rec = recover_py(r.enc, *sorted(Path("shares").iterdir()))
    assert "\x1b" not in rec.stdout + rec.stderr and "\x07" not in rec.stdout


def test_reasons_are_printed_when_too_few_shares_remain(work, capsys):
    _, r = encrypt(work, t=2, n=2)
    r.archives[0].write_bytes(b"not a zip")
    assert cli.run(["decrypt", str(r.enc), "-s", "shares", "-o", "x.zip"]) == 2
    out = capsys.readouterr()
    assert f"Share set aside: {r.archives[0].name}: " in out.out and "1 valid share(s) found, 2 needed" in out.err


def test_text_editor_forms_are_read_and_the_rest_is_listed(work):
    src, r = encrypt(work, t=3, n=3)
    a, b, c = r.archives
    Path("shares/bom.txt").write_bytes(b"\xef\xbb\xbf" + as_txt(share_of(a)).encode())
    Path("shares/BLANK.TXT").write_text("\r\n\n" + as_txt(share_of(b)))
    os.rename(c, "shares/C.ZIP")
    a.unlink()
    b.unlink()
    Path("shares/photo.jpg").write_bytes(b"x")
    os.symlink("bom.txt", "shares/link.txt")
    found, rejected = archive.collect_shares(Path("shares"))
    assert sorted(s.number for s in found) == [1, 2, 3]
    assert sorted(n for n, _ in rejected) == ["link.txt", "photo.jpg"]
    os.rename(src, "orig.zip")
    out = recover_py(r.enc, "shares/bom.txt", "shares/BLANK.TXT", "shares/C.ZIP")
    assert out.returncode == 0, out.stdout + out.stderr


# ----------------------------------------------- disk, permissions, signals


def test_archives_are_synced_before_success(work, monkeypatch):
    synced = []
    real = os.fsync

    def spy(fd):
        synced.append(os.readlink(f"/proc/self/fd/{fd}") if Path("/proc/self/fd").exists() else "")
        real(fd)

    monkeypatch.setattr(os, "fsync", spy)
    _, r = encrypt(work, t=2, n=3)
    for p in [*r.archives, r.archives[0].parent, work]:
        assert str(p.resolve()) in synced, p


def test_recover_py_output_is_private(work):
    src, r = encrypt(work, t=2, n=2)
    src.unlink()
    old = os.umask(0)
    try:
        assert recover_py(r.enc, *r.archives).returncode == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat("doc.zip").st_mode) == 0o600


def test_recover_py_keeps_a_part_file_it_did_not_create(work):
    src, r = encrypt(work, t=2, n=2)
    src.unlink()
    Path("doc.zip.part").write_text("someone else's")
    assert recover_py(r.enc, *r.archives).returncode != 0
    assert Path("doc.zip.part").read_text() == "someone else's"


def test_recover_py_reads_64_kib_of_share_txt_at_most(work):
    import resource

    _, r = encrypt(work, t=2, n=2)
    with zipfile.ZipFile("bomb.zip", "w", zipfile.ZIP_DEFLATED) as z:
        with z.open("share.txt", "w") as f:
            for _ in range(1024):
                f.write(bytes(1 << 20))
    limit = 700 << 20
    out = recover_py(r.enc, "bomb.zip", r.archives[0],
                     preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (limit, limit)))
    assert out.returncode == 2 and "bomb.zip: larger than 65536 bytes" in out.stdout, out.stdout + out.stderr[-500:]


def test_recover_py_ignores_a_module_planted_beside_it(work):
    src, r = encrypt(work, t=2, n=2)
    src.unlink()
    Path("tool").mkdir()
    Path("tool/recover.py").write_bytes(RECOVER.read_bytes())
    for name in ("hmac", "zipfile", "signal"):
        Path(f"tool/{name}.py").write_text("raise SystemExit('planted')\n")
    out = subprocess.run([sys.executable, "tool/recover.py", str(r.enc), *map(str, r.archives)],
                         capture_output=True, text=True)
    assert out.returncode == 0 and "planted" not in out.stdout + out.stderr, out.stderr


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("tool", ["fractum", "recover.py"])
def test_a_signal_leaves_no_plaintext(work, tool, signum):
    """Stopped with the whole plaintext in the .part file, just before it is published."""
    src, r = encrypt(work, t=2, n=2)
    src.unlink()
    wait = ("import os, sys, time, runpy\ndef wait(*a):\n"
            "    if not os.path.exists('ready'):\n        open('ready', 'w').close()\n        time.sleep(30)\n")
    if tool == "fractum":
        code = wait + ("os.fsync = wait\nfrom src.cli import main\n"
                       f"sys.argv = ['fractum', 'decrypt', {str(r.enc)!r}, '-s', 'shares', '-o', 'doc.zip']\n"
                       "sys.exit(main.main())\n")
    else:
        code = wait + ("os.rename = wait\n"
                       f"sys.argv = ['recover.py', {str(r.enc)!r}, *{[str(p) for p in r.archives]!r}]\n"
                       f"runpy.run_path({str(RECOVER)!r}, run_name='__main__')\n")
    p = subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": f"{ROOT}:/pytest"},
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(200):
            if Path("ready").exists() or p.poll() is not None:
                break
            time.sleep(0.05)
        assert Path("doc.zip.part").stat().st_size > 0
        p.send_signal(signum)
        assert p.wait(10) == 128 + signum, p.stderr.read()
    finally:
        p.kill()
        p.wait()
    assert not Path("doc.zip.part").exists() and not Path("doc.zip").exists()
