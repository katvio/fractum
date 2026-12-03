"""fractum encrypt / decrypt / -i, on argparse (decision 30).

Commands raise FractumError and never call sys.exit; main() turns the error into
its exit code: 0 success, 1 usage or file, 2 shares, 3 authentication (decision 33).
"""

import argparse
import getpass
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from src.config import VERSION
from src.crypto import fileformat
from src.crypto.machine import check_machine, machine_json
from src.crypto.memory import protect_process, random_key, secure_clear
from src.errors import FractumError, ShareError, UsageError
from src.shares import archive, shamir
from src.shares.shamir import Share
from src.shares.words import WORDS_PER_SHARE, from_words

# A local file header, or the end record alone for an empty archive.
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06")


def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _start() -> List[str]:
    done = protect_process()
    warnings = []
    if not done["memory_locked"]:
        warnings.append("memory not locked (mlockall refused): run the container with --ulimit memlock=-1")
    if not done["core_dumps_off"]:
        warnings.append("core dumps not disabled: key material could reach a crash dump")
    return warnings + check_machine()


@dataclass
class EncryptResult:
    enc: Path
    archives: List[Path]
    threshold: int
    total: int
    share_set_id: str
    warnings: List[str] = field(default_factory=list)


def encrypt(
    input_path: str,
    threshold: Optional[int],
    total: Optional[int],
    label: str,
    existing_shares: Optional[str] = None,
    with_enc: bool = False,
    out_dir: str = "shares",
    image_tar: Optional[str] = None,
) -> EncryptResult:
    warnings = _start()
    src = Path(input_path)
    if not src.is_file():
        raise UsageError(f"{input_path}: no such file")
    with open(src, "rb") as f:
        if f.read(4) not in ZIP_SIGNATURES:
            raise UsageError(f"{input_path} is not a ZIP archive (encrypt only takes a ZIP)")
    if not label or not label.strip():
        raise UsageError("a label is required (-l)")
    enc_path = src.with_name(src.name + ".enc")
    if os.path.lexists(enc_path):
        raise UsageError(f"{enc_path} already exists; refusing to overwrite it")

    now = datetime.now(timezone.utc)
    created = now.strftime("%Y-%m-%d %H:%M")
    stamp = now.strftime("%Y%m%d-%H%M")

    # The image and its signed manifest are checked before anything is written:
    # a refusal after the .enc would leave a file whose key is already gone.
    tar: Optional[Path] = None
    tar_sha256 = ""
    signed = None
    if not existing_shares:
        given = image_tar or os.environ.get("FRACTUM_IMAGE_TAR")
        tar = Path(given) if given else None
        if tar is not None and not tar.is_file():
            raise UsageError(f"image archive {tar} not found")
        if tar is None:
            warnings.append("no fractum-image.tar given: archives hold no Docker image")
        else:
            tar_sha256 = archive._sha256_file(tar)
            signed = archive.signed_manifest(tar, tar_sha256)
            if signed is None:
                warnings.append(
                    f"no {archive.MANIFEST} and {archive.SIGNATURE} beside {tar.name}: "
                    "holders will have to check the image's origin themselves "
                    "and run bootstrap-linux.sh --unsigned")

    shares: List[Share] = []
    if existing_shares:
        found, rejected = archive.collect_shares(Path(existing_shares))
        if not found:
            raise ShareError(f"no share found in {existing_shares}")
        set_id = found[0].set_id
        found = archive.filter_set(found, set_id, rejected)
        threshold, total = found[0].threshold, found[0].total
        rec = shamir.recover(found, threshold, rejected)
        key = rec.key
        for s in found:
            s.wipe()
    else:
        if threshold is None or total is None:
            raise UsageError("-t and -n are required without --existing-shares")
        shamir.check_parameters(threshold, total)
        set_id = shamir.new_share_set_id()
        key = random_key()

    archives: List[Path] = []
    try:
        header = fileformat.Header(
            label=label, created=created, share_set_id=set_id,
            threshold=threshold, total=total, fractum_version=VERSION,
        )
        fd = os.open(enc_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            fileformat.encrypt_file(key, str(src), fd, header)
        except BaseException:
            fileformat._overwrite_and_remove(str(enc_path))
            raise
        if not existing_shares:
            out = Path(out_dir)
            out.mkdir(mode=0o700, parents=True, exist_ok=True)
            machine = machine_json()
            tool_hashes = dict(machine.get("tool_integrity", {}))  # type: ignore[arg-type]
            if tar is not None:
                tool_hashes["fractum-image.tar"] = tar_sha256
            pieces = shamir.split(key, threshold, total)
            try:
                for i, data in enumerate(pieces, start=1):
                    sh = Share(number=i, data=data, set_id=set_id, threshold=threshold, total=total, label=label)
                    archives.append(archive.write_share_archive(
                        out, sh, stamp, created, machine, tar, enc_path if with_enc else None, tool_hashes,
                        signed,
                    ))
            except BaseException:
                for a in archives:
                    a.unlink(missing_ok=True)
                fileformat._overwrite_and_remove(str(enc_path))
                raise
            finally:
                for d in pieces:
                    secure_clear(d)
    finally:
        secure_clear(key)
    return EncryptResult(enc_path, archives, threshold, total, set_id, warnings)


@dataclass
class DecryptResult:
    output: Path
    used: List[str]
    rejected: List[Tuple[str, str]]
    warnings: List[str]


WordsReader = Callable[[int], List[Share]]


def prompt_words(threshold: int) -> List[Share]:
    """Ask for `threshold` shares, 24 words each, without echo (decision 37, V2-40)."""
    shares = []
    while len(shares) < threshold:
        raw = input(f"Share number (1-16) for share {len(shares) + 1} of {threshold}: ").strip()
        if not raw.isdigit() or not 1 <= int(raw) <= 16:
            _out("A share number is between 1 and 16.")
            continue
        words = getpass.getpass(f"The {WORDS_PER_SHARE} words, separated by spaces (hidden): ").split()
        try:
            data = from_words(words)
        except ShareError as exc:
            _out(f"Refused: {exc}. Type this share again.")
            continue
        shares.append(Share(number=int(raw), data=data, source=f"typed share {raw}"))
    return shares


def decrypt(
    enc_path: str,
    shares_dir: Optional[str] = None,
    words: bool = False,
    output: Optional[str] = None,
    read_words: WordsReader = prompt_words,
) -> DecryptResult:
    warnings = _start()
    src = Path(enc_path)
    if not src.is_file():
        raise UsageError(f"{enc_path}: no such file")
    if bool(shares_dir) == bool(words):
        raise UsageError("give either -s DIRECTORY or --words")
    header = fileformat.peek_header(str(src))
    dst = Path(output) if output else (src.with_suffix("") if src.suffix == ".enc" else src.with_name(src.name + ".out"))
    if os.path.lexists(dst):
        raise UsageError(f"{dst} already exists; refusing to overwrite it")

    rejected: List[Tuple[str, str]] = []
    if words:
        found = read_words(header.threshold)
        for s in found:
            s.set_id, s.threshold, s.total = header.share_set_id, header.threshold, header.total
    else:
        found, rejected = archive.collect_shares(Path(shares_dir))  # type: ignore[arg-type]
        if not found and not rejected:
            raise ShareError(f"no share found in {shares_dir}")
        found = archive.filter_set(found, header.share_set_id, rejected)
    try:
        rec = shamir.recover(found, header.threshold, rejected)
    finally:
        for s in found:
            s.wipe()
    try:
        fileformat.decrypt_file(rec.key, str(src), str(dst))
    finally:
        secure_clear(rec.key)
    part = Path(str(dst) + ".part")
    if part.exists() and part.samefile(dst):
        # unlink failed after link: a second name of the plaintext. Removing it
        # here could hit the output, so the user is told instead.
        warnings.append(f"{part} is a second name of {dst} (removal refused by the system); delete it by hand")
    return DecryptResult(dst, [s.source for s in rec.used], rec.rejected, warnings)


# ------------------------------------------------------------------ printing


def print_encrypt(r: EncryptResult) -> None:
    for w in r.warnings:
        _out(f"warning: {w}")
    _out(f"Encrypted: {r.enc}")
    _out(f"Threshold: {r.threshold} of {r.total}   share set {r.share_set_id}")
    if r.archives:
        _out("Share archives:")
        for a in r.archives:
            _out(f"  {a}")
    else:
        _out("Existing shares reused: no new archive written.")


def print_decrypt(r: DecryptResult) -> None:
    for w in r.warnings:
        _out(f"warning: {w}")
    _out(f"Decrypted: {r.output}")
    _out(f"Shares used: {', '.join(r.used)}")
    for src, why in r.rejected:
        _out(f"Share set aside: {src}: {why}")


# ---------------------------------------------------------------- arguments


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fractum", description="Encrypt a ZIP archive and split its key into shares.")
    p.add_argument("--version", action="version", version=f"fractum {VERSION}")
    p.add_argument("-i", "--interactive", action="store_true", help="guided mode")
    sub = p.add_subparsers(dest="command")

    e = sub.add_parser("encrypt", help="encrypt a ZIP archive")
    e.add_argument("archive")
    e.add_argument("-t", "--threshold", type=int)
    e.add_argument("-n", "--shares", type=int, dest="total")
    e.add_argument("-l", "--label", required=True)
    e.add_argument("--existing-shares", metavar="DIRECTORY")
    e.add_argument("--with-enc", action="store_true", help="put a copy of the .enc in every archive")
    e.add_argument("-o", "--out-dir", default="shares")
    e.add_argument("--image-tar", help="fractum-image.tar to put in every archive")

    d = sub.add_parser("decrypt", help="decrypt a .enc file")
    d.add_argument("file")
    g = d.add_mutually_exclusive_group(required=True)
    g.add_argument("-s", "--shares-dir", metavar="DIRECTORY")
    g.add_argument("--words", action="store_true", help="type the shares as words")
    d.add_argument("-o", "--output")
    return p


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits 2 on usage errors; Fractum uses 1
        return 0 if exc.code == 0 else 1
    try:
        if args.interactive:
            from src.cli.interactive import menu

            return menu()
        if args.command == "encrypt":
            print_encrypt(encrypt(args.archive, args.threshold, args.total, args.label,
                                  args.existing_shares, args.with_enc, args.out_dir, args.image_tar))
            return 0
        if args.command == "decrypt":
            print_decrypt(decrypt(args.file, args.shares_dir, args.words, args.output))
            return 0
        parser.print_help()
        return 1
    except FractumError as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return exc.exit_code
    except OSError as exc:  # disk full, permissions: no traceback, nothing left behind by fileformat
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 1


def main() -> int:
    code = run()
    sys.exit(code)
