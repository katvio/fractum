"""Share archives: writing them, and reading the ones received back.

A share never touches the disk in clear: share.txt is written straight into its
archive, which is opened with O_EXCL and O_NOFOLLOW, mode 0600 (decision 15).
Each archive carries everything needed to decrypt without network (decisions 17,
27, 28): the image, recover.py, the wheels, FORMAT.md, the source.
"""

import hashlib
import json
import os
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from src.config import MAX_COMPRESSION_RATIO, MAX_SHARE_TXT, MAX_UNCOMPRESSED_TOTAL
from src.errors import ShareError, UsageError
from src.shares.shamir import Share
from src.shares.words import parse_share_txt, render_share_txt

# Files of the tool copied into every archive, relative to FRACTUM_HOME.
TOOL_FILES = [
    "recover.py",
    "FORMAT.md",
    "README.md",
    "LICENSE",
    "TRADEMARK.md",
    "SECURITY.md",
    "Dockerfile",
    "bootstrap-linux.sh",
    "setup.py",
    "fractum-signing-key.asc",
]
TOOL_DIRS = ["src", "packages", "vectors"]
SKIP_PARTS = {"__pycache__", ".pytest_cache"}
SKIP_SUFFIXES = {".so", ".pyc"}

# Published with each release next to fractum-image.tar, then signed by the
# holder of the release key. It cannot live in the image: it names the image ID.
MANIFEST = "TOOL_MANIFEST.sha256"
SIGNATURE = MANIFEST + ".asc"
IMAGE_ENTRY = "@image"


def fractum_home() -> Path:
    return Path(os.environ.get("FRACTUM_HOME", Path(__file__).resolve().parents[2]))


def archive_name(share: Share, stamp: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in share.label)[:60] or "fractum"
    return f"share_{share.number}-of-{share.total}_{stamp}_{safe}.zip"


def _tool_entries(home: Path) -> List[Tuple[str, Path]]:
    entries = []
    for name in TOOL_FILES:
        p = home / name
        if p.is_file():
            entries.append((name, p))
    for d in TOOL_DIRS:
        root = home / d
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and not (SKIP_PARTS & set(p.parts)) and p.suffix not in SKIP_SUFFIXES:
                entries.append((str(p.relative_to(home)), p))
    return entries


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def tool_manifest(home: Path, image_tar: Path, image_id: str) -> str:
    """What the release key signs: every tool file of an archive, the image archive, the image ID.

    bootstrap-linux.sh checks the files with sha256sum and the loaded image
    against the @image line.
    """
    lines = [f"{_sha256_file(p)}  {arc}" for arc, p in _tool_entries(home)]
    lines.append(f"{_sha256_file(image_tar)}  fractum-image.tar")
    lines.append(f"{image_id}  {IMAGE_ENTRY}")
    return "\n".join(lines) + "\n"


def signed_manifest(image_tar: Path, tar_sha256: str) -> Optional[Tuple[Path, Path]]:
    """The manifest and its signature beside the image archive, or None if either is missing.

    A manifest that does not name this image archive is refused: copied into
    every share archive, it would make bootstrap-linux.sh fail for every holder.
    """
    manifest, signature = image_tar.with_name(MANIFEST), image_tar.with_name(SIGNATURE)
    if not (manifest.is_file() and signature.is_file()):
        return None
    listed = [line.split("  ", 1)[0] for line in manifest.read_text().splitlines()
              if line.endswith("  fractum-image.tar")]
    if listed != [tar_sha256]:
        raise UsageError(f"{manifest} does not describe {image_tar}: take both from the same release")
    return manifest, signature


def write_share_archive(
    out_dir: Path,
    share: Share,
    stamp: str,
    created: str,
    machine: Dict[str, object],
    image_tar: Optional[Path],
    enc_path: Optional[Path],
    tool_hashes: Dict[str, str],
    signed: Optional[Tuple[Path, Path]] = None,
) -> Path:
    path = out_dir / archive_name(share, stamp)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    sums: List[Tuple[str, str]] = []
    try:
        with os.fdopen(fd, "wb") as raw, zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
            share_txt = render_share_txt(share, created).encode()
            zf.writestr("share.txt", share_txt)
            sums.append((hashlib.sha256(share_txt).hexdigest(), "share.txt"))

            mj = json.dumps(machine, indent=2, sort_keys=True).encode()
            zf.writestr("machine.json", mj)
            sums.append((hashlib.sha256(mj).hexdigest(), "machine.json"))

            from src.shares.words import wordlist

            wl = ("\n".join(wordlist()) + "\n").encode()
            zf.writestr("bip39-english.txt", wl)
            sums.append((hashlib.sha256(wl).hexdigest(), "bip39-english.txt"))

            for arc, p in _tool_entries(fractum_home()):
                zf.write(p, arc)
                sums.append((tool_hashes.get(arc) or _sha256_file(p), arc))
            if image_tar is not None:
                # Already compressed layers: deflate gains almost nothing.
                zf.write(image_tar, "fractum-image.tar", compress_type=zipfile.ZIP_STORED)
                sums.append((tool_hashes.get("fractum-image.tar") or _sha256_file(image_tar), "fractum-image.tar"))
            for p in signed or ():
                zf.write(p, p.name)
                sums.append((_sha256_file(p), p.name))
            if enc_path is not None:
                zf.write(enc_path, enc_path.name, compress_type=zipfile.ZIP_STORED)
                sums.append((_sha256_file(enc_path), enc_path.name))

            zf.writestr("CHECKSUMS.sha256", "".join(f"{h}  {n}\n" for h, n in sums))
    except BaseException:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        raise
    return path


# ---------------------------------------------------------------- reading back


def validate_zip(zf: zipfile.ZipFile, source: str) -> None:
    """Refuse absolute paths, ../, symlinks, ratio > 200, total > 10 GiB (decision 24)."""
    total = 0
    for info in zf.infolist():
        name = info.filename
        if name.startswith("/") or name.startswith("\\") or (len(name) > 1 and name[1] == ":"):
            raise UsageError(f"{source}: absolute path in archive: {name}")
        if ".." in Path(name.replace("\\", "/")).parts:
            raise UsageError(f"{source}: path leaves the archive: {name}")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise UsageError(f"{source}: symbolic link in archive: {name}")
        if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            raise UsageError(f"{source}: compression ratio above {MAX_COMPRESSION_RATIO}: {name}")
        total += info.file_size
        if total > MAX_UNCOMPRESSED_TOTAL:
            raise UsageError(f"{source}: archive expands beyond 10 GiB")


def read_share_from_zip(path: Path) -> Share:
    try:
        with zipfile.ZipFile(path) as zf:
            validate_zip(zf, path.name)
            try:
                with zf.open("share.txt") as f:
                    raw = f.read(MAX_SHARE_TXT + 1)
            except KeyError as exc:
                raise ShareError(f"{path.name}: no share.txt inside") from exc
            if len(raw) > MAX_SHARE_TXT:
                raise ShareError(f"{path.name}: share.txt is larger than {MAX_SHARE_TXT} bytes")
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, NotImplementedError, RuntimeError,
            ValueError, OSError) as exc:
        # A damaged member surfaces from zlib or as a truncated stream, a bad
        # offset as EINVAL from seek, an unknown method or an encrypted member
        # from zipfile itself.
        raise ShareError(f"{path.name}: not a valid ZIP ({type(exc).__name__})") from exc
    return parse_share_txt(raw.decode("utf-8", "replace"), source=path.name)


def collect_shares(directory: Path) -> Tuple[List[Share], List[Tuple[str, str]]]:
    """Every share in a directory (archives and loose share.txt), plus the rejects."""
    if not directory.is_dir():
        raise UsageError(f"{directory} is not a directory")
    shares: List[Share] = []
    rejected: List[Tuple[str, str]] = []
    for p in sorted(directory.iterdir()):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            if p.suffix == ".zip":
                shares.append(read_share_from_zip(p))
            elif p.suffix == ".txt":
                with open(p, "rb") as f:
                    raw = f.read(MAX_SHARE_TXT + 1)
                if raw.startswith(b"Fractum 2 share"):
                    if len(raw) > MAX_SHARE_TXT:
                        raise ShareError(f"larger than {MAX_SHARE_TXT} bytes, not a share")
                    shares.append(parse_share_txt(raw.decode("utf-8", "replace"), source=p.name))
        except (ShareError, UsageError) as exc:
            rejected.append((p.name, str(exc)))
        except OSError as exc:
            rejected.append((p.name, f"unreadable: {exc.strerror or exc}"))
    return shares, rejected


def filter_set(shares: Iterable[Share], set_id: str, rejected: List[Tuple[str, str]]) -> List[Share]:
    kept = []
    for s in shares:
        if s.set_id != set_id:
            rejected.append((s.source, f"belongs to another share set ({s.set_id})"))
            s.wipe()
        else:
            kept.append(s)
    return kept
