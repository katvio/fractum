"""The .enc format, version 2, and its streaming encryption (decisions 12, 13, 23).

Layout, in order:
  magic       8 bytes   b"FRACTUM\\x00"
  version     2 bytes   2, big-endian
  header_len  4 bytes   big-endian
  header      variable  UTF-8 JSON
  salt        32 bytes  HKDF salt
  nonce       12 bytes  GCM nonce
  ciphertext  variable  AES-256-GCM, written in 1 MiB blocks
  tag         16 bytes  GCM tag, at the end of the file

Everything from magic to nonce is the GCM associated data.

AES-GCM goes through cryptography's hazmat Cipher(AES, GCM), never the AESGCM
class: AESGCM holds the whole message in memory and refuses anything above
2^31 - 1 bytes (V2-54).
"""

import json
import os
import struct
from dataclasses import dataclass
from typing import BinaryIO, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.config import (
    CHUNK_SIZE,
    FORMAT_VERSION,
    GCM_MAX_PLAINTEXT,
    HKDF_INFO,
    KEY_SIZE,
    MAGIC,
    MAX_HEADER_SIZE,
    MAX_SHARES,
    MIN_THRESHOLD,
    NONCE_SIZE,
    SALT_SIZE,
    TAG_SIZE,
)
from src.crypto.memory import secure_clear
from src.errors import AuthenticationError, UsageError

_PREFIX = struct.Struct(">8sHI")


@dataclass
class Header:
    label: str
    created: str
    share_set_id: str
    threshold: int
    total: int
    fractum_version: str

    def to_json(self) -> bytes:
        return json.dumps(self.__dict__, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_json(cls, raw: bytes) -> "Header":
        # Read before the tag is checked: every field is untrusted until then.
        try:
            data = json.loads(raw.decode("utf-8"))
            h = cls(**{k: data[k] for k in cls.__dataclass_fields__})
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise UsageError(f"unreadable .enc header: {exc}") from exc
        for name, kind in (("label", str), ("created", str), ("share_set_id", str), ("fractum_version", str),
                           ("threshold", int), ("total", int)):
            v = getattr(h, name)
            if not isinstance(v, kind) or isinstance(v, bool):
                raise UsageError(f"unreadable .enc header: {name} has the wrong type")
        if not MIN_THRESHOLD <= h.threshold <= h.total <= MAX_SHARES:
            raise UsageError(f"unreadable .enc header: threshold {h.threshold} of {h.total} is out of range")
        return h


def derive_file_key(master_key: bytearray, salt: bytes) -> bytearray:
    """HKDF-SHA256(master key, salt, info "fractum v2 file key") -> 32 bytes.

    derive_into writes into a bytearray the caller wipes; derive() would return
    an immutable bytes that stays in the heap until it is reused.
    """
    out = bytearray(KEY_SIZE)
    HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, info=HKDF_INFO).derive_into(master_key, out)
    return out


def _context(master_key: bytearray, salt: bytes, mode: modes.GCM, encrypt: bool):
    # algorithms.AES keeps a reference to the bytearray, not a copy: OpenSSL only
    # copies the key when the context is built. Wiping before encryptor() would
    # silently encrypt under an all-zero key, so the wipe comes after.
    file_key = derive_file_key(master_key, salt)
    try:
        cipher = Cipher(algorithms.AES(file_key), mode)
        return cipher.encryptor() if encrypt else cipher.decryptor()
    finally:
        secure_clear(file_key)


def _write_all(fd: int, data: memoryview) -> None:
    while data:
        n = os.write(fd, data)
        data = data[n:]


def _detect_v1(head: bytes) -> bool:
    # 1.x files start with a 4-byte big-endian length then a JSON object holding "version".
    if len(head) < 6:
        return False
    try:
        (n,) = struct.unpack(">I", head[:4])
    except struct.error:
        return False
    return 0 < n < MAX_HEADER_SIZE and head[4:5] == b"{"


@dataclass
class EncInfo:
    header: Header
    aad: bytes
    salt: bytes
    nonce: bytes
    ciphertext_offset: int
    ciphertext_size: int


def read_enc_info(f: BinaryIO, file_size: int) -> EncInfo:
    head = f.read(_PREFIX.size)
    if len(head) < _PREFIX.size or head[:8] != MAGIC:
        if _detect_v1(head):
            raise UsageError(
                "this is a Fractum 1.x file; open it with the 1.x tool shipped in its share archive"
            )
        raise UsageError("not a Fractum .enc file")
    magic, version, header_len = _PREFIX.unpack(head)
    if version != FORMAT_VERSION:
        raise UsageError(f"unsupported .enc version {version}")
    if header_len > MAX_HEADER_SIZE:
        raise UsageError("the .enc header is too large")
    header_raw = f.read(header_len)
    salt = f.read(SALT_SIZE)
    nonce = f.read(NONCE_SIZE)
    if len(header_raw) != header_len or len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise UsageError("truncated .enc file")
    offset = _PREFIX.size + header_len + SALT_SIZE + NONCE_SIZE
    ct_size = file_size - offset - TAG_SIZE
    if ct_size < 0:
        raise UsageError("truncated .enc file")
    return EncInfo(
        header=Header.from_json(header_raw),
        aad=head + header_raw + salt + nonce,
        salt=salt,
        nonce=nonce,
        ciphertext_offset=offset,
        ciphertext_size=ct_size,
    )


def peek_header(path: str) -> Header:
    with open(path, "rb") as f:
        return read_enc_info(f, os.fstat(f.fileno()).st_size).header


def encrypt_file(master_key: bytearray, src: str, dst_fd: int, header: Header) -> int:
    """Stream src into dst_fd, which it closes. Returns the plaintext size.

    Raw file descriptors and update_into: one input and one output buffer for
    the whole stream, both wiped at the end, and no bytes object per block.
    """
    try:
        fin = os.open(src, os.O_RDONLY | os.O_CLOEXEC)
    except BaseException:
        os.close(dst_fd)
        raise
    buf = bytearray(CHUNK_SIZE)
    out = bytearray(CHUNK_SIZE + 15)  # update_into wants block_size - 1 spare bytes
    try:
        size = os.fstat(fin).st_size
        if size > GCM_MAX_PLAINTEXT:
            raise UsageError(
                f"input is {size} bytes; one GCM stream carries at most {GCM_MAX_PLAINTEXT} (about 64 GiB)"
            )
        salt = os.urandom(SALT_SIZE)
        nonce = os.urandom(NONCE_SIZE)
        header_raw = header.to_json()
        aad = _PREFIX.pack(MAGIC, FORMAT_VERSION, len(header_raw)) + header_raw + salt + nonce
        enc = _context(master_key, salt, modes.GCM(nonce), encrypt=True)
        enc.authenticate_additional_data(aad)

        _write_all(dst_fd, memoryview(aad))
        view, oview = memoryview(buf), memoryview(out)
        total = 0
        while True:
            n = os.readinto(fin, view)
            if not n:
                break
            total += n
            if total > GCM_MAX_PLAINTEXT:
                raise UsageError("input grew past the GCM limit while it was being read")
            m = enc.update_into(view[:n], oview)
            _write_all(dst_fd, oview[:m])
        enc.finalize()
        _write_all(dst_fd, memoryview(enc.tag))
        os.fsync(dst_fd)
        return total
    finally:
        secure_clear(buf)
        secure_clear(out)
        os.close(fin)
        os.close(dst_fd)


def _overwrite_and_remove(path: str) -> None:
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            zero = bytes(CHUNK_SIZE)
            left = size
            while left > 0:
                n = min(left, CHUNK_SIZE)
                f.write(zero[:n])
                left -= n
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _publish(part: str, dst: str) -> None:
    """Give part its final name without ever replacing an existing dst.

    rename() would silently overwrite a dst created after the first check;
    link() fails with EEXIST instead. On a filesystem without hard links the
    fallback is rename, after one more check.
    """
    try:
        os.link(part, dst, follow_symlinks=False)
    except FileExistsError as exc:
        raise UsageError(f"{dst} appeared during decryption; refusing to overwrite it") from exc
    except OSError:
        if os.path.lexists(dst):
            raise UsageError(f"{dst} appeared during decryption; refusing to overwrite it")
        os.rename(part, dst)
        return
    # part and dst are now one inode: a failed unlink leaves a second name, it
    # must not reach the caller's cleanup, which would zero dst through part.
    try:
        os.unlink(part)
    except OSError:
        pass


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    # Best effort, and it runs after publication: a failure here must not turn
    # a complete, verified output into a reported error.
    try:
        os.fsync(fd)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def decrypt_file(master_key: bytearray, src: str, dst: str, info: Optional[EncInfo] = None) -> Header:
    """Stream src into dst.part, verify the tag, then give it the name dst.

    On any failure the .part file is overwritten with zeros and removed, so no
    unauthenticated plaintext survives (decision 12). The plaintext only ever
    sits in one reused bytearray, wiped at the end.
    """
    if os.path.lexists(dst):
        raise UsageError(f"{dst} already exists; refusing to overwrite it")
    part = dst + ".part"
    with open(src, "rb", buffering=0) as fin:
        if info is None:
            info = read_enc_info(fin, os.fstat(fin.fileno()).st_size)
        fin.seek(info.ciphertext_offset + info.ciphertext_size)
        tag = fin.read(TAG_SIZE)
        fin.seek(info.ciphertext_offset)
        dec = _context(master_key, info.salt, modes.GCM(info.nonce, tag), encrypt=False)
        dec.authenticate_additional_data(info.aad)

        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        published = False
        buf = bytearray(CHUNK_SIZE)
        out = bytearray(CHUNK_SIZE + 15)
        try:
            try:
                view, oview = memoryview(buf), memoryview(out)
                left = info.ciphertext_size
                while left > 0:
                    n = fin.readinto(view[: min(CHUNK_SIZE, left)])
                    if not n:
                        raise UsageError("truncated .enc file")
                    m = dec.update_into(view[:n], oview)
                    _write_all(fd, oview[:m])
                    left -= n
                try:
                    dec.finalize()
                except InvalidTag as exc:
                    raise AuthenticationError(
                        "authentication failed: wrong key, or the .enc file was modified"
                    ) from exc
                os.fsync(fd)
            finally:
                os.close(fd)
                secure_clear(out)
                secure_clear(buf)
            _publish(part, dst)
            # From here part and dst may be the same inode: never zero part.
            published = True
            _fsync_dir(dst)
        finally:
            if not published:
                _overwrite_and_remove(part)
    return info.header
