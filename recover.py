#!/usr/bin/env python3
"""Emergency decryptor for Fractum 2 files, for the day the Docker image no longer loads.

Independent of Fractum's code: it reads the 24 words of each share, rebuilds the
key with its own Lagrange interpolation over GF(256), checks bc-shamir's digest,
derives the file key by HKDF-SHA256 and decrypts. FORMAT.md describes every byte.

Needs only cryptography and mnemonic, shipped in packages/ of every share archive.
From the unzipped archive, with Python 3.15 on x86_64 Linux (the bundled wheels
fit nothing else; with another Python, install both from PyPI):
  python3 -I -m venv /tmp/fractum-venv
  /tmp/fractum-venv/bin/pip install --no-index packages/*.whl
  /tmp/fractum-venv/bin/python3 -I recover.py FILE.enc share_1.zip share_3.zip ...
Shares are given as archives or as share.txt files.
"""

import sys

# Python puts the script's directory first on the import path: a hmac.py planted
# in the archive would run in place of the real one. -I does the same as this.
if __name__ == "__main__" and not sys.flags.safe_path:
    sys.path.pop(0)

import hashlib
import hmac
import itertools
import json
import os
import signal
import struct
import zipfile
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from mnemonic import Mnemonic

SECRET_X, DIGEST_X = 255, 254
MAX_SHARE_TXT = 64 * 1024
MAX_CANDIDATES = 4  # different shares tried for one number
MAX_COMBINATIONS = 100_000


def say(text):
    """Print, with escape codes and line breaks from file names or shares made visible."""
    print("".join(c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in text))


def gf_mul(a, b):
    """Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def gf_inv(a):
    # a^254 = a^-1 in GF(2^8)
    r, e = 1, 254
    while e:
        if e & 1:
            r = gf_mul(r, a)
        a = gf_mul(a, a)
        e >>= 1
    return r


def interpolate(points, x):
    """Lagrange interpolation at x, byte by byte. points: [(xi, bytes)]."""
    out = bytearray(len(points[0][1]))
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = gf_mul(num, x ^ xj)
                den = gf_mul(den, xi ^ xj)
        coef = gf_mul(num, gf_inv(den))
        for k, byte in enumerate(yi):
            out[k] ^= gf_mul(byte, coef)
    return out


def recover_key(points):
    secret = interpolate(points, SECRET_X)
    digest = interpolate(points, DIGEST_X)
    check = hmac.new(bytes(digest[4:]), bytes(secret), hashlib.sha256).digest()[:4]
    return secret if hmac.compare_digest(check, bytes(digest[:4])) else None


def candidates_to_try(shares, threshold):
    """Every choice of `threshold` numbers, then of one candidate for each."""
    for numbers in itertools.combinations(sorted(shares), threshold):
        yield from itertools.product(*([(n - 1, data) for data in shares[n]] for n in numbers))


def count_combinations(sizes, threshold):
    ways = [1] + [0] * threshold
    for size in sizes:
        for k in range(threshold, 0, -1):
            ways[k] += ways[k - 1] * size
    return ways[threshold]


def read_share(path):
    # Never more than 64 KiB: share.txt may be a zip bomb.
    if path.lower().endswith(".zip"):
        with zipfile.ZipFile(path) as zf, zf.open("share.txt") as f:
            raw = f.read(MAX_SHARE_TXT + 1)
    else:
        with open(path, "rb") as f:
            raw = f.read(MAX_SHARE_TXT + 1)
    if len(raw) > MAX_SHARE_TXT:
        raise ValueError(f"larger than {MAX_SHARE_TXT} bytes, not a share")
    lines = raw.decode("utf-8-sig").lstrip().splitlines()
    if not lines or lines[0].strip() != "Fractum 2 share":
        raise ValueError("not a Fractum 2 share")
    fields, words, in_words = {}, [], False
    for line in lines[1:]:
        if in_words:
            words += [t for t in line.split() if not t.isdigit()]
        elif line.strip() == "words:":
            in_words = True
        elif ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    m = Mnemonic("english")
    phrase = " ".join(words)
    if len(words) != 24 or not m.check(phrase):
        raise ValueError("the 24 words fail the BIP39 checksum")
    number = int(fields["share"].split(" of ")[0])
    return fields["set"], number, bytes(m.to_entropy(phrase))


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    enc, share_paths = argv[1], argv[2:]
    with open(enc, "rb") as f:
        prefix = f.read(14)
        if len(prefix) != 14:
            print("not a Fractum 2 .enc file")
            return 1
        magic, version, hlen = struct.unpack(">8sHI", prefix)
        if magic != b"FRACTUM\x00" or version != 2 or hlen > 64 * 1024:
            print("not a Fractum 2 .enc file")
            return 1
        header_raw = f.read(hlen)
        salt, nonce = f.read(32), f.read(12)
        size = os.fstat(f.fileno()).st_size
        start = 14 + hlen + 44
        ct_size = size - start - 16
        try:
            header = json.loads(header_raw)
            threshold, set_wanted = int(header["threshold"]), str(header["share_set_id"])
        except (ValueError, KeyError, TypeError):
            print("unreadable .enc header")
            return 1
        if len(header_raw) != hlen or len(nonce) != 12 or ct_size < 0 or not 2 <= threshold <= 16:
            print("truncated or damaged .enc file")
            return 1

        shares, names = {}, []
        for p in share_paths:
            try:
                set_id, n, data = read_share(p)
            except (ValueError, KeyError, OSError, EOFError, NotImplementedError, RuntimeError,
                    zipfile.BadZipFile, zlib.error) as exc:
                say(f"set aside {p}: {exc}")
                continue
            if set_id != set_wanted or not 1 <= n <= 16:
                say(f"set aside {p}: share {n} of set {set_id}, this file needs set {set_wanted}")
                continue
            names.append((p, n, data))
            if data not in shares.setdefault(n, []):
                shares[n].append(data)
        crowded = sorted(n for n in shares if len(shares[n]) > MAX_CANDIDATES)
        if crowded or count_combinations(map(len, shares.values()), threshold) > MAX_COMBINATIONS:
            twice = crowded or sorted(n for n in shares if len(shares[n]) > 1)
            say(f"too many different shares claim the same number ({', '.join(map(str, twice))}): "
                "give only the right ones")
            return 2
        key = None
        for combo in candidates_to_try(shares, threshold):
            key = recover_key(combo)
            if key is not None:
                break
        if key is None:
            print("no combination of shares rebuilds the key")
            return 2
        for p, n, data in names:
            others = [c for c in combo if c[0] != n - 1][: threshold - 1]
            if recover_key(others + [(n - 1, data)]) != key:
                say(f"set aside {p}: share {n} does not match the others")

        file_key = HKDF(hashes.SHA256(), 32, salt, b"fractum v2 file key").derive(bytes(key))
        f.seek(start + ct_size)
        tag = f.read(16)
        f.seek(start)
        dec = Cipher(algorithms.AES(file_key), modes.GCM(nonce, tag)).decryptor()
        dec.authenticate_additional_data(prefix + header_raw + salt + nonce)
        out = enc[:-4] if enc.endswith(".enc") else enc + ".out"
        part = out + ".part"
        done = created = False
        # Unauthenticated plaintext must not outlive a failure, whatever the failure.
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            created = True
            with os.fdopen(fd, "wb") as g:
                left = ct_size
                while left > 0:
                    block = f.read(min(left, 1 << 20))
                    if not block:
                        print("truncated .enc file")
                        return 1
                    g.write(dec.update(block))
                    left -= len(block)
                try:
                    g.write(dec.finalize())
                except InvalidTag:
                    print("authentication failed")
                    return 3
            if os.path.lexists(out):
                say(f"{out} already exists; refusing to overwrite it")
                return 1
            os.rename(part, out)
            done = True
        finally:
            if created and not done and os.path.lexists(part):
                os.unlink(part)
    say(f"Decrypted: {out}")
    return 0


def stop(signum, _frame):
    # Unwinds through the finally above, which removes the unverified plaintext.
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    sys.exit(128 + signum)


if __name__ == "__main__":
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, stop)
    sys.exit(main(sys.argv))
