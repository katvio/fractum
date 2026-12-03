#!/usr/bin/env python3
"""Emergency decryptor for Fractum 2 files, for the day the Docker image no longer loads.

Independent of Fractum's code: it reads the 24 words of each share, rebuilds the
key with its own Lagrange interpolation over GF(256), checks bc-shamir's digest,
derives the file key by HKDF-SHA256 and decrypts. FORMAT.md describes every byte.

Needs only cryptography and mnemonic, shipped as wheels in every share archive:
  pip install --no-index cryptography-*.whl cffi-*.whl pycparser-*.whl mnemonic-*.whl
  python3 recover.py FILE.enc share_1.zip share_3.zip ...   (archives or share.txt files)
"""

import hashlib
import hmac
import itertools
import json
import os
import struct
import sys
import zipfile
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from mnemonic import Mnemonic

SECRET_X, DIGEST_X = 255, 254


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


def read_share(path):
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            text = zf.read("share.txt").decode()
    else:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    fields, words, in_words = {}, [], False
    for line in text.splitlines()[1:]:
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
        raise ValueError(f"{path}: the 24 words fail the BIP39 checksum")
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

        shares = {}
        for p in share_paths:
            try:
                set_id, n, data = read_share(p)
            except (ValueError, KeyError, OSError, EOFError, NotImplementedError, RuntimeError,
                    zipfile.BadZipFile, zlib.error) as exc:
                print(f"set aside {p}: {exc}")
                continue
            if set_id == set_wanted and 1 <= n <= 16:
                shares[n] = data
        key = None
        for combo in itertools.combinations(sorted(shares), threshold):
            key = recover_key([(n - 1, shares[n]) for n in combo])
            if key is not None:
                break
        if key is None:
            print("no combination of shares rebuilds the key")
            return 2

        file_key = HKDF(hashes.SHA256(), 32, salt, b"fractum v2 file key").derive(bytes(key))
        f.seek(start + ct_size)
        tag = f.read(16)
        f.seek(start)
        dec = Cipher(algorithms.AES(file_key), modes.GCM(nonce, tag)).decryptor()
        dec.authenticate_additional_data(prefix + header_raw + salt + nonce)
        out = enc[:-4] if enc.endswith(".enc") else enc + ".out"
        part = out + ".part"
        done = False
        # Unauthenticated plaintext must not outlive a failure, whatever the failure.
        try:
            with open(part, "xb") as g:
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
                print(f"{out} already exists; refusing to overwrite it")
                return 1
            os.rename(part, out)
            done = True
        finally:
            if not done and os.path.lexists(part):
                os.unlink(part)
    print(f"Decrypted: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
