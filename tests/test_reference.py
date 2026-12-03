"""Known-answer tests against published vectors (V2-30).

pycryptodome had no third-party audit of its GCM; cryptography's GCM goes
through OpenSSL. Either way, Fractum does not take the library on trust: every
Wycheproof AES-GCM vector runs through the same calls fileformat makes
(bytearray key, Cipher(AES, GCM) in streaming, update_into in pieces,
authenticate_additional_data, finalize), so a library or OpenSSL upgrade that
breaks GCM fails here before it reaches a release.

The vectors come from C2SP/wycheproof at commit e0df04e0 (testvectors_v1), kept
in tests/reference/ with their SHA-256 below so a silent edit is caught too.
HMAC-SHA256 of bc-crypto-base is C and is checked in tests/c/test_hmac.c.
"""
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

REF = Path(__file__).parent / "reference"
SHA256 = {
    "aes_gcm_test.json": "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7",
    "hmac_sha256_test.json": "2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f",
    "rfc4231.txt": "72178527ce93500e730bc8eb182b857e583096d652b64ece0879c52ba1df973b",
}


def test_reference_files_unchanged():
    for name, digest in SHA256.items():
        assert hashlib.sha256((REF / name).read_bytes()).hexdigest() == digest, name


def _cases():
    data = json.loads((REF / "aes_gcm_test.json").read_text())
    for g in data["testGroups"]:
        for t in g["tests"]:
            yield pytest.param(g, t, id=f"tc{t['tcId']}-k{g['keySize']}-iv{g['ivSize']}")


CASES = list(_cases())


def test_vector_count():
    # 316 in this revision; a shorter list would mean the loader skipped some.
    assert len(CASES) == 316


def _pieces(b: bytes):
    # Uneven cuts, so update_into sees a block boundary in the middle of a call.
    i, step = 0, 1
    while i < len(b):
        yield b[i:i + step]
        i += step
        step = step * 3 + 1


def _encrypt(key, iv, aad, msg):
    enc = Cipher(algorithms.AES(bytearray(key)), modes.GCM(iv)).encryptor()
    enc.authenticate_additional_data(aad)
    out = bytearray()
    for p in _pieces(msg):
        buf = bytearray(len(p) + 15)
        n = enc.update_into(p, buf)
        out += buf[:n]
    enc.finalize()
    return bytes(out), enc.tag


def _decrypt(key, iv, aad, ct, tag):
    dec = Cipher(algorithms.AES(bytearray(key)), modes.GCM(iv, tag)).decryptor()
    dec.authenticate_additional_data(aad)
    out = bytearray()
    for p in _pieces(ct):
        buf = bytearray(len(p) + 15)
        n = dec.update_into(p, buf)
        out += buf[:n]
    dec.finalize()
    return bytes(out)


@pytest.mark.parametrize("group,t", CASES)
def test_wycheproof_aes_gcm(group, t):
    key, iv = bytes.fromhex(t["key"]), bytes.fromhex(t["iv"])
    aad, msg = bytes.fromhex(t["aad"]), bytes.fromhex(t["msg"])
    ct, tag = bytes.fromhex(t["ct"]), bytes.fromhex(t["tag"])
    if not 8 <= len(iv) <= 128:
        # cryptography only takes 64- to 1024-bit IVs, and Wycheproof has valid
        # vectors outside that range. A refusal is safe (no plaintext comes
        # back) and Fractum only ever uses 96-bit nonces, so the refusal is
        # what is asserted.
        with pytest.raises(ValueError, match="initialization_vector"):
            _decrypt(key, iv, aad, ct, tag)
        return
    if t["result"] == "valid":
        assert _encrypt(key, iv, aad, msg) == (ct, tag)
        assert _decrypt(key, iv, aad, ct, tag) == msg
    elif t["result"] == "invalid":
        # Either the library refuses the parameters outright (empty IV) or the
        # tag check fails. What must never happen is plaintext coming back.
        with pytest.raises((InvalidTag, ValueError)):
            _decrypt(key, iv, aad, ct, tag)
    else:
        # "acceptable": legal but unusual; either outcome is fine, but a success
        # must give the right plaintext.
        try:
            assert _decrypt(key, iv, aad, ct, tag) == msg
        except (InvalidTag, ValueError):
            pass
