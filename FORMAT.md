# Fractum 2 file formats

This page is enough to write a decryptor without reading Fractum's code.
`recover.py` is one such decryptor. All integers are big-endian.

## The `.enc` file, version 2

| Field | Size | Content |
|---|---|---|
| magic | 8 bytes | `FRACTUM` followed by a zero byte |
| version | 2 bytes | `2` |
| header length | 4 bytes | length of the next field |
| header | variable | UTF-8 JSON object: `label`, `created`, `share_set_id`, `threshold`, `total`, `fractum_version` |
| salt | 32 bytes | HKDF salt |
| nonce | 12 bytes | GCM nonce |
| ciphertext | variable | AES-256-GCM of the ZIP archive |
| tag | 16 bytes | GCM tag |

The associated data (AAD) of GCM is every byte from the magic to the end of the
nonce. Changing any header byte makes decryption fail.

The file key is `HKDF-SHA256(ikm = master key, salt = salt, info = "fractum v2 file key", length = 32)`.
The master key is the 32-byte secret rebuilt from the shares.

One GCM stream carries at most 2^39 − 256 bits, about 64 GiB. Fractum refuses a
larger input before writing anything.

## A share

A share is 32 bytes, written as 24 BIP39 words (English list, SHA-256
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`):
256 bits of entropy plus an 8-bit checksum.

`share.txt`:

```
Fractum 2 share
set:       9f2c41d07a3b5e88
share:     1 of 5
threshold: 3
label:     testament
created:   2026-02-12 12:44
words:
  01 abandon   02 ability   03 able      04 about     05 above     06 absent
  ...
```

`set` is the `share_set_id` of the `.enc` header. Shares of another set are ignored.

## Rebuilding the key (bc-shamir)

Share number `n` is the point of x-coordinate `n − 1` of a polynomial over
GF(2^8), reduction polynomial x^8 + x^4 + x^3 + x + 1 (0x11B), applied byte by byte.

With `threshold` shares, Lagrange interpolation gives:

- at x = 255, the master key `S` (32 bytes);
- at x = 254, the digest share `D`.

The key is valid when `HMAC-SHA256(key = D[4:32], message = S)[0:4] == D[0:4]`.
A damaged share gives a combination that fails this test; try the other
combinations of `threshold` shares. Two shares may claim the same number with
different words, one of them being wrong: try each of them in turn.

## Test vectors

`vectors/` holds a key, its shares as words, a `.enc` file and the expected
plaintext. Fractum and `recover.py` both decrypt them in CI.
