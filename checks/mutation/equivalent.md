# Survivors left on purpose

A mutant that survives the suite either finds a missing test, which goes into
`tests/test_guards.py`, or changes nothing a caller can observe. The second kind
is listed here with the reason. A survivor of the release report that matches
none of these lines is a missing test.

## Flags and constants that compute the same value

- `os.O_RDONLY | X` mutated to `+`, `^`: `O_RDONLY` is 0, so `0 + X == 0 ^ X == X`.
- `os.O_WRONLY | os.O_CREAT | ...` mutated to `+` or `^` between two flags:
  distinct bits, same sum.
- `_MCL_CURRENT | _MCL_FUTURE` to `+` or `^`, and `_MCL_FUTURE = 3`: all give 3.
- `_fsync_dir`, any operator on `O_RDONLY | O_DIRECTORY`: the path is always a
  `dirname`, and `O_DIRECTORY` only refuses a non-directory. The fsync is best
  effort after publication.
- `out = bytearray(CHUNK_SIZE + 15)` to `+14`, `+16`, `|15`, `^15`, `*15`:
  cryptography 50 writes exactly `len(data)` bytes in GCM, so any buffer of at
  least `CHUNK_SIZE` works. The `+ 15` follows the documented contract of
  `update_into`, kept in case a later cryptography enforces it.

## Conditions that cannot be reached

- `read_enc_info`: `len(head) != _PREFIX.size` and `is not`. A read never returns
  more than asked, so `<` and `!=` agree.
- `read_enc_info`, the `len(header_raw) / len(salt) / len(nonce)` line: the three
  reads are sequential, so a short one leaves the following ones empty. Any
  remaining clause still sees the cut, and `test_cut_files_are_truncated` cuts
  at each boundary.
- `_detect_v1`: `0 != n` (n is unsigned), `except struct.error` (the head has at
  least 6 bytes there), `is` on a one-byte `bytes` and on a small int (CPython
  interns both).
- `random_key`: `got = -1` reads one byte into the last position, then fills the
  whole key from 0. `n == 0` and `got != size`: `readv` raises rather than
  returning a negative count, and never returns more than the view.
- `decrypt_file`, `while left != 0`: `left` only decreases by `n <= left`.
- `encrypt_file`, `total = -1`: the size checked before reading already refuses
  a file over the limit; this counter only catches a file that grows while it is
  read.
- `disable_core_dumps`, `getrlimit(...)[1]`, `[-1]`, `<= 0`, `>= 0`: after
  `setrlimit(RLIMIT_CORE, (0, 0))` succeeds, both limits are 0.

## Behaviour equal by construction

- `decrypt_file`, `open(src, "rb", buffering=...)`: the reads go through
  `readinto` of a fixed size and a `seek`; buffering changes system calls, not
  bytes.
- `_publish`, `follow_symlinks=True`: `part` was created with `O_NOFOLLOW |
  O_EXCL`, it is never a symlink.
- `recover`, `s is c` to `s == c`: shares are deduplicated by number before, so
  two different shares are never equal.
- `Share.threshold` and `Share.total` defaults: every caller passes both.
- `_overwrite_and_remove`, `while left != 0`: same reason as `decrypt_file`.
- `_mismatches`, the slice `[: len(combo) - 1]` given any larger bound: for a
  share whose number is in `combo` the list already holds `len(combo) - 1`
  shares; otherwise one more point of the same key goes to the interpolation,
  which still rebuilds the key from valid points and still fails the digest
  with a wrong one.
- `_mismatches`, `c.number != number` to `<`, `<=` or `is not`: combinations
  are tried in increasing order of numbers, so a valid share left outside
  `combo` always has a number above those it is compared with; `is not` on
  small ints is interned.
- `len(known) > 1` to `!= 1`, in `recover` and `_mismatches`: a number in
  `candidates` has at least one share.
