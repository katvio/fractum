"""Constants shared by every module. Nothing here is tunable at run time."""

VERSION = "2.0.0"

# setup.py accepts the whole 3.15 branch: a Python patch release must not force
# a Fractum release (decision 42).
PYTHON_BRANCH = (3, 15)

KEY_SIZE = 32
SALT_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024
HKDF_INFO = b"fractum v2 file key"

MAGIC = b"FRACTUM\x00"
FORMAT_VERSION = 2
MAX_HEADER_SIZE = 64 * 1024

# NIST SP 800-38D: one GCM stream under a 96-bit nonce carries at most
# 2^39 - 256 bits, the point where the 32-bit block counter wraps.
GCM_MAX_PLAINTEXT = (2**39 - 256) // 8

MIN_SHARES = 2
MAX_SHARES = 16  # bc-shamir limit
MIN_THRESHOLD = 2

# Several files may claim one share number (a forged or stale copy beside the
# real one): each distinct content is tried, within these bounds.
MAX_CANDIDATES = 4
MAX_COMBINATIONS = 100_000

# The label is one line of share.txt and a field of the .enc header.
MAX_LABEL = 200

# Received archives (decision 24 and the 1.4.2 zip-bomb fix). The ratio applies
# to share.txt, the only entry that is read.
MAX_COMPRESSION_RATIO = 200
# A share.txt is about 1 KiB; anything far larger is not one and is not read whole.
MAX_SHARE_TXT = 64 * 1024

# SHA-256 of the English BIP39 list shipped in mnemonic 0.21 (V2-55).
BIP39_ENGLISH_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

# Exit codes (decision 33).
EXIT_USAGE = 1
EXIT_SHARES = 2
EXIT_AUTH = 3
