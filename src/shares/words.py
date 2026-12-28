"""A share written as 24 BIP39 words, and the share.txt file (decision 5, V2-55).

32 bytes = 256 bits, plus 8 bits of BIP39 checksum = 24 words of 11 bits. A
copying mistake is caught by the checksum before any reconstruction.
"""

import hashlib
import re
from functools import lru_cache
from typing import List

from mnemonic import Mnemonic

from src.config import BIP39_ENGLISH_SHA256, MAX_SHARES, MIN_THRESHOLD
from src.errors import ShareError
from src.shares.shamir import Share

WORDS_PER_SHARE = 24


@lru_cache(maxsize=1)
def _english() -> Mnemonic:
    m = Mnemonic("english")
    digest = hashlib.sha256(("\n".join(m.wordlist) + "\n").encode()).hexdigest()
    if digest != BIP39_ENGLISH_SHA256:
        raise RuntimeError("the BIP39 English word list does not match its pinned SHA-256")
    return m


def wordlist() -> List[str]:
    return list(_english().wordlist)


def to_words(data: bytearray) -> List[str]:
    if len(data) != 32:
        raise ValueError("a share is 32 bytes")
    return _english().to_mnemonic(bytes(data)).split()


def from_words(words: List[str]) -> bytearray:
    words = [w.strip().lower() for w in words if w.strip()]
    if len(words) != WORDS_PER_SHARE:
        raise ShareError(f"a share is {WORDS_PER_SHARE} words, got {len(words)}")
    m = _english()
    unknown = [w for w in words if w not in m.wordlist]
    if unknown:
        raise ShareError(f"not BIP39 words: {', '.join(unknown[:3])}")
    phrase = " ".join(words)
    if not m.check(phrase):
        raise ShareError("BIP39 checksum is wrong: a word was copied incorrectly")
    return bytearray(m.to_entropy(phrase))


def render_share_txt(share: Share, created: str) -> str:
    words = to_words(share.data)
    rows = []
    for r in range(0, WORDS_PER_SHARE, 6):
        rows.append("  " + " ".join(f"{i + 1:02d} {w:<9}" for i, w in enumerate(words[r : r + 6], start=r)).rstrip())
    return (
        "Fractum 2 share\n"
        f"set:       {share.set_id}\n"
        f"share:     {share.number} of {share.total}\n"
        f"threshold: {share.threshold}\n"
        f"label:     {share.label}\n"
        f"created:   {created}\n"
        "words:\n" + "\n".join(rows) + "\n"
    )


_SET_ID = re.compile(r"[0-9a-f]{16}")
_FIELD = re.compile(r"^(set|share|threshold|label|created):\s*(.*?)\s*$")


def parse_share_txt(text: str, source: str = "") -> Share:
    # An editor may have added a byte order mark or blank lines at the top.
    lines = text.lstrip("\ufeff \t\r\n").splitlines()
    if not lines or lines[0].strip() != "Fractum 2 share":
        raise ShareError("not a Fractum 2 share file")
    fields = {}
    words: List[str] = []
    in_words = False
    for line in lines[1:]:
        if in_words:
            words += [t for t in line.split() if not t.isdigit()]
            continue
        if line.strip() == "words:":
            in_words = True
            continue
        m = _FIELD.match(line)
        if m:
            fields[m.group(1)] = m.group(2)
    try:
        num, total = (int(x) for x in fields["share"].split(" of "))
        threshold = int(fields["threshold"])
        set_id = fields["set"]
    except (KeyError, ValueError) as exc:
        raise ShareError(f"share file is missing a field: {exc}") from exc
    if not _SET_ID.fullmatch(set_id):
        raise ShareError("the set field is not 16 hexadecimal digits")
    if not (MIN_THRESHOLD <= threshold <= total <= MAX_SHARES and 1 <= num <= total):
        raise ShareError(f"share {num} of {total}, threshold {threshold}: out of range")
    return Share(
        number=num,
        data=from_words(words),
        source=source,
        set_id=set_id,
        threshold=threshold,
        total=total,
        label=fields.get("label", ""),
    )
