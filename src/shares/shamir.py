"""bc-shamir, through the vendored _shamir extension (decision 20).

A share is 32 bytes, like the key. bc-shamir hides a 4-byte digest of the key
among the shares; recovery recomputes it and refuses a wrong combination. That
digest is what lets decrypt try combinations until one checks out (decision 4).
"""

import itertools
import secrets
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from src.config import KEY_SIZE, MAX_CANDIDATES, MAX_COMBINATIONS, MAX_SHARES, MIN_SHARES, MIN_THRESHOLD
from src.crypto.memory import bytes_equal, secure_clear
from src.errors import ShareError, UsageError
from src.vendor import _shamir  # type: ignore[attr-defined]


def check_parameters(threshold: int, total: int) -> None:
    if not MIN_SHARES <= total <= MAX_SHARES:
        raise UsageError(f"total shares must be between {MIN_SHARES} and {MAX_SHARES}")
    if not MIN_THRESHOLD <= threshold <= total:
        raise UsageError(
            f"threshold must be between {MIN_THRESHOLD} and the total; "
            "a threshold of 1 would put the whole key in every share"
        )


def new_share_set_id() -> str:
    return secrets.token_hex(8)


def split(key: bytearray, threshold: int, total: int) -> List[bytearray]:
    """Shares are numbered from 1 for people; bc-shamir's x is number - 1."""
    check_parameters(threshold, total)
    out = bytearray(total * len(key))
    try:
        _shamir.split_secret(threshold, total, key, out)
        return [bytearray(out[i * len(key) : (i + 1) * len(key)]) for i in range(total)]
    finally:
        secure_clear(out)


@dataclass
class Share:
    number: int  # 1-based
    data: bytearray
    source: str = ""
    set_id: str = ""
    threshold: int = 0
    total: int = 0
    label: str = ""

    def wipe(self) -> None:
        secure_clear(self.data)


@dataclass
class Recovery:
    key: bytearray
    used: List[Share]
    rejected: List[Tuple[str, str]] = field(default_factory=list)


def _try(shares: Sequence[Share]) -> Optional[bytearray]:
    out = bytearray(KEY_SIZE)
    handed_over = False
    try:
        _shamir.recover_secret([s.number - 1 for s in shares], [s.data for s in shares], out)
        handed_over = True
        return out
    except ValueError:
        return None
    finally:
        # Any failure, not only ValueError, leaves out with interpolated bytes.
        if not handed_over:
            secure_clear(out)


def count_combinations(sizes: Iterable[int], threshold: int) -> int:
    """Ways to pick `threshold` numbers, then one candidate for each of them."""
    ways = [1] + [0] * threshold
    for size in sizes:
        for k in range(threshold, 0, -1):
            ways[k] += ways[k - 1] * size
    return ways[threshold]


def recover(shares: Iterable[Share], threshold: int, rejected: Optional[List[Tuple[str, str]]] = None) -> Recovery:
    """Try combinations of `threshold` shares until bc-shamir's digest checks out.

    A damaged share therefore blocks nothing as long as `threshold` valid ones
    remain, even when it claims the number of a valid one: every distinct
    content of a number is a candidate. The shares that do not match the key
    are reported.
    """
    rejected = list(rejected or [])
    candidates: Dict[int, List[Share]] = {}
    for s in shares:
        known = candidates.setdefault(s.number, [])
        if any(bytes_equal(k.data, s.data) for k in known):
            continue
        known.append(s)
    if threshold < MIN_THRESHOLD:
        raise ShareError("the shares declare a threshold below 2", rejected)
    if len(candidates) < threshold:
        raise ShareError(f"{len(candidates)} valid share(s) found, {threshold} needed", rejected)
    for number, known in sorted(candidates.items()):
        if len(known) > MAX_CANDIDATES:
            raise ShareError(
                f"{len(known)} different shares claim number {number} (at most {MAX_CANDIDATES}): "
                f"keep the right ones among {', '.join(s.source for s in known)}", rejected)
    if count_combinations((len(k) for k in candidates.values()), threshold) > MAX_COMBINATIONS:
        twice = ", ".join(str(n) for n, known in sorted(candidates.items()) if len(known) > 1)
        raise ShareError(f"too many combinations to try: several different shares claim numbers {twice}; "
                         "remove the wrong copies", rejected)
    for numbers in itertools.combinations(sorted(candidates), threshold):
        for combo in itertools.product(*(candidates[n] for n in numbers)):
            key = _try(combo)
            if key is not None:
                rejected += _mismatches(candidates, combo, key)
                return Recovery(key=key, used=list(combo), rejected=rejected)
    raise ShareError(
        f"no combination of {threshold} shares among {sum(map(len, candidates.values()))} reconstructs the key; "
        "at least one share is damaged", rejected
    )


def _mismatches(candidates: Dict[int, List[Share]], combo: Sequence[Share], key: bytearray) -> List[Tuple[str, str]]:
    """Every share outside `combo` that does not agree with the key it rebuilt."""
    out = []
    for number, known in sorted(candidates.items()):
        for s in known:
            if any(s is c for c in combo):
                continue
            others = [c for c in combo if c.number != number][: len(combo) - 1]
            check = _try(others + [s])
            if check is None or not bytes_equal(check, key):
                out.append((s.source, f"share {number} appears twice with different content" if len(known) > 1
                            else "does not match the other shares (damaged or from another key)"))
            if check is not None:
                secure_clear(check)
    return out
