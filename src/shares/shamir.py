"""bc-shamir, through the vendored _shamir extension (decision 20).

A share is 32 bytes, like the key. bc-shamir hides a 4-byte digest of the key
among the shares; recovery recomputes it and refuses a wrong combination. That
digest is what lets decrypt try combinations until one checks out (decision 4).
"""

import itertools
import secrets
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple

from src.config import KEY_SIZE, MAX_SHARES, MIN_SHARES, MIN_THRESHOLD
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


def recover(shares: Iterable[Share], threshold: int, rejected: Optional[List[Tuple[str, str]]] = None) -> Recovery:
    """Try combinations of `threshold` shares until bc-shamir's digest checks out.

    A damaged share therefore blocks nothing as long as `threshold` valid ones
    remain. The shares that took part in no valid combination are reported.
    """
    rejected = list(rejected or [])
    by_number = {}
    for s in shares:
        if s.number in by_number:
            if not bytes_equal(by_number[s.number].data, s.data):
                rejected.append((s.source, f"share {s.number} appears twice with different content"))
            continue
        by_number[s.number] = s
    pool = sorted(by_number.values(), key=lambda s: s.number)
    if threshold < MIN_THRESHOLD:
        raise ShareError("the shares declare a threshold below 2")
    if len(pool) < threshold:
        raise ShareError(f"{len(pool)} valid share(s) found, {threshold} needed")
    for combo in itertools.combinations(pool, threshold):
        key = _try(combo)
        if key is not None:
            # Any other share that agrees with this key is fine; one that does
            # not is named as damaged.
            for s in pool:
                if any(s is c for c in combo):
                    continue
                trial = list(combo[:-1]) + [s]
                check = _try(trial)
                if check is None or not bytes_equal(check, key):
                    rejected.append((s.source, "does not match the other shares (damaged or from another key)"))
                if check is not None:
                    secure_clear(check)
            return Recovery(key=key, used=list(combo), rejected=rejected)
    raise ShareError(
        f"no combination of {threshold} shares among {len(pool)} reconstructs the key; "
        "at least one share is damaged"
    )
