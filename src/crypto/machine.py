"""Machine check at start-up (decision 43, V2-21) and the machine.json diagnostic (decision 17).

Swap, init_on_free and network only warn. A CPU without AES-NI and PCLMULQDQ is
refused: OpenSSL has a software fallback, but the reference machine must have
both instructions.
"""

import hashlib
import os
import platform
import sys
from pathlib import Path
from typing import Dict, List

from src.config import VERSION
from src.errors import UsageError

PROC = Path(os.environ.get("FRACTUM_PROC", "/proc"))
SYS_NET = Path(os.environ.get("FRACTUM_SYS_NET", "/sys/class/net"))


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def cpu_flags() -> set:
    for line in _read(PROC / "cpuinfo").splitlines():
        if line.startswith("flags"):
            return set(line.split(":", 1)[1].split())
    return set()


def swap_active() -> bool:
    lines = [ln for ln in _read(PROC / "swaps").splitlines()[1:] if ln.strip()]
    return bool(lines)


def init_on_free() -> bool:
    return "init_on_free=1" in _read(PROC / "cmdline").split()


def active_interfaces() -> List[str]:
    up = []
    try:
        names = sorted(p.name for p in SYS_NET.iterdir())
    except OSError:
        return up
    for name in names:
        if name == "lo":
            continue
        if _read(SYS_NET / name / "operstate").strip() in ("up", "unknown"):
            up.append(name)
    return up


def check_machine() -> List[str]:
    """Raise on a CPU without AES-NI/PCLMULQDQ; return warnings otherwise."""
    flags = cpu_flags()
    missing = [f for f in ("aes", "pclmulqdq") if f not in flags]
    if missing:
        raise UsageError(f"this CPU lacks {' and '.join(missing)}; Fractum requires AES-NI and PCLMULQDQ")
    warnings = []
    if swap_active():
        warnings.append("swap is active: key material could reach the disk")
    if not init_on_free():
        warnings.append("the kernel was not booted with init_on_free=1: freed memory is not wiped")
    nets = active_interfaces()
    if nets:
        warnings.append(f"network interface up: {', '.join(nets)}")
    return warnings


def tool_integrity(root: Path) -> Dict[str, str]:
    """SHA-256 of every file of the tool, not only __init__.py (V2-10)."""
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            out[str(p.relative_to(root.parent))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def machine_json() -> Dict[str, object]:
    from cryptography import __version__ as crypto_version

    return {
        "fractum_version": VERSION,
        "image_digest": os.environ.get("FRACTUM_IMAGE_DIGEST", "unknown"),
        "python": sys.version.split()[0],
        "cryptography": crypto_version,
        "docker": os.environ.get("FRACTUM_DOCKER_VERSION", "unknown"),
        "kernel": platform.release(),
        "swap_active": swap_active(),
        "init_on_free": init_on_free(),
        "tool_integrity": tool_integrity(Path(__file__).resolve().parent.parent),
    }
