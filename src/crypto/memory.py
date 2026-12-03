"""Memory hygiene: no core dumps, the whole process locked in RAM, keys in bytearrays.

What Fractum cannot wipe (copies made by the interpreter or by OpenSSL inside
cryptography, the words of a share held as str) is covered by the reference
machine: swap off, init_on_free=1, powered off after use (decision 19, 43).
"""

import ctypes
import hmac
import os
from typing import Dict, Optional

from src.config import KEY_SIZE

_MCL_CURRENT = 1
_MCL_FUTURE = 2
_PR_SET_DUMPABLE = 4
_PR_GET_DUMPABLE = 3

_libc: Optional[ctypes.CDLL] = None


def _get_libc() -> Optional[ctypes.CDLL]:
    # Loaded by soname, not through ctypes.util.find_library: the latter shells
    # out to ldconfig, which the release image does not ship, and returned None
    # there, silently skipping mlockall and prctl.
    global _libc
    if _libc is None:
        for name in ("libc.so.6", None):
            try:
                _libc = ctypes.CDLL(name, use_errno=True)
                break
            except OSError:
                continue
    return _libc


def disable_core_dumps() -> bool:
    """RLIMIT_CORE and PR_SET_DUMPABLE to zero (decision 15).

    The second setting also stops a process of the same user from attaching
    with ptrace. Returns True only when both are confirmed.
    """
    import resource

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        ok = resource.getrlimit(resource.RLIMIT_CORE)[0] == 0
    except (ValueError, OSError):
        ok = False
    libc = _get_libc()
    if libc is None:
        return False
    libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
    return ok and libc.prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0) == 0


def lock_all_memory() -> bool:
    """mlockall(MCL_CURRENT | MCL_FUTURE): every page, including internal copies.

    Needs --ulimit memlock=-1 on the container. Returns False when the kernel
    refuses, so the caller can warn; it does not abort.
    """
    libc = _get_libc()
    if libc is None:
        return False
    return libc.mlockall(_MCL_CURRENT | _MCL_FUTURE) == 0


def secure_clear(buf: bytearray) -> None:
    """Overwrite a mutable buffer with zeros, in place.

    bytes is refused: it cannot be overwritten, and a silent no-op on key
    material is worse than an exception.
    """
    if isinstance(buf, (bytes, str)):
        raise TypeError("secure_clear needs a bytearray; bytes and str cannot be wiped")
    view = memoryview(buf)
    try:
        if len(view):
            ctypes.memset((ctypes.c_char * len(view)).from_buffer(view), 0, len(view))
    finally:
        view.release()


def bytes_equal(a: bytearray, b: bytearray) -> bool:
    """Constant-time comparison of two buffers, without copying them to bytes."""
    return hmac.compare_digest(a, b)


def random_key(size: int = KEY_SIZE) -> bytearray:
    """Read a key from the kernel straight into a bytearray.

    The key never exists as a bytes object, which could not be wiped.
    """
    key = bytearray(size)
    fd = os.open("/dev/urandom", os.O_RDONLY | os.O_CLOEXEC)
    try:
        got = 0
        view = memoryview(key)
        while got < size:
            n = os.readv(fd, [view[got:]])
            if n <= 0:
                raise OSError("short read from /dev/urandom")
            got += n
        view.release()
    finally:
        os.close(fd)
    return key


def protect_process() -> Dict[str, bool]:
    """Run at the start of every command. Returns what took effect."""
    return {"core_dumps_off": disable_core_dumps(), "memory_locked": lock_all_memory()}
