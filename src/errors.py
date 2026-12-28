"""Errors carry their exit code, so commands raise and never call sys.exit.

The interactive menu catches FractumError, prints it and asks again (decision 37).
"""

from typing import List, Optional, Tuple

from src.config import EXIT_AUTH, EXIT_SHARES, EXIT_USAGE


def printable(text: str) -> str:
    """Escape what could drive the terminal: file names and share fields are untrusted."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in text)


class FractumError(Exception):
    exit_code = EXIT_USAGE


class UsageError(FractumError):
    """Bad arguments, missing input, existing output, refused archive."""

    exit_code = EXIT_USAGE


class ShareError(FractumError):
    """Not enough valid shares, or none at all. `rejected` says why each one was set aside."""

    exit_code = EXIT_SHARES

    def __init__(self, message: str, rejected: Optional[List[Tuple[str, str]]] = None):
        super().__init__(message)
        self.rejected = list(rejected or [])


class AuthenticationError(FractumError):
    """The .enc file failed GCM authentication."""

    exit_code = EXIT_AUTH
