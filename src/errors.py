"""Errors carry their exit code, so commands raise and never call sys.exit.

The interactive menu catches FractumError, prints it and asks again (decision 37).
"""

from src.config import EXIT_AUTH, EXIT_SHARES, EXIT_USAGE


class FractumError(Exception):
    exit_code = EXIT_USAGE


class UsageError(FractumError):
    """Bad arguments, missing input, existing output, refused archive."""

    exit_code = EXIT_USAGE


class ShareError(FractumError):
    """Not enough valid shares, or none at all."""

    exit_code = EXIT_SHARES


class AuthenticationError(FractumError):
    """The .enc file failed GCM authentication."""

    exit_code = EXIT_AUTH
