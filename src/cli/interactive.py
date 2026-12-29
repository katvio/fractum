"""Guided mode, for the person who decrypts years later without ever having encrypted.

No crypto here: it asks, calls the same encrypt/decrypt as the command line, and
on an error prints it and asks again instead of exiting (decision 37).
"""

import os
import sys

from src.cli.main import decrypt, encrypt, print_decrypt, print_encrypt, print_error
from src.errors import FractumError


def _ask(prompt: str) -> str:
    return input(prompt).strip()


def _ask_int(prompt: str) -> int:
    while True:
        raw = _ask(prompt)
        if raw.isdigit():
            return int(raw)
        print("A number, please.")


def menu() -> int:
    while True:
        print("\nFractum\n  1  Decrypt a file\n  2  Encrypt a ZIP archive\n  3  Quit")
        try:
            choice = _ask("Choice: ")
            if choice == "1":
                enc = _ask("Path to the .enc file: ")
                how = _ask("Shares from a directory (d) or typed as words (w)? ").lower()
                if how.startswith("w"):
                    print_decrypt(decrypt(enc, words=True))
                else:
                    print_decrypt(decrypt(enc, shares_dir=_ask("Directory holding the share archives: ")))
            elif choice == "2":
                src = _ask("Path to the ZIP archive: ")
                label = _ask("Label: ")
                total = _ask_int("Total number of shares (2-16): ")
                threshold = _ask_int(f"Shares needed to decrypt (2-{total}): ")
                tar = os.environ.get("FRACTUM_IMAGE_TAR") or _ask(
                    "Path to fractum-image.tar (empty: archives without the Docker image): ")
                print_encrypt(encrypt(src, threshold, total, label, image_tar=tar or None, no_image=not tar))
            elif choice in ("3", "q", "quit"):
                return 0
            else:
                print("Type 1, 2 or 3.")
        except FractumError as exc:
            print_error(exc, to=sys.stdout)
        except EOFError:
            return 0
