"""The codebase is English only: no accented letter in a tracked text file.

French written without accents goes through; reviewers still have to look.

  python3 -I checks/check_english.py
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Escapes, so that this file passes its own check.
ACCENTED = re.compile("[\\u00c0\\u00c2\\u00c7-\\u00cb\\u00ce\\u00cf\\u00d4\\u00d9\\u00db\\u00dc\\u0152"
                      "\\u00e0\\u00e2\\u00e7-\\u00eb\\u00ee\\u00ef\\u00f4\\u00f9\\u00fb\\u00fc\\u0153]")
# The legal form of the company.
ALLOWED = {"TRADEMARK.md": ("par actions simplifi",)}


def main() -> int:
    errors = 0
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--recurse-submodules"], check=True, capture_output=True).stdout
    for name in filter(None, tracked.decode().split("\0")):
        path = ROOT / name
        if ACCENTED.search(name):
            print(f"error: {name}: accented file name", file=sys.stderr)
            errors += 1
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary
        for n, line in enumerate(text.splitlines(), 1):
            if ACCENTED.search(line) and not any(a in line for a in ALLOWED.get(name, ())):
                print(f"error: {name}:{n}: {line.strip()[:100]}", file=sys.stderr)
                errors += 1
    print(f"{errors} accented line(s) or name(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
