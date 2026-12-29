"""docs/DEPENDENCIES.md, packages/, build-deps/ and CHECKSUMS.sha256 agree (V2-62).

With --pypi, also checks each digest against the one PyPI publishes for that
exact file (V2-11): a wheel rebuilt or swapped before it was vendored would pass
the local checks and fail this one. Standard library only, run in CI:

  python3 -I checks/check_dependencies.py --pypi
"""
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROW = re.compile(r"^\| (\S+) \| (\S+) \|.*\| `([^`]+\.whl)` \| `([0-9a-f]{64})` \|")


def main() -> int:
    errors = []
    table = {}
    for line in (ROOT / "docs" / "DEPENDENCIES.md").read_text().splitlines():
        if m := ROW.match(line):
            name, version, wheel, digest = m.groups()
            table[wheel] = (name, version, digest)

    files = {p.name: p for d in ("packages", "build-deps") for p in (ROOT / d).glob("*.whl")}
    for wheel in sorted(set(table) ^ set(files)):
        errors.append(f"{wheel}: in {'the table' if wheel in table else 'the tree'} only")

    sums = {}
    for d in ("packages", "build-deps"):
        listed = {}
        for line in (ROOT / d / "CHECKSUMS.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            listed[name.lstrip("*")] = digest
        for wheel in sorted(set(listed) ^ {n for n, p in files.items() if p.parent.name == d}):
            errors.append(f"{wheel}: {d}/CHECKSUMS.sha256 and {d}/ disagree")
        sums |= listed

    for wheel, path in sorted(files.items()):
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if wheel in table and table[wheel][2] != actual:
            errors.append(f"{wheel}: DEPENDENCIES.md says {table[wheel][2]}, file is {actual}")
        if wheel in sums and sums[wheel] != actual:
            errors.append(f"{wheel}: CHECKSUMS.sha256 says {sums[wheel]}, file is {actual}")

    if "--pypi" in sys.argv:
        for wheel, (name, version, digest) in sorted(table.items()):
            with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=30) as r:
                urls = json.load(r)["urls"]
            published = {u["filename"]: u["digests"]["sha256"] for u in urls}
            if published.get(wheel) != digest:
                errors.append(f"{wheel}: PyPI publishes {published.get(wheel, 'no such file')}")
            else:
                print(f"PyPI  {wheel}")

    for e in errors:
        print(f"error: {e}", file=sys.stderr)
    print(f"{len(table)} wheels, {len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
