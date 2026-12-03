"""Print HMAC-SHA256 vectors for test_hmac.c, one per line: key msg tag expect.

expect is 1 when the tag must match, 0 when it must not. Sources: the seven
test cases of RFC 4231 (case 5 is truncated to 128 bits) and Wycheproof
hmac_sha256_test.json, both in tests/reference/ (V2-48).
"""
import json
import re
import sys
from pathlib import Path

REF = Path(__file__).resolve().parent.parent / "reference"


def rfc4231():
    cases, cur, field = [], None, None
    for line in (REF / "rfc4231.txt").read_text().splitlines():
        if re.match(r"^4\.\d+\.\s+Test Case \d+$", line):
            cur, field = {}, None
            cases.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^   (Key|Data|HMAC-SHA-\d+)\s*=?\s+([0-9a-f]+)\b", line)
        if m:
            field = m[1]
            cur[field] = m[2]
            continue
        m = re.match(r"^ {18}([0-9a-f]+)\b", line)
        if m and field:
            cur[field] += m[1]
        else:
            field = None
        if line.startswith("5.  Security"):
            break
    assert len(cases) == 7, len(cases)
    for c in cases:
        yield c["Key"], c["Data"], c["HMAC-SHA-256"], 1


def wycheproof():
    data = json.loads((REF / "hmac_sha256_test.json").read_text())
    for g in data["testGroups"]:
        for t in g["tests"]:
            yield t["key"], t["msg"], t["tag"], 0 if t["result"] == "invalid" else 1


rows = list(rfc4231()) + list(wycheproof())
for key, msg, tag, expect in rows:
    print(key or "-", msg or "-", tag, expect)
print(f"{len(rows)} vectors", file=sys.stderr)
