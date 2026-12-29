"""CycloneDX 1.6 SBOM of a Fractum source archive.

  python3 -I .github/scripts/release_sbom.py fractum-2.0.0-source.zip v2.0.0 TESTS_COMMIT

Reads the archive itself, not the working tree, so the list describes the file
that is published. SBOM scanners such as syft catalog installed packages and
report nothing for loose wheels, nor for the C vendored in src/vendor/. The
output depends only on the archive, the tag and the commit of the test suite
(git rev-parse v2.0.0:tests): two runs give the same bytes. git archive leaves
the submodule out, so that commit is recorded here as a reference, not a
component.
Standard library only.
"""
import hashlib
import io
import json
import re
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath


def sha256(data: bytes) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]


def bundled_openssl(wheel: bytes, name: str) -> dict[str, object]:
    """OpenSSL, linked statically into the Rust extension of the cryptography wheel."""
    with zipfile.ZipFile(io.BytesIO(wheel)) as w:
        found = {m.group(1).decode() for n in w.namelist() if n.endswith((".so", ".pyd"))
                 for m in re.finditer(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?) \d+ [A-Z][a-z]+ \d{4}", w.read(n))}
    if len(found) != 1:
        sys.exit(f"error: {name}: expected one OpenSSL version in its extension, found {sorted(found)}")
    version = found.pop()
    return {
        "type": "library",
        "bom-ref": f"openssl:{name}",
        "name": "openssl",
        "version": version,
        "description": f"statically linked into {name}",
        "purl": f"pkg:generic/openssl@{version}",
        "cpe": f"cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*",
    }


def main(archive: str, tag: str, tests_commit: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", tests_commit):
        sys.exit(f"error: {tests_commit!r} is not the full commit of tests/")
    tests_url = None
    raw = Path(archive).read_bytes()
    components = []
    vendored: dict[str, list[dict[str, object]]] = {}
    commits: dict[str, str] = {}
    with zipfile.ZipFile(archive) as z:
        for name in sorted(n for n in z.namelist() if not n.endswith("/")):
            # Paths start with the fractum-<version>/ prefix of git archive.
            path = PurePosixPath(*PurePosixPath(name).parts[1:])
            top = path.parts[0]
            if path.suffix == ".whl" and top in ("packages", "build-deps"):
                # PEP 427: {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl
                project, version = path.name.split("-")[:2]
                project = re.sub(r"[-_.]+", "-", project).lower()
                wheel = z.read(name)
                components.append({
                    "type": "library",
                    "bom-ref": f"wheel:{path.name}",
                    "name": project,
                    "version": version,
                    # setuptools compiles the extension and is not in the image.
                    "scope": "required" if top == "packages" else "excluded",
                    "hashes": sha256(wheel),
                    "purl": f"pkg:pypi/{project}@{version}?file_name={path.name}",
                    # Advisories on OpenSSL apply to it: scanners look for this component.
                    **({"components": [bundled_openssl(wheel, path.name)]} if project == "cryptography" else {}),
                })
            elif path == PurePosixPath(".gitmodules"):
                tests_url = dict(re.findall(r"^\s*(path|url) = (\S+)$", z.read(name).decode(), re.M)).get("url")
            elif path == PurePosixPath("src/vendor/__init__.py"):
                # Its docstring names the upstream commit of each vendored library.
                commits = dict(re.findall(r"^\s+(bc-[a-z-]+)\s+commit ([0-9a-f]{40})$",
                                          z.read(name).decode(), re.M))
            elif path.parts[:2] == ("src", "vendor") and len(path.parts) > 3:
                vendored.setdefault(path.parts[2], []).append({
                    "type": "file",
                    "bom-ref": f"file:{path}",
                    "name": str(path),
                    "hashes": sha256(z.read(name)),
                })
    if not components or not vendored:
        sys.exit(f"error: no wheel or no vendored source found in {archive}")
    if not tests_url or not tests_url.startswith("https://github.com/"):
        sys.exit(f"error: no GitHub url for tests/ in the .gitmodules of {archive}")
    missing = sorted(set(vendored) - set(commits))
    if missing:
        sys.exit(f"error: src/vendor/__init__.py names no upstream commit for {', '.join(missing)}")
    # Upstream tags no release of these libraries: the version is the commit, and
    # the digest of each file shows the two pbkdf2/crc32 removals documented there.
    for library, files in sorted(vendored.items()):
        commit = commits[library]
        components.append({
            "type": "library",
            "bom-ref": f"vendor:{library}",
            "name": library,
            "version": commit,
            "scope": "required",
            "purl": f"pkg:github/BlockchainCommons/{library}@{commit}",
            "externalReferences": [{"type": "vcs",
                                    "url": f"https://github.com/BlockchainCommons/{library}/tree/{commit}"}],
            "components": files,
        })

    digest = sha256(raw)
    json.dump({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'sha256:' + digest[0]['content'])}",
        "version": 1,
        "metadata": {"component": {
            "type": "application",
            "bom-ref": "fractum",
            "name": "fractum",
            "version": tag.removeprefix("v"),
            "hashes": digest,
            "purl": f"pkg:github/katvio/fractum@{tag}",
            "externalReferences": [{
                "type": "vcs",
                "url": f"{tests_url.removesuffix('.git')}/tree/{tests_commit}",
                "comment": "test suite run on this release (git submodule tests/, not in the archive)",
            }],
        }},
        "components": components,
        "dependencies": [{"ref": "fractum", "dependsOn": [c["bom-ref"] for c in components]}],
    }, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(*sys.argv[1:])
