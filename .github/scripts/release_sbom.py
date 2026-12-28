"""CycloneDX 1.6 SBOM of a Fractum source archive.

  python3 -I .github/scripts/release_sbom.py fractum-2.0.0-source.zip v2.0.0

Reads the archive itself, not the working tree, so the list describes the file
that is published. SBOM scanners such as syft catalog installed packages and
report nothing for loose wheels, nor for the C vendored in src/vendor/. The
output depends only on the archive and the tag: two runs give the same bytes.
Standard library only.
"""
import hashlib
import json
import re
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath


def sha256(data: bytes) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]


def main(archive: str, tag: str) -> None:
    raw = Path(archive).read_bytes()
    components = []
    vendored: dict[str, list[dict[str, object]]] = {}
    with zipfile.ZipFile(archive) as z:
        for name in sorted(n for n in z.namelist() if not n.endswith("/")):
            # Paths start with the fractum-<version>/ prefix of git archive.
            path = PurePosixPath(*PurePosixPath(name).parts[1:])
            top = path.parts[0]
            if path.suffix == ".whl" and top in ("packages", "build-deps"):
                # PEP 427: {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl
                project, version = path.name.split("-")[:2]
                project = re.sub(r"[-_.]+", "-", project).lower()
                components.append({
                    "type": "library",
                    "bom-ref": f"wheel:{path.name}",
                    "name": project,
                    "version": version,
                    # setuptools compiles the extension and is not in the image.
                    "scope": "required" if top == "packages" else "excluded",
                    "hashes": sha256(z.read(name)),
                    "purl": f"pkg:pypi/{project}@{version}?file_name={path.name}",
                })
            elif path.parts[:2] == ("src", "vendor") and len(path.parts) > 3:
                vendored.setdefault(path.parts[2], []).append({
                    "type": "file",
                    "bom-ref": f"file:{path}",
                    "name": str(path),
                    "hashes": sha256(z.read(name)),
                })
    if not components or not vendored:
        sys.exit(f"error: no wheel or no vendored source found in {archive}")
    # The upstream version of the vendored C is not recorded in the repository,
    # so it is left out; the digest of each file identifies the code.
    for library, files in sorted(vendored.items()):
        components.append({
            "type": "library",
            "bom-ref": f"vendor:{library}",
            "name": library,
            "scope": "required",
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
        }},
        "components": components,
        "dependencies": [{"ref": "fractum", "dependsOn": [c["bom-ref"] for c in components]}],
    }, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(*sys.argv[1:])
