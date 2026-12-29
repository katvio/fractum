# Dependencies

Everything Fractum installs comes from this repository: `packages/` for the
runtime, `build-deps/` for the build of the Shamir extension. The image build
installs with `pip --no-index`, after `sha256sum --check --strict` of the
`CHECKSUMS.sha256` of each directory, so a wheel changed by a single byte stops
the build. `checks/check_dependencies.py` checks that the table below, the files
and both `CHECKSUMS.sha256` agree, and that each digest is the one PyPI
publishes for that file. It runs in CI and again before a release is built.

Choices are recorded in the Fractum V2 workshop (cards V2-53 to V2-62). Verified
against PyPI on 2026-12-28.

| Package | Version | Role | Licence | Wheel | SHA-256 | Published on PyPI |
|---|---|---|---|---|---|---|
| cryptography | 50.0.2 | AES-256-GCM (hazmat Cipher, streaming), HKDF-SHA256, through the OpenSSL 4.0.3 linked into the wheel (listed in the release SBOM) | Apache-2.0 OR BSD-3-Clause | `cryptography-50.0.2-cp315-abi3.abi3t-manylinux_2_34_x86_64.whl` | `e105ab60406787da31fccc883fc0f733af1efd78f0136a4599692c4083a73d0c` | 2026-09-30 |
| cffi | 2.1.1 | Runtime dependency of cryptography | MIT-0 | `cffi-2.1.1-cp315-cp315-manylinux2014_x86_64.manylinux_2_17_x86_64.whl` | `aeae0e330c9f6acd681f647d46cefd30c29f93e3392882e792e82080c9691399` | 2026-08-03 |
| pycparser | 3.12 | Dependency of cffi; removed from the final image after install | BSD-3-Clause | `pycparser-3.12-py3-none-any.whl` | `a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e` | 2026-10-22 |
| mnemonic | 0.21 | BIP39 English word list and checksum for the 24-word shares | MIT | `mnemonic-0.21-py3-none-any.whl` | `72dc9de16ec5ef47287237b9b6943da11647a03fe7cf1f139fc3d7c4a7439288` | 2024-01-05 |
| setuptools | 84.1.0 | Build only (`build-deps/`): compiles the vendored bc-shamir extension; not in the image | MIT | `setuptools-84.1.0-py3-none-any.whl` | `5231689c6ac8156cd155cfb98c3fd6fb252c3e7e9bd3d78b64d3c55f132624c9` | 2026-10-19 |

Vendored C, not a wheel: bc-shamir and bc-crypto-base (Blockchain Commons,
BSD-2-Clause-Patent), in `src/vendor/`, compiled into `src.vendor._shamir`.

Source of every wheel: `https://pypi.org/project/<package>/<version>/#files`.
