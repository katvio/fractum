# Security policy

## Reporting a vulnerability

Report privately, not in a public issue: **contact@katvio.com**, with
`SECURITY` in the subject line.

A dedicated `security@katvio.com` alias would be better, and does not exist
today; `contact@katvio.com` is the only address the project publishes.

Include the version, the platform, and the smallest set of steps that
reproduces the problem. A proof of concept helps but is not required.

What to expect:

| Step | Delay |
|---|---|
| Acknowledgement of receipt | 3 working days |
| First assessment, severity and whether it is accepted | 10 working days |
| Fix or documented mitigation for an accepted critical report | 90 days |

If you get no acknowledgement within the first delay, the address may be
failing; open a public issue saying only that you are trying to reach the
security contact, without any detail of the finding.

We ask for the usual restraint in return: no disclosure before a fix is
available or the 90 days have passed, whichever comes first, and no testing
against systems you do not own.

## Supported versions

Fixes land on the latest released minor version. Older versions receive nothing,
so an upgrade is part of any remediation.

## Verifying a release

From 2.0.0, each release carries four checks. Each one proves something
different. Replace `X.Y.Z` with the version.

| Check | What it proves | Command |
|---|---|---|
| GPG signature on the tag | A holder of the Katvio release key (`D009F6290DCFDAB6`) published this tag | `git tag -v vX.Y.Z`; the release workflow also stops when the name signed in the tag or `VERSION` differs from the tag |
| Build provenance | The file was built by the release workflow of `katvio/fractum`, from this tag | `gh attestation verify FILE` and the options below |
| SBOM | The wheels and vendored C in the source archive, with the SHA-256 of each file, and the commit of the test suite | `gh attestation verify fractum-X.Y.Z-source.zip --predicate-type https://cyclonedx.org/bom` and the options below |
| Controls | The results of the tests run on this commit, and the commit of `katvio/fractum-tests` they ran from (`tests` field) | `gh attestation verify FILE --predicate-type https://fractum.katvio.com/attestations/release-controls/v1` and the options below |

Every `gh attestation verify` needs these options. With `--repo` alone, `gh`
accepts an attestation made by any workflow on any branch. `COMMIT` is what
`git rev-parse 'vX.Y.Z^{commit}'` prints, once the signature of the tag is checked:

```sh
--repo katvio/fractum --signer-workflow katvio/fractum/.github/workflows/release.yml \
--source-ref refs/tags/vX.Y.Z --source-digest COMMIT
```

The SBOM (`fractum-X.Y.Z-sbom.cdx.json`, CycloneDX 1.6) describes the source
archive. It does not list what the Docker base image contains. The `gh` commands
need GitHub CLI and a network connection, so run them before the files reach the
offline machine.

A share archive is checked with the signed `TOOL_MANIFEST.sha256` it carries.
Do it by hand, with the key taken from https://fractum.katvio.com, before
running anything from the archive: `bootstrap-linux.sh` makes the same checks,
but an altered archive would carry an altered script.

```sh
gpg --import fractum-signing-key.asc
gpg --verify TOOL_MANIFEST.sha256.asc TOOL_MANIFEST.sha256
grep -v '@image$' TOOL_MANIFEST.sha256 | sha256sum --check --strict --quiet
```

The fingerprint is `179DF24B6E6E3D8AEFD9A795D009F6290DCFDAB6`.

Releases up to and including 1.4.2 carry the GPG signature and the checksum
only.

## What this software does and does not claim

Fractum encrypts a file with AES-256-GCM and splits the encryption key into
shares using Shamir's Secret Sharing. It is a command line tool that runs
offline, by design.

Two limits are worth stating plainly, because they are the ones that surprise
people:

- **The share files are only as safe as where you put them.** The threshold
  protects against losing some of them, not against an attacker who collects
  enough of them. Storing several shares in one place removes the protection
  entirely.
- **The machine that runs the tool sees the key in memory.** Fractum is designed
  for an offline, trusted workstation. Running it on a shared or compromised
  host defeats the point.

Cryptographic export and import rules vary by country. Using or redistributing
this software is the user's responsibility in their own jurisdiction.
