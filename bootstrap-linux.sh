#!/bin/sh
# Fractum 2.0: load the image shipped in this share archive and run it, without network.
# Usage, from the unzipped archive:  ./bootstrap-linux.sh decrypt FILE.enc -s SHARES_DIR
#   --unsigned first: accept an archive without the release signature, after
#   checking the image's origin some other way.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

# Primary key of fractum-signing-key.asc, also published on https://fractum.katvio.com.
release_fpr=${FRACTUM_RELEASE_FPR:-179DF24B6E6E3D8AEFD9A795D009F6290DCFDAB6}
unsigned=0
if [ "${1:-}" = "--unsigned" ]; then unsigned=1; shift; fi

# 1. Every file of the archive against CHECKSUMS.sha256. It sits in the same
#    archive, so this only proves the archive is whole, not where it comes from.
sha256sum --check --strict --quiet CHECKSUMS.sha256

# 2. Where it comes from: TOOL_MANIFEST.sha256, signed by the release key, names
#    every file of the tool, the image archive and the image ID.
signed_id=""
if [ -f TOOL_MANIFEST.sha256.asc ]; then
  if ! command -v gpg >/dev/null 2>&1; then
    echo "error: gpg is needed to check the release signature (or check the image otherwise and pass --unsigned)" >&2
    exit 1
  fi
  gnupg=$(mktemp -d)
  trap 'rm -rf "$gnupg"' EXIT
  gpg --homedir "$gnupg" --batch --quiet --import fractum-signing-key.asc 2>/dev/null
  signer=$(gpg --homedir "$gnupg" --batch --status-fd 1 --verify TOOL_MANIFEST.sha256.asc TOOL_MANIFEST.sha256 2>/dev/null \
    | sed -n 's/^\[GNUPG:\] VALIDSIG .* \([0-9A-F]\{40\}\)$/\1/p') || true
  if [ -z "$signer" ]; then
    echo "error: TOOL_MANIFEST.sha256 does not carry a valid signature" >&2
    exit 1
  fi
  if [ "$signer" != "$release_fpr" ]; then
    echo "error: TOOL_MANIFEST.sha256 is signed by $signer, not by the release key $release_fpr" >&2
    exit 1
  fi
  echo "signed by $signer: compare with the fingerprint published on https://fractum.katvio.com" >&2
  grep -v '  @image$' TOOL_MANIFEST.sha256 | sha256sum --check --strict --quiet -
  # A tool file of the archive the release did not sign is refused too.
  per_archive='^(share\.txt|machine\.json|bip39-english\.txt|TOOL_MANIFEST\.sha256(\.asc)?|.*\.enc)$'
  for f in $(sed 's/^[0-9a-f]*  //' CHECKSUMS.sha256 | grep -Ev "$per_archive"); do
    if ! awk -v f="$f" '$2 == f { found = 1 } END { exit !found }' TOOL_MANIFEST.sha256; then
      echo "error: $f is not part of the signed release" >&2
      exit 1
    fi
  done
  signed_id=$(sed -n 's/^\(sha256:[0-9a-f]\{64\}\)  @image$/\1/p' TOOL_MANIFEST.sha256)
  [ -n "$signed_id" ] || { echo "error: TOOL_MANIFEST.sha256 names no image" >&2; exit 1; }
elif [ "$unsigned" = 1 ]; then
  echo "warning: unsigned archive, run with --unsigned" >&2
else
  echo "error: this archive carries no release signature (TOOL_MANIFEST.sha256.asc)." >&2
  echo "Check the image's origin otherwise, then run again with --unsigned." >&2
  exit 1
fi

# 3. Load the image.
loaded=$(docker load --input fractum-image.tar | sed -n 's/^Loaded image ID: //p; s/^Loaded image: //p' | tail -n1)
actual=$(docker image inspect --format '{{.Id}}' "$loaded")

# 4. Its ID must be the signed one, and the one machine.json recorded at encryption.
if [ -n "$signed_id" ] && [ "$signed_id" != "$actual" ]; then
  echo "error: loaded image $actual is not the signed release image ($signed_id)" >&2
  exit 1
fi
expected=$(sed -n 's/.*"image_digest": "\(.*\)".*/\1/p' machine.json)
if [ "$expected" != "unknown" ] && [ "$expected" != "$actual" ]; then
  echo "error: loaded image $actual differs from machine.json ($expected)" >&2
  exit 1
fi

# 5. No network, unlimited memlock for mlockall, the working directory mounted.
tty=""; [ -t 0 ] && tty="-t"
exec docker run --rm -i $tty --network none --ulimit memlock=-1 --ulimit core=0 \
  -e FRACTUM_IMAGE_DIGEST="$actual" -v "$PWD:/data" "$actual" "$@"
