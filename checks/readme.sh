#!/bin/sh
# Runs the commands of README.md as they are written there, blocks marked
# <!-- test: NAME -->, on a machine with Docker, gpg and unzip.
#
# A throwaway key plays the release key: the image under test gets its public
# half, signs the manifest with it, and the holder's archive is checked end to end.
# Two things are replaced, both named below: the download of the key, and the
# Python of the host by the 3.15 image, without network, for recover.py.
#
# Usage: checks/readme.sh IMAGE   (an image already built, e.g. fractum:v2-final)
set -eu
image=$1
root=$(cd "$(dirname "$0")/.." && pwd)
python=$(sed -n 's/^FROM \(python:[^ ]*\) AS build$/\1/p' "$root/Dockerfile")
work=$(mktemp -d)
# The README names fractum:v2-final. An image of that name already there is kept
# under another one: without any tag, the containerd store would drop it.
docker tag fractum:v2-final fractum:readme-kept 2>/dev/null || true
cleanup() {
  if docker tag fractum:readme-kept fractum:v2-final 2>/dev/null; then
    docker rmi fractum:readme-kept >/dev/null
  fi
  docker rmi --force fractum:rebuilt >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"

block() {
  code=$(awk -v name="$1" '
    $0 == "<!-- test: " name " -->" { found = 1; next }
    found && /^```sh$/ { inside = 1; next }
    inside && /^```$/ { exit }
    inside' "$root/README.md")
  [ -n "$code" ] || { echo "error: README.md has no block named $1" >&2; exit 1; }
  printf '%s\n' "$code"
}
ok() { echo "ok   README: $1"; }

# The release, signed by the throwaway key.
gpg --batch --quiet --passphrase '' --quick-gen-key 'readme test <test@example.invalid>' ed25519 sign never 2>/dev/null
FRACTUM_RELEASE_FPR=$(gpg --batch --with-colons --list-keys | sed -n 's/^fpr:*\([0-9A-F]\{40\}\):$/\1/p' | head -n1)
export FRACTUM_RELEASE_FPR
mkdir "$work/image" "$work/release"
gpg --batch --armor --export "$FRACTUM_RELEASE_FPR" > "$work/image/fractum-signing-key.asc"
printf 'FROM %s\nCOPY fractum-signing-key.asc /app/fractum-signing-key.asc\n' "$image" > "$work/image/Dockerfile"
docker build --quiet -t fractum:v2-final "$work/image" >/dev/null
cd "$work/release"
docker save fractum:v2-final --output fractum-image.tar
docker run --rm --network none -v "$PWD:/dist:ro" --user "$(id -u):$(id -g)" --entrypoint python3 fractum:v2-final \
  -I -c "import sys; from pathlib import Path
from src.shares.archive import fractum_home, tool_manifest
sys.stdout.write(tool_manifest(fractum_home(), Path('/dist/fractum-image.tar'), sys.argv[1]))" \
  "$(docker image inspect --format '{{.Id}}' fractum:v2-final)" > TOOL_MANIFEST.sha256
gpg --batch --quiet --armor --detach-sign TOOL_MANIFEST.sha256
head -c 200000 /dev/urandom > secret.bin
python3 -I -c "import zipfile; z = zipfile.ZipFile('passwords.zip', 'w'); z.write('secret.bin'); z.close()"

eval "$(block load)" >/dev/null; ok load
eval "$(block encrypt)"; ok encrypt

# The holder: share archives 1, 3 and 5, nothing else.
mkdir "$work/holder"
cp shares/share_1-* shares/share_3-* shares/share_5-* "$work/holder/"
cd "$work/holder"
eval "$(block unzip)"; ok unzip
cp "$work/image/fractum-signing-key.asc" ..  # stands in for the download
eval "$(block verify | grep -v '^curl ')" 2>/dev/null; ok verify
check() { cmp passwords.zip "$work/release/passwords.zip"; rm passwords.zip; ok "$1"; }
eval "$(block bootstrap)" </dev/null; check bootstrap
eval "$(block rebuild)" </dev/null; check rebuild
block recover > "$work/recover.sh"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/w" -v "$work/recover.sh:/recover.sh:ro" \
  -w /w "$python" sh -eu /recover.sh
check recover
