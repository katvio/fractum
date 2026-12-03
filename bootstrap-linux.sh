#!/bin/sh
# Fractum 2.0: load the image shipped in this share archive and run it, without network.
# Usage, from the unzipped archive:  ./bootstrap-linux.sh decrypt FILE.enc -s SHARES_DIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

# 1. Every file of the archive against CHECKSUMS.sha256.
sha256sum --check --strict --quiet CHECKSUMS.sha256

# 2. Load the image.
loaded=$(docker load --input fractum-image.tar | sed -n 's/^Loaded image ID: //p; s/^Loaded image: //p' | tail -n1)

# 3. Its ID must be the one machine.json recorded at encryption.
expected=$(sed -n 's/.*"image_digest": "\(.*\)".*/\1/p' machine.json)
actual=$(docker image inspect --format '{{.Id}}' "$loaded")
if [ "$expected" != "unknown" ] && [ "$expected" != "$actual" ]; then
  echo "error: loaded image $actual differs from machine.json ($expected)" >&2
  exit 1
fi

# 4. No network, unlimited memlock for mlockall, the working directory mounted.
tty=""; [ -t 0 ] && tty="-t"
exec docker run --rm -i $tty --network none --ulimit memlock=-1 --ulimit core=0 \
  -e FRACTUM_IMAGE_DIGEST="$actual" -v "$PWD:/data" "$actual" "$@"
