#!/bin/sh
# The user's path on a machine with Docker and nothing else (V2-12), run in CI.
#
#   1. encrypt a ZIP with the image put in every share archive;
#   2. remove the image from the local Docker, as on the machine of a share holder;
#   3. from one unzipped share archive, bootstrap-linux.sh checks the files, loads
#      the image, checks its ID against machine.json and decrypts, without network,
#      with the shares of the other archives;
#   4. the same loaded image decrypts the published vectors (V2-39).
#
# Every container runs as the caller, whose files stay readable by their owner
# only. Step 3 is then done again by two other users, 1001 and root, when sudo
# is available without a password, as in CI.
#
# Usage: checks/offline.sh IMAGE   (an image already built, e.g. fractum:v2-final)
set -eu
image=$1
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
sudo=""; if sudo -n true 2>/dev/null; then sudo="sudo -n"; fi
trap '$sudo rm -rf "$work"' EXIT
me=$(id -u):$(id -g)

id=$(docker image inspect --format '{{.Id}}' "$image")
docker save "$image" --output "$work/fractum-image.tar"

head -c 300000 /dev/urandom > "$work/secret.bin"
(cd "$work" && python3 -c "import zipfile; z=zipfile.ZipFile('in.zip','w'); z.write('secret.bin'); z.close()")
docker run --rm --network none --ulimit memlock=-1 --user "$me" -e FRACTUM_IMAGE_DIGEST="$id" \
  -v "$work:/data" "$image" encrypt in.zip -t 2 -n 3 -l offline --with-enc --image-tar fractum-image.tar
rm "$work/fractum-image.tar"

# 2. Nothing left of the image: the next run must come from the archive.
docker rmi --force "$image" "$id" >/dev/null 2>&1 || true
if docker image inspect "$id" >/dev/null 2>&1; then
  echo "error: image $id still present, the test would prove nothing" >&2
  exit 1
fi

# 3. One holder unzips their archive and receives a second share.
archives=$(ls "$work"/shares/*.zip)
set -- $archives
# Every archive names its share share.txt; the holder puts theirs and the one
# they received side by side.
mkdir "$work/holder" "$work/other" "$work/holder/shares"
(cd "$work/holder" && python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall('.')" "$1")
(cd "$work/other" && python3 -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall('.')" "$2")
cp "$work/holder/share.txt" "$work/holder/shares/mine.txt"
cp "$work/other/share.txt" "$work/holder/shares/received.txt"
chmod -R go-rwx "$work/holder"
# Without the real ID in machine.json, bootstrap's image check is skipped.
# --unsigned: a signed manifest only exists once a release is signed;
# checks/signature.sh covers that path.
grep -q "\"image_digest\": \"$id\"" "$work/holder/machine.json"
enc=$(cd "$work/holder" && ls *.enc)
(cd "$work/holder" && sh ./bootstrap-linux.sh --unsigned decrypt "$enc" -s shares -o out.zip </dev/null)
cmp "$work/in.zip" "$work/holder/out.zip"
echo "offline: archive decrypted by the image it carried"
if [ -n "$sudo" ]; then
  rm "$work/holder/out.zip"
  chmod a+x "$work"
  for uid in 1001 0; do
    $sudo cp -r "$work/holder" "$work/uid$uid"
    $sudo chown -R "$uid:$uid" "$work/uid$uid"
    # HOME for the Docker client; the docker group to reach the daemon.
    $sudo setpriv --reuid "$uid" --regid "$uid" --groups "$(stat -c %g /var/run/docker.sock)" \
      env HOME=/tmp sh -c 'cd "$1" && sh ./bootstrap-linux.sh --unsigned decrypt "$2" -s shares -o out.zip' - \
      "$work/uid$uid" "$enc" </dev/null
    $sudo cmp "$work/in.zip" "$work/uid$uid/out.zip"
    [ "$($sudo stat -c %u:%a "$work/uid$uid/out.zip")" = "$uid:600" ]
    echo "offline: same archive decrypted by user $uid"
  done
else
  echo "offline: sudo needs a password, users 1001 and 0 not tried"
fi

# 4. The published vectors, through the image that was just loaded.
mkdir "$work/vec"
cp "$root"/vectors/vector.zip.enc "$root"/vectors/share_*.txt "$work/vec/"
docker run --rm --network none --ulimit memlock=-1 --user "$me" -v "$work/vec:/data" "$id" \
  decrypt vector.zip.enc -s . -o vector.zip </dev/null
cmp "$root/vectors/vector.zip" "$work/vec/vector.zip"
echo "offline: published vectors decrypted"
