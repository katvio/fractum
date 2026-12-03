#!/bin/sh
# bootstrap-linux.sh against signed, unsigned and altered archives. Runs on the
# host: needs gpg and sha256sum, not Docker (a stub stands in for it), not network.
# A throwaway key plays the release key through FRACTUM_RELEASE_FPR.
#
# Usage: sh tests/signature.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-gen-key 'fractum test <test@example.invalid>' ed25519 sign never 2>/dev/null
fpr=$(gpg --batch --with-colons --list-keys | sed -n 's/^fpr:*\([0-9A-F]\{40\}\):$/\1/p' | head -n1)
image_id=sha256:$(printf image | sha256sum | cut -c1-64)

# The stub docker: load prints the ID, inspect returns $STUB_ID, run says it ran.
mkdir "$work/bin"
cat > "$work/bin/docker" <<'EOF'
#!/bin/sh
case "$1" in
  load) echo "Loaded image ID: $STUB_ID" ;;
  image) echo "$STUB_ID" ;;
  run) echo RAN ;;
esac
EOF
chmod +x "$work/bin/docker"

# make DIR: a share archive, unzipped, signed by the throwaway key.
make() {
  d=$1
  mkdir -p "$d/src"
  cp "$root/bootstrap-linux.sh" "$d/"
  gpg --batch --armor --export "$fpr" > "$d/fractum-signing-key.asc"
  echo 'print("recover")' > "$d/recover.py"
  echo 'x = 1' > "$d/src/x.py"
  head -c 4096 /dev/urandom > "$d/fractum-image.tar"
  echo '{"image_digest": "unknown"}' > "$d/machine.json"
  echo 'share' > "$d/share.txt"
  (cd "$d" && sha256sum bootstrap-linux.sh fractum-signing-key.asc recover.py src/x.py fractum-image.tar > TOOL_MANIFEST.sha256)
  echo "$image_id  @image" >> "$d/TOOL_MANIFEST.sha256"
  gpg --batch --quiet --armor --detach-sign -u "$fpr" -o "$d/TOOL_MANIFEST.sha256.asc" "$d/TOOL_MANIFEST.sha256"
  sums "$d"
}
sums() { (cd "$1" && find . -type f ! -name CHECKSUMS.sha256 | sed 's|^\./||' | sort | xargs sha256sum > CHECKSUMS.sha256); }

n=0
# expect ok|fail NAME DIR [ARGS]: run the bootstrap of DIR and check the outcome.
expect() {
  want=$1 name=$2 d=$3; shift 3
  n=$((n + 1))
  if out=$(PATH="$work/bin:$PATH" STUB_ID=${STUB_ID:-$image_id} FRACTUM_RELEASE_FPR=${FPR:-$fpr} \
        sh "$d/bootstrap-linux.sh" "$@" decrypt x.enc 2>&1) && [ "$(printf '%s\n' "$out" | tail -n1)" = RAN ]; then
    got=ok
  else
    got=fail
  fi
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: expected $want, got $got" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "ok   $name: $(printf '%s\n' "$out" | tail -n1)"
}

make "$work/good"
expect ok "signed archive" "$work/good"

FPR=179DF24B6E6E3D8AEFD9A795D009F6290DCFDAB6 expect fail "signed by another key" "$work/good"
STUB_ID=sha256:$(printf other | sha256sum | cut -c1-64) expect fail "image ID not the signed one" "$work/good"

make "$work/tool"
echo 'print("altered")' > "$work/tool/recover.py"; sums "$work/tool"
expect fail "tool file altered, CHECKSUMS redone" "$work/tool"

make "$work/extra"
echo 'import os' > "$work/extra/src/evil.py"; sums "$work/extra"
expect fail "tool file added, CHECKSUMS redone" "$work/extra"

make "$work/manifest"
sed -i "s/^[0-9a-f]*  recover.py$/$(sha256sum < /dev/null | cut -c1-64)  recover.py/" "$work/manifest/TOOL_MANIFEST.sha256"
sums "$work/manifest"
expect fail "manifest altered after signing" "$work/manifest"

make "$work/plain"
rm "$work/plain/TOOL_MANIFEST.sha256.asc"; sums "$work/plain"
expect fail "no signature" "$work/plain"
expect ok "no signature, --unsigned" "$work/plain" --unsigned

make "$work/broken"
echo tampered >> "$work/broken/share.txt"
expect fail "archive not whole" "$work/broken" --unsigned

echo "signature: $n cases"
