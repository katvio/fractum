# Fractum

**Encrypt any sensitive file, then split its encryption key into shares** so the file only comes back when enough shares are pooled → fully offline, no cloud, no single point of failure.

Designed for **long-term cold storage** of critical secrets: recovery credentials, exports of database & password managers, family photos, legal documents, crypto seed phrases.

![Fractum encrypts a file and splits its AES key into N shares, K of which recover the key](assets/images/encrypt-overview.png)

**When to use it:**

- Emergency recovery creds (admin passwords, break-glass access)
- Backup encryption master keys
- Root CA / PKI private keys
- Legal & financial documents (wills, contracts, tax records)
- Cryptocurrency (seed phrases, private keys, hardware wallet backups)
- Family photos

**Why distributed?**

- Fewer than K shares reveal **nothing**: the key-split has information-theoretic security *(same as Trezor SLIP-39, ICANN DNSSEC ceremonies)*; the file itself stays sealed under AES-256-GCM
- No single point of failure: distribute shares across people, locations, media. No $5 Wrench Attack
- Works completely offline in air-gapped environments

## How it works

Fractum encrypts your file with AES-256-GCM, then splits that key into N shares via **Shamir's Secret Sharing**. Any K shares reconstruct the key and decrypt the file; fewer than K learn nothing. No novel cryptography → only battle-tested primitives.

📚 **[Full documentation](https://fractum.katvio.com/)**

---

## Quick start

Fractum 2 runs in Docker on x86_64 Linux. The container has no network, so it cannot send your secrets anywhere.

The commands below are run by the test suite (`tests/readme.sh`) exactly as written here.

### 1. Get the release

From the [releases page](https://github.com/katvio/fractum/releases), put these three files in one empty directory, with the ZIP archive to encrypt:

- `fractum-image.tar`: the Docker image;
- `TOOL_MANIFEST.sha256`: the hash of every file of the release;
- `TOOL_MANIFEST.sha256.asc`: its signature by the release key.

[SECURITY.md](SECURITY.md) says how to verify them. Then load the image:

<!-- test: load -->
```sh
docker load --input fractum-image.tar
```

### 2. Encrypt

Fractum takes a ZIP archive: zip your files first. This makes 5 shares, any 3 of which decrypt:

<!-- test: encrypt -->
```sh
docker run --rm --network none --ulimit memlock=-1 --ulimit core=0 \
  --user "$(id -u):$(id -g)" -v "$PWD:/data" \
  -e FRACTUM_IMAGE_DIGEST="$(docker image inspect --format '{{.Id}}' fractum:v2-final)" \
  fractum:v2-final encrypt passwords.zip -t 3 -n 5 -l password-manager \
  --with-enc --image-tar fractum-image.tar
```

With rootless Docker, use `--user 0:0` and leave out `--ulimit memlock=-1`, here and below.

You get `passwords.zip.enc` and five archives in `shares/`. Give each holder one archive.

- Each archive holds its share and everything needed to decrypt: the image, the source, this README.
- `--with-enc` puts a copy of the encrypted file in every archive. Without it, hand `passwords.zip.enc` out separately.
- `--image-tar` puts the image in every archive. `--no-image` leaves it out: the holders then have to rebuild it.
- **The archives in `shares/` are the only copies of the key.** Before you delete `passwords.zip`, decrypt once.

### 3. Decrypt, from a share archive

Pool enough share archives on one machine. Unzip one of them, and put all of them in a `shares` directory inside it:

<!-- test: unzip -->
```sh
unzip -q share_1-of-5_*.zip -d fractum
mkdir fractum/shares
mv share_*.zip fractum/shares/
cd fractum
```

**Check the archive by hand first.** `bootstrap-linux.sh` makes the same checks, but it comes from the archive: an altered one could print whatever it likes. Take the key from the website, not from the archive:

<!-- test: verify -->
```sh
curl -fsSO --output-dir .. https://fractum.katvio.com/fractum-signing-key.asc
gpg --import ../fractum-signing-key.asc
gpg --verify TOOL_MANIFEST.sha256.asc TOOL_MANIFEST.sha256
grep -v '@image$' TOOL_MANIFEST.sha256 | sha256sum --check --strict --quiet
```

`gpg` must say `Good signature` and show the fingerprint `179D F24B 6E6E 3D8A EFD9 A795 D009 F629 0DCF DAB6`. The last command prints nothing when every file matches.

Then load the image and decrypt, without network:

<!-- test: bootstrap -->
```sh
sh ./bootstrap-linux.sh decrypt passwords.zip.enc -s shares
```

`passwords.zip` appears in the same directory. Only that directory is visible to the container: the `.enc` file and the shares must be inside it.

If all you have is words on paper, `--words` asks for them instead of reading a directory:

```sh
sh ./bootstrap-linux.sh decrypt passwords.zip.enc --words
```

An archive without `TOOL_MANIFEST.sha256.asc` was not made with a signed release. If you trust its origin for another reason, put `--unsigned` before `decrypt`.

---

## When the image is missing or no longer runs

**Rebuild it.** An unzipped share archive holds the Dockerfile and every Python package. Docker still has to download the two base images. The rebuilt image has another ID, so `bootstrap-linux.sh` does not take it; run it directly:

<!-- test: rebuild -->
```sh
docker build -t fractum:rebuilt .
docker run --rm --network none --ulimit memlock=-1 --ulimit core=0 \
  --user "$(id -u):$(id -g)" -v "$PWD:/data" \
  fractum:rebuilt decrypt passwords.zip.enc -s shares
```

**As a last resort, without Docker**, `recover.py` is one readable Python file that shares no code with the rest of Fractum. The packages in the archive only fit Python 3.15 on x86_64 Linux:

<!-- test: recover -->
```sh
python3 -I -m venv /tmp/fractum-venv
/tmp/fractum-venv/bin/pip install --no-index packages/*.whl
/tmp/fractum-venv/bin/python3 -I recover.py passwords.zip.enc shares/*.zip
```

With another Python or another system, replace the second line with `pip install cryptography mnemonic`, which needs the network. [FORMAT.md](FORMAT.md) describes every byte, enough to write another decryptor.

---

## Commands

```
fractum -i                       guided mode
fractum --version

fractum encrypt ARCHIVE.zip -l LABEL -t THRESHOLD -n SHARES [OPTIONS]
  -l, --label LABEL              name of the share set, written in every share (required)
  -t, --threshold N              shares needed to decrypt, 2 to 16
  -n, --shares N                 shares to make, up to 16
  --image-tar FILE               fractum-image.tar, put in every archive
  --no-image                     write the archives without the image
  --with-enc                     put a copy of the .enc in every archive
  -o, --out-dir DIR              where the share archives go (default: shares)

fractum encrypt ARCHIVE.zip -l LABEL --existing-shares DIR [--share-set ID]
  --existing-shares DIR          encrypt under the key of these shares; no archive is written
  --share-set ID                 the set to use when DIR holds several

fractum decrypt FILE.enc (-s DIR | --words) [-o OUTPUT]
  -s, --shares-dir DIR           directory holding the share archives or share.txt files
  --words                        type the 24 words of each share, hidden
  -o, --output FILE              output file (default: the name without .enc)
```

`-i` and `--words` ask questions: add `-it` to `docker run`.

Files made by Fractum 1.x are not read by version 2. Decrypt them with the version shipped in their own share archives.

---

## Security

🔍 **[Security Architecture](https://fractum.katvio.com/security-architecture/)** · 🛡️ **[Security Best Practices](https://fractum.katvio.com/security-best-practices/)**

---

## Contributing

Submit a pull request or open an issue.

📚 **[Contributing Guide](https://fractum.katvio.com/contributing/)**

## License

Fractum is **Apache-2.0**. You may use it, modify it, redistribute it and use it commercially, without asking anyone.

The name is separate: Apache-2.0 grants no trademark rights (section 6), so "Fractum", the logos and the associated marks stay with S.A.S.U. KATVIO. Fork the code freely, give your fork its own name.

📄 **[LICENSE](LICENSE)** · **[TRADEMARK.md](TRADEMARK.md)** · **[SECURITY.md](SECURITY.md)**