# Fractum 2.0. The compiler stays in the build stage (V2-17); the final image is
# flattened from a trimmed copy, with no shell, no pip and no package manager.
# Base images pinned by digest (decision 42): python 3.15.2.

FROM python:3.15@sha256:e4bc83a3314d078d651f06c8440e9a03ba892ee2f6577437f174abd8731fb343 AS build
WORKDIR /build
COPY build-deps/ /build/build-deps/
RUN (cd /build/build-deps && sha256sum --check --strict --quiet CHECKSUMS.sha256) \
 && pip install --no-cache-dir --no-index --find-links=/build/build-deps setuptools==83.0.0
COPY setup.py README.md /build/
COPY src/ /build/src/
RUN pip wheel --no-cache-dir --no-index --no-deps --no-build-isolation -w /wheels .

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS full
ENV FRACTUM_HOME=/app PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY packages/ /app/packages/
COPY --from=build /wheels/ /tmp/wheels/
RUN (cd /app/packages && sha256sum --check --strict --quiet CHECKSUMS.sha256) \
 && pip install --no-cache-dir --no-index --find-links=/app/packages /tmp/wheels/fractum-*.whl \
 && rm -rf /tmp/wheels
COPY recover.py FORMAT.md README.md LICENSE TRADEMARK.md SECURITY.md Dockerfile bootstrap-linux.sh setup.py fractum-signing-key.asc /app/
# So that this Dockerfile also builds from an unzipped share archive.
COPY build-deps/ /app/build-deps/
COPY src/ /app/src/
COPY vectors/ /app/vectors/
RUN adduser --disabled-password --gecos "" fractumuser && mkdir -p /data && chown fractumuser /data
# cryptography loads _cffi_backend.so at import; the cffi package around it and
# pycparser only serve to generate bindings, never at run time.
RUN pip uninstall -y -q --root-user-action ignore pycparser pip \
 && rm -rf /usr/local/lib/python3.15/site-packages/cffi \
 && find / -xdev -name __pycache__ -type d -prune -exec rm -rf {} + \
 && P=/usr/local/lib/python3.15 L=/usr/lib/x86_64-linux-gnu \
 && rm -rf $P/ensurepip $P/idlelib $P/tkinter $P/turtledemo $P/pydoc_data $P/sqlite3 \
      $P/config-3.15-x86_64-linux-gnu $P/lib-dynload/_test* $P/lib-dynload/_sqlite3* \
      $P/lib-dynload/_codecs_* $P/lib-dynload/_tkinter* \
      /usr/local/include /usr/local/bin/idle* /usr/local/bin/pip* /usr/local/bin/pydoc* \
      /usr/local/bin/python*-config /usr/local/bin/cffi-gen-src \
      /usr/sbin /usr/libexec /usr/lib/apt /usr/lib/dpkg $L/perl-base $L/gconv $L/libapt* \
      $L/libdb-5.3* $L/libsystemd* $L/libsqlite3* /var/lib/dpkg /var/lib/apt /var/cache /var/log /usr/share \
 && /usr/local/bin/python3 -I -c "import src.cli.main, mnemonic, cryptography.hazmat.primitives.ciphers, zipfile, lzma, bz2, ctypes, hashlib, getpass, json" \
 && find /usr/bin -mindepth 1 -delete

FROM scratch
COPY --from=full / /
ENV PATH=/usr/local/bin LANG=C.UTF-8 FRACTUM_HOME=/app PYTHONDONTWRITEBYTECODE=1
USER fractumuser
WORKDIR /data
ENTRYPOINT ["fractum"]
CMD ["--help"]
