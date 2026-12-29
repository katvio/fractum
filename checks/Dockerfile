# Test image: the release image plus pytest. IMAGE names it (fractum-tests builds
# its own from the commit under campaign).
ARG IMAGE=fractum:v2-final
# The release image plus pytest. Tests never enter the release image,
# which has no pip and no shell: pytest comes from a side stage.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS pytest
COPY tests/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --target /pytest -r /tmp/requirements.txt

# C under AddressSanitizer and UndefinedBehaviorSanitizer:
#   docker build --target sanitize -f checks/Dockerfile -t fractum-v2-asan .
#   docker run --rm --network none fractum-v2-asan
# The glue is also compiled with -Wall -Wextra -Werror; bc-shamir is vendored
# code and keeps its own flags. No memlock here: mlockall on the ASan shadow
# would try to pin terabytes, and a limit on the address space would refuse it.
FROM python:3.15@sha256:e4bc83a3314d078d651f06c8440e9a03ba892ee2f6577437f174abd8731fb343 AS sanitize
COPY packages/ /app/packages/
RUN (cd /app/packages && sha256sum --check --strict --quiet CHECKSUMS.sha256) \
 && pip install --no-cache-dir --no-index --find-links=/app/packages cryptography==50.0.2 mnemonic==0.21
COPY --from=pytest /pytest /pytest
WORKDIR /app
COPY recover.py FORMAT.md README.md LICENSE TRADEMARK.md SECURITY.md Dockerfile bootstrap-linux.sh setup.py fractum-signing-key.asc /app/
COPY build-deps/ /app/build-deps/
COPY src/ /app/src/
COPY tests/ /app/tests/
COPY vectors/ /app/vectors/
RUN V=src/vendor PY=$(python3 -c "import sysconfig; print(sysconfig.get_paths()['include'])") \
 && gcc -fsyntax-only -Wall -Wextra -Werror -DPy_LIMITED_API=0x030B0000 -I$PY -I$V -I$V/bc-shamir -I$V/bc-crypto-base $V/_shamirmodule.c \
 && gcc -shared -fPIC -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
      -DPy_LIMITED_API=0x030B0000 -I$PY -I$V -I$V/bc-shamir -I$V/bc-crypto-base \
      $V/_shamirmodule.c $V/bc-shamir/shamir.c $V/bc-shamir/hazmat.c $V/bc-shamir/interpolate.c \
      $V/bc-crypto-base/hmac.c $V/bc-crypto-base/sha2.c $V/bc-crypto-base/memzero.c \
      -o $V/_shamir.abi3.so \
 && ln -s "$(gcc -print-file-name=libasan.so)" /libasan.so && ln -s "$(gcc -print-file-name=libubsan.so)" /libubsan.so
# HMAC-SHA256 of bc-crypto-base against RFC 4231 and Wycheproof (V2-48), under
# the same sanitizers. Runs at build time: a wrong HMAC fails the build.
RUN V=src/vendor B=src/vendor/bc-crypto-base \
 && gcc -fsyntax-only -Wall -Wextra -Werror -I$B -I$V tests/c/test_hmac.c \
 && gcc -g -fsanitize=address,undefined -fno-sanitize-recover=all -I$B -I$V \
      tests/c/test_hmac.c $B/hmac.c $B/sha2.c $B/memzero.c -o /tmp/test_hmac \
 && python3 -I tests/c/hmac_vectors.py | /tmp/test_hmac
RUN useradd -m tester && chown -R tester /app
USER tester
ENV PYTHONPATH=/pytest FRACTUM_HOME=/app LD_PRELOAD=/libasan.so:/libubsan.so \
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
ENTRYPOINT ["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests", \
            "--deselect", "tests/test_v2.py::test_process_protection_takes_effect", \
            "--deselect", "tests/test_hardening.py::test_recover_py_reads_64_kib_of_share_txt_at_most"]

# Mutation campaign (V2-44), weekly and before a release, never per push:
#   docker build --target mutation -f checks/Dockerfile -t fractum-v2-mutation .
#   docker run --rm --cpus 4 --memory 4g -v "$PWD/out:/out" fractum-v2-mutation
FROM python:3.15@sha256:e4bc83a3314d078d651f06c8440e9a03ba892ee2f6577437f174abd8731fb343 AS mutation
COPY packages/ /app/packages/
COPY build-deps/ /app/build-deps/
COPY checks/mutation/requirements.txt /tmp/mutation-requirements.txt
RUN (cd /app/packages && sha256sum --check --strict --quiet CHECKSUMS.sha256) \
 && (cd /app/build-deps && sha256sum --check --strict --quiet CHECKSUMS.sha256) \
 && pip install --no-cache-dir --no-index --find-links=/app/packages cryptography==50.0.2 mnemonic==0.21 \
 && pip install --no-cache-dir --no-index --find-links=/app/build-deps setuptools==84.1.0 \
 && pip install --no-cache-dir -r /tmp/mutation-requirements.txt
COPY --from=pytest /pytest /pytest
WORKDIR /app
COPY recover.py FORMAT.md README.md LICENSE TRADEMARK.md SECURITY.md Dockerfile bootstrap-linux.sh setup.py fractum-signing-key.asc /app/
COPY src/ /app/src/
COPY tests/ /app/tests/
COPY checks/mutation/ /app/checks/mutation/
COPY vectors/ /app/vectors/
RUN python3 setup.py -q build_ext --inplace && ls src/vendor/_shamir*.so \
 && useradd -m tester && mkdir /out && chown -R tester /app /out
USER tester
ENV PYTHONPATH=/pytest FRACTUM_HOME=/app
ENTRYPOINT ["sh", "/app/checks/mutation/run.sh"]

FROM ${IMAGE} AS release

FROM release
COPY --from=pytest /pytest /pytest
COPY --chown=fractumuser recover.py /app/recover.py
COPY --chown=fractumuser src/ /app/src/
COPY --chown=fractumuser tests/ /app/tests/
COPY --chown=fractumuser checks/memscan.py /app/checks/memscan.py
COPY --from=release /usr/local/lib/python3.15/site-packages/src/vendor/_shamir*.so /app/src/vendor/
ENV PYTHONPATH=/pytest
WORKDIR /app
ENTRYPOINT ["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]
