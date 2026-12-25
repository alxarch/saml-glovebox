# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# saml-glovebox compiled with Fil-C, the memory-safe implementation of C and C++, as one
# static executable that needs no other file.
#
# The Dockerfile gives the environments and the Makefile builds: each stage that compiles
# runs a target of the Makefile or of mk/deps.mk. The versions and the SHA-256 of the
# sources are in mk/filc.mk and mk/deps/; this file has only the digests of the images.
#
# The final stage is a scratch image with /usr/bin/saml-glovebox and the license notices in
# /usr/share/doc/saml-glovebox. To install both into another image:
#
#   FROM saml-glovebox AS saml-glovebox
#   FROM python:3.13-slim-trixie
#   COPY --from=saml-glovebox / /
#
# Build, or write the executable to dist/usr/bin/saml-glovebox, or run the tests:
#   docker build .
#   docker build --output type=local,dest=dist .
#   docker build --target test .
#
# The default target copies the executable from the `test` stage, so a build runs the tests.
# The `untested` target has the executable without the tests, for a target that the build
# machine cannot run. Fil-C supports Linux on x86_64 and aarch64; --platform selects the
# target. The compiler runs on the build machine, so only the test stages of the other
# architecture need emulation. docker-bake.hcl names the targets and their arguments.

# Each image has its digest, so a build gets the same image until a pull request changes
# the digest. `tools/update-library.py debian`, `python` and `dockerfile` write the digest
# that the tag has now, and the workflow `update` opens the pull request. The packages that
# apt-get and pip install in the stages are the newest ones of the build day.

ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG PYTHON_IMAGE=python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f


# The Fil-C toolchain of mk/filc.mk in /opt/filc, with the Debian cross binutils and kernel
# headers of the target. The archives of Fil-C are in a cache of BuildKit.
FROM --platform=$BUILDPLATFORM ${DEBIAN_IMAGE} AS toolchain
ARG BUILDARCH
ARG TARGETARCH
# The packages have their own layer, so a new version of Fil-C does not change them.
# /opt/kernel-include is the directory of the kernel headers of the target.
RUN <<EOF
set -eu
case "${TARGETARCH}" in
  amd64) triple=x86_64-linux-gnu ;;
  arm64) triple=aarch64-linux-gnu ;;
  *) echo "Fil-C does not support ${TARGETARCH}" >&2; exit 1 ;;
esac
headers="linux-libc-dev-${TARGETARCH}-cross"
include="/usr/${triple}/include"
if [ "${BUILDARCH}" = "${TARGETARCH}" ]; then
  headers=linux-libc-dev
  include=/usr/include
fi
apt-get update
apt-get install --assume-yes --no-install-recommends \
  "binutils-$(echo "${triple}" | tr _ -)" "${headers}" \
  binutils ca-certificates ccache curl file make patch perl pkgconf xz-utils
rm -rf /var/lib/apt/lists/*
ln -s "${include}" /opt/kernel-include
EOF
RUN --mount=type=bind,source=mk/filc.mk,target=/build/mk/filc.mk \
    --mount=type=cache,target=/var/cache/filc,sharing=locked \
    make -f /build/mk/filc.mk filc FILC_BUILD_ARCH="${BUILDARCH}" \
      FILC_TARGET_ARCH="${TARGETARCH}" FILC_KERNEL_INCLUDE=/opt/kernel-include

# The libraries of mk/deps.mk, compiled with Fil-C as static libraries in /static. Each
# library has its own stage, and the stage sees only the file of its library in mk/deps/.
# BuildKit builds the stages at the same time, and a new version of one library builds only
# its stage and the stages that copy from it: xmlsec copies OpenSSL and libxml2. The
# sources and the objects of a library stay in its stage.
FROM toolchain AS library-base
WORKDIR /build

FROM library-base AS openssl
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/openssl.mk,target=/build/mk/deps/openssl.mk \
    make -f mk/deps.mk -j"$(nproc)" openssl

FROM library-base AS libxml2
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/libxml2.mk,target=/build/mk/deps/libxml2.mk \
    make -f mk/deps.mk -j"$(nproc)" libxml2

FROM library-base AS zlib
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/zlib.mk,target=/build/mk/deps/zlib.mk \
    make -f mk/deps.mk -j"$(nproc)" zlib

FROM library-base AS yyjson
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/yyjson.mk,target=/build/mk/deps/yyjson.mk \
    make -f mk/deps.mk yyjson

# The doctest header of the C++ tests: only the unit-test build and the lint build read it.
FROM library-base AS doctest
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/doctest.mk,target=/build/mk/deps/doctest.mk \
    make -f mk/deps.mk doctest

# xmlsec reads the headers and the pkg-config files of OpenSSL and libxml2, and applies the
# patches of patches/xmlsec1-*.patch.
FROM library-base AS xmlsec
COPY --from=openssl /static /static
COPY --from=libxml2 /static /static
RUN --mount=type=bind,source=mk/deps.mk,target=/build/mk/deps.mk \
    --mount=type=bind,source=mk/deps/xmlsec1.mk,target=/build/mk/deps/xmlsec1.mk \
    --mount=type=bind,source=patches,target=/build/patches \
    make -f mk/deps.mk -j"$(nproc)" xmlsec1

# All the libraries in /static. `xmlsec` has also OpenSSL and libxml2.
FROM library-base AS libraries
COPY --from=xmlsec /static /static
COPY --from=zlib /static /static
COPY --from=yyjson /static /static
COPY --from=doctest /static /static

# The files that the Makefile builds from: a change of another file does not compile again.
FROM scratch AS sources
COPY Makefile openrpc.json descriptor.schema.json settings.schema.json entity.schema.json \
  feed-methods.schema.json publish-methods.schema.json /
COPY mk /mk
COPY src /src
COPY sql /sql
COPY tools/check-symbols.sh /tools/check-symbols.sh

# The development environment of .devcontainer/devcontainer.json. It has the compiler,
# the libraries, the editor and lint tools and the packages of the tests. The working tree
# is mounted at /project, so the stage copies no source. The Makefile runs in it.
FROM libraries AS dev
RUN <<EOF
set -eu
apt-get update
apt-get install --assume-yes --no-install-recommends \
  bash bpftrace clang-format clang-tidy-22 clangd-22 cppcheck gdb git linux-perf \
  lsof ltrace mold openssh-client openssl passwd postgresql-client procps python3 \
  python3-pip strace xmlsec1
rm -rf /var/lib/apt/lists/*
python3 -m pip install --no-cache-dir --break-system-packages \
  "pydantic>=2.7,<3" "pytest>=8.4.1" "psycopg[binary]>=3.2,<4" "httpx>=0.28,<1"
useradd --create-home --shell /bin/bash --uid 1000 vscode
# make runs one job for each CPU. `devcontainer exec` and VS Code take the environment of a login
# shell, so this also applies to their commands. `make -j4` gives another number.
echo 'export MAKEFLAGS="-j$(nproc)"' >/etc/profile.d/make-jobs.sh
install -d -o vscode -g vscode /project
install -d -o vscode -g vscode -m 0700 /home/vscode/.ssh
EOF
ENV CLANG_TIDY=clang-tidy-22 CCACHE_COMPILERTYPE=clang HOME=/home/vscode
USER vscode
WORKDIR /project

# The executable of a CONFIG of mk/config/, and its unit-test executable.
#
# The sources are a bind mount of the `sources` stage, and the objects are in /work, in the
# layer of the stage. ccache keeps the objects in a cache of BuildKit (one for each CONFIG)
# that the builds of the same builder share, so a build compiles again only the files that
# changed. The cache is outside the image. The Makefile compiles src/embedded.cpp and the
# tests (#embed) with no ccache.
#
# `make dist` builds the executable, checks a release (static-pie, check-symbols) and
# installs it in /out/usr/bin.
#
# CCACHE_COMPILERCHECK: fil++ is a small script, and its date changes with each build of the
# stage `toolchain`. mk/filc.mk has the version and the SHA-256 of Fil-C and writes that
# script, so its SHA-256 names the compiler. ccache reads the headers of the libraries itself.
FROM libraries AS build-base
ARG VERSION=0.0.0
ENV CCACHE_DIR=/var/cache/ccache CCACHE_COMPILERTYPE=clang CCACHE_MAXSIZE=500M
WORKDIR /project

# The first content of the ccache directory. It is empty, and the local builder keeps the
# directory. A machine of GitHub is new for each job, so the workflow `test` gives the saved
# directory of an earlier run: `--build-context ccache-seed=DIR`. The stages `ccache` and
# `ccache-gcverify` then give the directory back.
FROM scratch AS ccache-seed

FROM build-base AS build
RUN --mount=type=bind,from=sources,target=/project \
    --mount=type=cache,id=saml-glovebox-ccache,target=/var/cache/ccache,from=ccache-seed,sharing=locked \
    export CCACHE_COMPILERCHECK="string:$(sha256sum mk/filc.mk)" \
    && ccache --zero-stats \
    && make -j"$(nproc)" CONFIG=release BUILD_DIR=/work VERSION="${VERSION}" \
      COMPILER_LAUNCHER=ccache DESTDIR=/out dist \
    && ccache --show-stats

# The C++ tests call the functions of the executable directly, not through JSON-RPC.
FROM build AS unit-test-build
RUN --network=none --mount=type=bind,from=sources,target=/project \
    --mount=type=cache,id=saml-glovebox-ccache,target=/var/cache/ccache,from=ccache-seed,sharing=locked \
    CCACHE_COMPILERCHECK="string:$(sha256sum mk/filc.mk)" \
    make -j"$(nproc)" CONFIG=release BUILD_DIR=/work VERSION="${VERSION}" \
      COMPILER_LAUNCHER=ccache /work/release/saml-glovebox-unit-test

# The gcverify CONFIG (mk/config/gcverify.mk), linked dynamically with the Fil-C runtime, so its
# tests (`test-gcverify`) can run with the runtimes of Fil-C that check more. Not for release.
FROM build-base AS build-gcverify
RUN --mount=type=bind,from=sources,target=/project \
    --mount=type=cache,id=saml-glovebox-ccache-gcverify,target=/var/cache/ccache,from=ccache-seed,sharing=locked \
    export CCACHE_COMPILERCHECK="string:$(sha256sum mk/filc.mk)" \
    && ccache --zero-stats \
    && make -j"$(nproc)" CONFIG=gcverify BUILD_DIR=/work VERSION="${VERSION}" \
      COMPILER_LAUNCHER=ccache DESTDIR=/out dist /work/gcverify/saml-glovebox-unit-test \
    && ccache --show-stats

# The ccache directory after a build, for `--output type=local,dest=DIR`. The copy has only
# the results that this build used or made, so the saved directory does not grow.
FROM unit-test-build AS ccache-copy
RUN --mount=type=cache,id=saml-glovebox-ccache,target=/var/cache/ccache,from=ccache-seed,sharing=locked \
    ccache --evict-older-than 3600s && cp -R /var/cache/ccache /ccache
FROM scratch AS ccache
COPY --from=ccache-copy /ccache /

FROM build-gcverify AS ccache-gcverify-copy
RUN --mount=type=cache,id=saml-glovebox-ccache-gcverify,target=/var/cache/ccache,from=ccache-seed,sharing=locked \
    ccache --evict-older-than 3600s && cp -R /var/cache/ccache /ccache
FROM scratch AS ccache-gcverify
COPY --from=ccache-gcverify-copy /ccache /

# The executable without the test stage, for a target that the build machine cannot run.
FROM scratch AS untested
COPY --from=build /out/usr/bin/saml-glovebox /saml-glovebox

# The checks of the sources: `make lint`. They read the code with the headers of the
# libraries and compile nothing that runs. The build does not need this stage: run it
# locally in the dev container.
#
# `lint-tools` has no sources: the workflow `lint` keeps its layers in a cache and mounts the
# sources. It has the compiler and only the headers of the libraries, not the libraries: a
# machine that has the layers of this stage in a cache does not get the layers of
# `libraries`. The tools are installed first, so a new version of a library keeps
# that layer.
#
# clang-tidy-22, and not the clang-tidy of Debian (19): from version 22 it does not run its
# checks on the declarations of the system headers. clang-format stays the one of Debian: a
# new version can change the format.
FROM toolchain AS lint-tools
RUN <<EOF
set -eu
apt-get update
apt-get install --yes --no-install-recommends clang-format clang-tidy-22 cppcheck
rm -rf /var/lib/apt/lists/*
EOF
ENV CLANG_TIDY=clang-tidy-22
COPY --from=libraries /static/include /static/include
COPY --from=libraries /static/lib/pkgconfig /static/lib/pkgconfig
WORKDIR /project

FROM lint-tools AS lint
COPY --from=sources / /project/
COPY .clang-format .clang-tidy /project/
COPY tools/lint-file.sh /project/tools/
# The cache of BuildKit (id saml-glovebox-lint) has a record of each file that passed, so a
# build checks only the files that changed. `--build-arg LINT_CACHE=` checks all the files.
ARG LINT_CACHE=/var/cache/lint
RUN --network=none --mount=type=cache,id=saml-glovebox-lint,target=/var/cache/lint,sharing=locked \
    make lint LINT_CACHE="${LINT_CACHE}" && touch /lint-passed

# The packages of the test images below, in one layer: the openssl and xmlsec1
# commands, Python and the PostgreSQL client. No build tools and no Fil-C files.
FROM ${DEBIAN_IMAGE} AS test-base
RUN <<EOF
set -eu
apt-get update
apt-get install --assume-yes --no-install-recommends openssl postgresql-client python3 xmlsec1
rm -rf /var/lib/apt/lists/*
EOF

# The files of the integration tests, without an executable.
FROM test-base AS test-files
COPY test /test
COPY sql /test/sql
COPY openrpc.json settings.schema.json descriptor.schema.json feed-methods.schema.json \
  publish-methods.schema.json entity.schema.json /test/
ARG VERSION=0.0.0
# The tests need a kernel with Landlock, so that they test the default `--sandbox full`.
# `--build-arg REQUIRE_LANDLOCK=0` is for a local or self-hosted builder with no Landlock: the
# tests then use `--sandbox syscalls` and do not test the file restrictions. Do not give it
# for a release.
ARG REQUIRE_LANDLOCK=1
ENV SAML_GLOVEBOX=/usr/bin/saml-glovebox SAML_GLOVEBOX_VERSION="${VERSION}" \
    REQUIRE_LANDLOCK="${REQUIRE_LANDLOCK}"

# The C++ unit tests, in the image with only the executable and no Fil-C files.
FROM test-base AS test-unit
COPY --from=unit-test-build /work/release/saml-glovebox-unit-test /test-bin/saml-glovebox-unit-test
RUN --network=none test ! -e /opt/filc \
    && /test-bin/saml-glovebox-unit-test \
    && touch /test-unit-passed

# The test environment, with only the executable, in an image without the build tools and
# without Fil-C files. The stage has no network. The tests make their keys and certificates
# with the openssl command, and sign their messages with the xmlsec1 command of Debian: a
# different build than the libraries of the executable.
FROM test-files AS test-runtime
COPY --from=build /out/usr/bin/saml-glovebox /usr/bin/saml-glovebox
# A longer mutation run for the manual/nightly fuzz job; the defaults are the test run.
ARG MUTATION_ROUNDS=4000
ARG MESSAGE_MUTATION_ROUNDS=1500
# The entities of a large feed of test_feed_load.py.
ARG FEED_LOAD_ENTITIES=2000
ENV MUTATION_ROUNDS="${MUTATION_ROUNDS}" MESSAGE_MUTATION_ROUNDS="${MESSAGE_MUTATION_ROUNDS}" \
    FEED_LOAD_ENTITIES="${FEED_LOAD_ENTITIES}"
RUN --network=none test ! -e /opt/filc

# Each group is its own stage, so a failure names the group and the groups that do not
# measure time can run at the same time. The limits wait for the other groups below.
# The specification is only in the stages that start its examples of a settings file, so a
# change of it does not run the other groups again.
FROM test-runtime AS test-core
COPY SPECIFICATION.md /test/
RUN --network=none python3 -I /test/run_tests.py core && touch /test-core-passed

FROM test-runtime AS test-saml
RUN --network=none python3 -I /test/run_tests.py saml && touch /test-saml-passed

FROM test-runtime AS test-metadata
RUN --network=none python3 -I /test/run_tests.py metadata && touch /test-metadata-passed

FROM test-runtime AS test-mutation
RUN --network=none python3 -I /test/run_tests.py mutation && touch /test-mutation-passed

FROM test-runtime AS test-load
RUN --network=none python3 -I /test/run_tests.py load && touch /test-load-passed

# The time and memory limits must run on a machine that does nothing else. Copying a marker
# from each other group makes this stage wait for them.
FROM test-runtime AS test-limits
COPY --from=test-core /test-core-passed /test-core-passed
COPY --from=test-saml /test-saml-passed /test-saml-passed
COPY --from=test-metadata /test-metadata-passed /test-metadata-passed
COPY --from=test-mutation /test-mutation-passed /test-mutation-passed
COPY --from=test-load /test-load-passed /test-load-passed
RUN --network=none python3 -I /test/run_tests.py limits && touch /test-limits-passed

# The test target: the C++ unit tests and every group have passed. The final image copies
# the executable from it.
FROM test-limits AS test
COPY --from=test-unit /test-unit-passed /test-unit-passed

# The tests of the gcverify executable with the GC-verifying runtime: the C++ unit tests and each
# group but `limits`, which measures time and memory. They run two times. In the second run the
# collector runs much more often (FUGC_RAGE_MODE) and overwrites the memory that it frees
# (FUGC_SCRIBBLE), so a pointer that it did not see has wrong bytes sooner.
#
# The executable needs the shared Fil-C runtime of the pizfix, so this image has
# /opt/filc/pizfix/lib and the variants of libpizlo.so (lib_test, lib_gcverify and
# lib_test_gcverify). The interpreter of the executable is
# /opt/filc/build/bin/../../pizfix/lib/ld-fil1-*.so, so /opt/filc/build/bin must exist.
# `--build-arg FILC_RUNTIME=` runs the tests with the normal runtime, and `test` or
# `test_gcverify` with that one.
FROM test-files AS test-gcverify
COPY --from=toolchain /opt/filc/pizfix/lib /opt/filc/pizfix/lib
COPY --from=toolchain /opt/filc/pizfix/lib_test /opt/filc/pizfix/lib_test
COPY --from=toolchain /opt/filc/pizfix/lib_gcverify /opt/filc/pizfix/lib_gcverify
COPY --from=toolchain /opt/filc/pizfix/lib_test_gcverify /opt/filc/pizfix/lib_test_gcverify
COPY --from=build-gcverify /out/usr/bin/saml-glovebox /usr/bin/saml-glovebox
COPY --from=build-gcverify /work/gcverify/saml-glovebox-unit-test /test-bin/saml-glovebox-unit-test
COPY SPECIFICATION.md /test/
ARG FILC_RUNTIME=gcverify
ARG MUTATION_ROUNDS=4000
ARG MESSAGE_MUTATION_ROUNDS=1500
ARG FEED_LOAD_ENTITIES=2000
ENV SAML_GLOVEBOX_DYNAMIC=1 MUTATION_ROUNDS="${MUTATION_ROUNDS}" \
    MESSAGE_MUTATION_ROUNDS="${MESSAGE_MUTATION_ROUNDS}" FEED_LOAD_ENTITIES="${FEED_LOAD_ENTITIES}"
RUN --network=none <<EOF
set -eu
mkdir -p /opt/filc/build/bin
if [ -n "${FILC_RUNTIME}" ]; then
  export LD_LIBRARY_PATH="/opt/filc/pizfix/lib_${FILC_RUNTIME}"
fi
/test-bin/saml-glovebox-unit-test
python3 -I /test/run_tests.py core saml metadata mutation load
EOF
RUN --network=none <<EOF
set -eu
if [ -n "${FILC_RUNTIME}" ]; then
  export LD_LIBRARY_PATH="/opt/filc/pizfix/lib_${FILC_RUNTIME}"
fi
export FUGC_RAGE_MODE=1 FUGC_SCRIBBLE=1
/test-bin/saml-glovebox-unit-test
python3 -I /test/run_tests.py core saml metadata mutation load
touch /test-gcverify-passed
EOF

# The PostgreSQL replay integration tests. They need a running server, so this image has
# the client, the executable and the test. Run it on a network with a
# postgres:$POSTGRES_VERSION container and give SAML_GLOVEBOX_POSTGRES_URL:
#   docker run --rm --network saml-glovebox-pg-net \
#     -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
#     saml-glovebox-test-postgres
FROM test-base AS test-postgres
COPY --from=build /out/usr/bin/saml-glovebox /usr/bin/saml-glovebox
COPY test/postgres /test/postgres
COPY sql /test/sql
ENV SAML_GLOVEBOX=/usr/bin/saml-glovebox
WORKDIR /test
CMD ["python3", "-I", "/test/postgres/test_replay_postgres.py"]

# A smoke run for a target that the build machine cannot execute, for example arm64 under
# QEMU: the protocol and start/self-test modules only, not the timing tests.
FROM test-files AS smoke
COPY --from=build /out/usr/bin/saml-glovebox /usr/bin/saml-glovebox
COPY SPECIFICATION.md /test/
RUN --network=none test ! -e /opt/filc \
    && python3 -I /test/run_tests.py test_protocol test_start

# The images of the Python SDK tests, with the production executable. The suite includes
# the ReplayProtectedClient tests (the replay-guarded client), the tests that start the
# real executable, and the PostgresReplayGuard tests. The PostgresReplayGuard tests need
# PostgreSQL and run when PGUSER and PGPASSWORD are set; PGHOST and PGPORT default to
# localhost and 5432.
FROM ${PYTHON_IMAGE} AS test-python-base
RUN <<EOF
set -eu
apt-get update
apt-get install --assume-yes --no-install-recommends openssl
rm -rf /var/lib/apt/lists/*
python -m pip install --no-cache-dir \
  "pydantic>=2.7,<3" "pytest>=8.4.1" "psycopg[binary]>=3.2,<4" "httpx>=0.28,<1"
EOF
COPY --from=build /out/usr/bin/saml-glovebox /usr/bin/saml-glovebox
COPY python /project/python
COPY sql /project/sql
COPY openrpc.json descriptor.schema.json entity.schema.json settings.schema.json /project/
COPY test/descriptor /project/test/descriptor
ENV SAML_GLOVEBOX=/usr/bin/saml-glovebox PYTHONPATH=/project/python
WORKDIR /project/python

# The Python SDK tests without a PostgreSQL server.
FROM test-python-base AS test-python
RUN python -m pytest -q -rs

# The Python SDK tests against a PostgreSQL server on the same Docker network, as the
# test-postgres image (tools/test-postgres.sh).
FROM test-python-base AS test-python-postgres
CMD ["python", "-m", "pytest", "-q", "-rs", "-m", "postgres"]

# The executable from the test stage, and the license notices of the project and of the
# libraries in the executable: a build of this target runs the tests before it gives the
# executable. The `untested` target does not run the tests.
FROM scratch AS saml-glovebox
COPY --from=test /usr/bin/saml-glovebox /usr/bin/saml-glovebox
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/saml-glovebox/
COPY licenses /usr/share/doc/saml-glovebox/licenses/
