# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# saml-glovebox compiled with Fil-C, the memory-safe implementation of C
# and C++, as one static executable that needs no other file.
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
# target. The compiler runs on the build machine, so only the `test` stage of the other
# architecture needs emulation.

# Each image has its digest, so a build gets the same image until a pull request changes
# the digest. `tools/update-library.py debian`, `python` and `dockerfile` write the digest
# that the tag has now, and the workflow `update` opens the pull request. The packages that
# apt-get and pip install in the stages are the newest ones of the build day.
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747
ARG PYTHON_IMAGE=python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

# The standalone Fil-C toolchain (filc-<version>): the C and C++ compilers of the build machine, with
# the static Fil-C runtime and the Fil-C musl libc (pizfix) of the target. Thus an x86_64
# machine compiles for aarch64 without emulation, and the other way round. The linker and
# the kernel headers are the Debian cross packages of the target.
FROM --platform=$BUILDPLATFORM ${DEBIAN_IMAGE} AS toolchain
ARG FILC_VERSION=0.687
ARG FILC_SHA256_AMD64=aab538401f78a47ab261ee79afed8c6b99e1d4848e263ae159a75b03c1288da1
ARG FILC_SHA256_ARM64=f1337799051664f93c7712141deaebe78571ae96ffcf05563d517b89440bcbc0
ARG BUILDARCH
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) triple=x86_64-linux-gnu ;; \
      arm64) triple=aarch64-linux-gnu ;; \
      *) echo "Fil-C does not support ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    headers="linux-libc-dev-${TARGETARCH}-cross"; \
    include="/usr/${triple}/include"; \
    if [ "${BUILDARCH}" = "${TARGETARCH}" ]; then \
      headers=linux-libc-dev; include=/usr/include; \
    fi; \
    apt-get update; \
    apt-get install --assume-yes --no-install-recommends \
      "binutils-$(echo "${triple}" | tr _ -)" "${headers}" \
      binutils ca-certificates ccache curl file make patch perl pkgconf xz-utils; \
    rm -rf /var/lib/apt/lists/*; \
    echo "${triple}" >/etc/filc-triple; \
    mkdir /opt/os-include; \
    ln -s "${include}/linux" "${include}/asm-generic" /opt/os-include/; \
    if [ -d "${include}/${triple}/asm" ]; then \
      ln -s "${include}/${triple}/asm" /opt/os-include/asm; \
    else \
      ln -s "${include}/asm" /opt/os-include/asm; \
    fi
RUN --mount=type=cache,target=/var/cache/filc,sharing=locked \
    set -eu; \
    extract() { \
      case "$1" in \
        amd64) arch=x86_64; sha256="${FILC_SHA256_AMD64}" ;; \
        arm64) arch=aarch64; sha256="${FILC_SHA256_ARM64}" ;; \
        *) echo "Fil-C does not support $1" >&2; exit 1 ;; \
      esac; \
      name="filc-${FILC_VERSION}-linux-${arch}"; \
      archive="/var/cache/filc/${name}.tar.xz"; \
      if ! echo "${sha256}  ${archive}" | sha256sum --check --status 2>/dev/null; then \
        curl --fail --silent --show-error --location --output "${archive}.part" \
          "https://github.com/pizlonator/fil-c/releases/download/v${FILC_VERSION}/${name}.tar.xz"; \
        echo "${sha256}  ${archive}.part" | sha256sum --check; \
        mv "${archive}.part" "${archive}"; \
      fi; \
      tar --extract --xz --strip-components=1 --directory /opt/filc --file "${archive}" "${name}/$2"; \
    }; \
    mkdir /opt/filc; \
    extract "${BUILDARCH}" build; \
    extract "${TARGETARCH}" pizfix; \
    # The C++ library has one header for each target (__config_site), in the compiler
    # directory of the archive of that target.
    if [ "${BUILDARCH}" != "${TARGETARCH}" ]; then \
      extract "${TARGETARCH}" "build/include/$(cut -d- -f1 /etc/filc-triple)-unknown-linux-gnu"; \
    fi; \
    mv /opt/os-include /opt/filc/pizfix/os-include; \
    printf '#!/bin/sh\nexec /opt/filc/build/bin/filcc --target=%s "$@"\n' "$(cat /etc/filc-triple)" \
      >/usr/local/bin/filcc; \
    printf '#!/bin/sh\nexec /opt/filc/build/bin/fil++ --target=%s "$@"\n' "$(cat /etc/filc-triple)" \
      >/usr/local/bin/fil++; \
    chmod +x /usr/local/bin/filcc /usr/local/bin/fil++

# OpenSSL, libxml2, zlib, yyjson and xmlsec, compiled with Fil-C as static libraries in
# /static. The versions and checksums are build arguments.
#
# Each library has its own stage, which starts from `library-base`. BuildKit builds the
# stages at the same time, and a new version of one library builds only its stage and the
# stages that copy from it: xmlsec copies OpenSSL and libxml2. The stage `libraries` copies
# the results together. The sources and the objects of a library stay in its stage.
# -ffunction-sections and -fdata-sections put each function and datum in its own section,
# so the executable's --gc-sections pass removes the library code and data that it does not
# use.
FROM toolchain AS library-base
ENV CC=/usr/local/bin/filcc CXX=/usr/local/bin/fil++ \
    CFLAGS="-O2 -g0 -ffunction-sections -fdata-sections" \
    PKG_CONFIG_LIBDIR=/static/lib/pkgconfig
RUN for tool in ar nm objcopy objdump ranlib strip ld; do \
      ln -s "/usr/bin/$(cat /etc/filc-triple)-${tool}" "/usr/local/bin/${tool}"; \
    done
# fetch NAME URL SHA256: downloads a source archive, checks it, and extracts it to /src/NAME.
RUN printf '%s\n' '#!/bin/sh' 'set -eu' \
      'curl --fail --silent --show-error --location --output "/tmp/$1.tar" "$2"' \
      'echo "$3  /tmp/$1.tar" | sha256sum --check' \
      'mkdir -p "/src/$1"' \
      'tar --extract --strip-components=1 --directory "/src/$1" --file "/tmp/$1.tar"' \
      'rm "/tmp/$1.tar"' >/usr/local/bin/fetch \
    && chmod +x /usr/local/bin/fetch

# OpenSSL without assembly code: the toolchain has no OpenSSL. The executable uses only
# libcrypto. The build removes the protocols and algorithms that saml-glovebox and xmlsec do
# not use. The build keeps RSA (PKCS #1 v1.5, PSS and OAEP), EC (ECDSA and ECDH), AES,
# Triple DES, the SHA-1 and SHA-2 digests, X.509, PEM and the SSKDF key derivation. The
# legacy provider is kept for Triple DES. OpenSSL keeps MD5 because its PEM code uses
# EVP_md5. xmlsec disables MD5.
# The build also removes RFC 3779 address extensions, socket BIOs, async jobs, secure memory,
# threads, tracing, console UI, automatic openssl.cnf loading and automatic error strings.
FROM library-base AS openssl
ARG OPENSSL_VERSION=4.1.1
ARG OPENSSL_SHA256=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
RUN fetch openssl \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
      "${OPENSSL_SHA256}" \
    && cd /src/openssl \
    && ./Configure linux-generic64 \
      no-asm no-shared no-module no-dso no-tests no-docs no-apps \
      no-autoload-config no-autoerrinit no-async no-rfc3779 no-sock \
      no-secure-memory no-threads no-trace no-ui-console \
      no-zlib no-brotli no-zstd \
      no-tls no-dtls no-quic no-cmp no-http no-ocsp no-ktls no-sctp no-srp no-srtp \
      no-argon2 no-aria no-bf no-blake2 no-camellia no-cast no-chacha no-cmac \
      no-cms no-comp no-ct no-dh no-dsa no-ec2m no-fips no-gost no-hmac-drbg-kdf \
      no-idea no-ikev2kdf no-kbkdf no-krb5kdf no-lms \
      no-md2 no-md4 no-mdc2 no-ml-dsa no-ml-kem \
      no-ocb no-poly1305 no-psk no-pvkkdf no-rc2 no-rc4 no-rc5 \
      no-rmd160 no-scrypt no-seed no-siphash no-siv no-slh-dsa \
      no-sm2 no-sm3 no-sm4 no-snmpkdf no-srtpkdf no-sshkdf no-ts \
      no-whirlpool no-x942kdf no-x963kdf \
      --prefix=/static --libdir=lib \
    && make -j"$(nproc)" \
    && make install_sw

# libxml2 with only the parts that saml-glovebox and xmlsec use: the tree, the push parser, the
# reader (saml-glovebox feed), XPath, XPointer (the XPointer transform of xmlsec calls
# xmlXPtrEval), canonicalization and output. The parts that can load a resource or read a
# DTD are not in the library: catalogs, XInclude, DTD validation, XML Schemas, RELAX NG and
# Schematron (with their regular expressions and patterns). HTML, SAX1 and the xmlWriter
# are not used. Without ICU and iconv it reads UTF-8, UTF-16, the ISO-8859 encodings and
# ASCII, which is sufficient for SAML.
FROM library-base AS libxml2
ARG LIBXML2_VERSION=2.15.4
ARG LIBXML2_SHA256=98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821
RUN fetch libxml2 \
      "https://download.gnome.org/sources/libxml2/${LIBXML2_VERSION%.*}/libxml2-${LIBXML2_VERSION}.tar.xz" \
      "${LIBXML2_SHA256}" \
    && cd /src/libxml2 \
    && ./configure \
      --host="$(cat /etc/filc-triple)" \
      --prefix=/static \
      --disable-shared \
      --enable-static \
      --without-icu \
      --without-python \
      --without-zlib \
      --without-http \
      --without-readline \
      --without-history \
      --without-debug \
      --without-modules \
      --without-legacy \
      --without-catalog \
      --without-xinclude \
      --without-valid \
      --without-schemas \
      --without-relaxng \
      --without-schematron \
      --without-html \
      --without-iconv \
      --without-pattern \
      --without-regexps \
      --without-sax1 \
      --without-writer \
    && make -j"$(nproc)" \
    && make install

# zlib, for the HTTP-Redirect binding: the message is deflated.
FROM library-base AS zlib
ARG ZLIB_VERSION=1.4
ARG ZLIB_SHA256=4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c
RUN fetch zlib \
      "https://github.com/madler/zlib/releases/download/v${ZLIB_VERSION}/zlib-${ZLIB_VERSION}.tar.xz" \
      "${ZLIB_SHA256}" \
    && cd /src/zlib \
    && CHOST="$(cat /etc/filc-triple)" ./configure --static --prefix=/static \
    && make -j"$(nproc)" libz.a \
    && make install

# yyjson, the JSON library: one C file. libyyjson.a has the parts that the executable uses.
# libyyjson_test.a adds JSON Pointer and JSON Patch for the unit tests. YYJSON_FLAGS removes
# JSON that is not standard and file functions from both libraries.
FROM library-base AS yyjson
ARG YYJSON_VERSION=0.13.0
ARG YYJSON_SHA256=34e0f62a2bc11ab20d601e8ca1cc2b2079503aa45119a19133d89d19b94a0fae
ENV YYJSON_FLAGS="-DYYJSON_DISABLE_NON_STANDARD=1 -DYYJSON_DISABLE_FILE=1"
RUN fetch yyjson \
      "https://github.com/ibireme/yyjson/archive/refs/tags/${YYJSON_VERSION}.tar.gz" \
      "${YYJSON_SHA256}" \
    && cd /src/yyjson \
    && mkdir -p /static/lib /static/include \
    && $CC $CFLAGS $YYJSON_FLAGS -DYYJSON_DISABLE_UTILS=1 -c src/yyjson.c -o yyjson.o \
    && ar rcs /static/lib/libyyjson.a yyjson.o \
    && $CC $CFLAGS $YYJSON_FLAGS -c src/yyjson.c -o yyjson-test.o \
    && ar rcs /static/lib/libyyjson_test.a yyjson-test.o \
    && cp src/yyjson.h /static/include/ \
    && rm yyjson.o yyjson-test.o

# doctest: the header of the C++ test framework. It is only in the unit-test build and
# the lint build; the production executable does not include it.
FROM library-base AS doctest
ARG DOCTEST_VERSION=2.5.3
ARG DOCTEST_SHA256=eb4a39729d091e43d4d593888bf4d145ee9a0f0e13f7404484b6f2fb60d5d50f
RUN fetch doctest \
      "https://github.com/doctest/doctest/releases/download/v${DOCTEST_VERSION}/doctest-v${DOCTEST_VERSION}.tar.gz" \
      "${DOCTEST_SHA256}" \
    && mkdir -p /src/doctest/include/doctest \
    && mv /src/doctest/doctest.h /src/doctest/include/doctest/doctest.h

# xmlsec as a library only: the xmlsec1 command is not built. It reads the headers and the
# pkg-config files of OpenSSL and libxml2, so its /static has also these two libraries.
# - OpenSSL is the only crypto backend, linked in directly: --disable-crypto-dl removes the
#   run-time loading of backends, and with it libltdl.
# - libxslt is disabled: SAML does not use XSLT transforms.
# - The file, HTTP and FTP readers are disabled: a message cannot read a resource.
# - --disable-pedantic: pedantic mode adds -Werror, and the Fil-C clang (20) stops on
#   warnings in the xmlsec sources.
# - The experimental algorithms (ML-KEM, ML-DSA and SLH-DSA) are disabled. The process
#   permits only RSA and ECDSA signatures and AES, Triple DES and RSA/ECDH-ES encryption.
# - The algorithms that the profiles do not use are disabled: MD5, RIPEMD-160, SHA3, HMAC,
#   DH, DSA, EdDSA, XDH, ChaCha20, Camellia, PBKDF2 and HKDF.
FROM library-base AS xmlsec
COPY --from=openssl /static /static
COPY --from=libxml2 /static /static
ARG XMLSEC1_VERSION=1.3.13
ARG XMLSEC1_SHA256=7e500061eed734c55d74c786998e7562e55b1aaa72a2dff8ce3130b4c5b832d5
# patches/xmlsec1-*.patch are changes of xmlsec that are not in a release. The start of each
# file states its reason. A patch that does not apply stops the build.
COPY patches /patches
RUN fetch xmlsec1 \
      "https://github.com/lsh123/xmlsec/releases/download/${XMLSEC1_VERSION}/xmlsec1-${XMLSEC1_VERSION}.tar.gz" \
      "${XMLSEC1_SHA256}" \
    && cd /src/xmlsec1 \
    && for patch in /patches/xmlsec1-*.patch; do \
      if [ -e "${patch}" ]; then patch --strip=1 --forward --batch <"${patch}" || exit 1; fi; \
    done \
    && ./configure \
      --host="$(cat /etc/filc-triple)" \
      --prefix=/static \
      --disable-shared \
      --enable-static \
      --disable-crypto-dl \
      --disable-apps-crypto-dl \
      --disable-apps \
      --with-openssl=/static \
      --without-nss \
      --without-gnutls \
      --without-gcrypt \
      --without-libxslt \
      --disable-pedantic \
      --disable-legacy-features \
      --disable-experimental-features \
      --disable-files \
      --disable-http \
      --disable-ftp \
      --disable-md5 \
      --disable-ripemd160 \
      --disable-sha3 \
      --disable-hmac \
      --disable-dh \
      --disable-dsa \
      --disable-eddsa \
      --disable-xdh \
      --disable-chacha20 \
      --disable-camellia \
      --disable-pbkdf2 \
      --disable-hkdf \
      --disable-ml-kem \
      --disable-ml-dsa \
      --disable-slh-dsa \
    && make -j"$(nproc)" \
    && make install

# All the libraries in /static and the include directory of doctest. `xmlsec` has also
# OpenSSL and libxml2.
FROM library-base AS libraries
COPY --from=xmlsec /static /static
COPY --from=zlib /static /static
COPY --from=yyjson /static /static
COPY --from=doctest /src/doctest/include /src/doctest/include

# The development environment of .devcontainer/devcontainer.json. It has the compiler,
# the libraries, the editor and lint tools and the packages of the tests. The working tree
# is mounted at /project, so the stage copies no source. The Makefile runs in it.
FROM libraries AS dev
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends \
      bash bpftrace clang-format clang-tidy-22 clangd-22 cppcheck gdb git linux-perf \
      lsof ltrace openssh-client openssl passwd postgresql-client procps python3 \
      python3-pip strace xmlsec1 \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m pip install --no-cache-dir --break-system-packages \
      "pydantic>=2.7,<3" "pytest>=8.4.1" "psycopg[binary]>=3.2,<4" "httpx>=0.28,<1"
ENV CLANG_TIDY=clang-tidy-22 CCACHE_COMPILERTYPE=clang
RUN useradd --create-home --shell /bin/bash --uid 1000 vscode \
    && install -d -o vscode -g vscode /project \
    && install -d -o vscode -g vscode -m 0700 /home/vscode/.ssh
ENV HOME=/home/vscode
USER vscode
WORKDIR /project

# The executable: the sources of src/, compiled with the Fil-C C++ compiler and linked
# statically with the libraries.
#
# ccache keeps the objects in a cache of BuildKit (id saml-glovebox-ccache) that the builds of the
# same builder share, so a build compiles again only the files that changed. The cache is
# outside the image. The Makefile compiles src/embedded.cpp (#embed) with no ccache.
FROM libraries AS build
ARG VERSION=0.0.0
COPY Makefile openrpc.json descriptor.schema.json settings.schema.json entity.schema.json feed-methods.schema.json publish-methods.schema.json /project/
COPY src /project/src
COPY sql /project/sql
COPY tools/check-symbols.sh /project/tools/check-symbols.sh
RUN --mount=type=cache,id=saml-glovebox-ccache,target=/var/cache/ccache,sharing=locked \
    export CCACHE_DIR=/var/cache/ccache CCACHE_COMPILERTYPE=clang CCACHE_MAXSIZE=500M \
    && ccache --zero-stats \
    && make -C /project -j"$(nproc)" VERSION="${VERSION}" COMPILER_LAUNCHER=ccache \
    && ccache --show-stats \
    && file /project/build/saml-glovebox | grep --quiet 'static-pie linked' \
    && make -C /project check-symbols

# The C++ tests call the functions of the executable directly, not through JSON-RPC.
FROM build AS unit-test-build
RUN --network=none make -C /project -j"$(nproc)" build/saml-glovebox-unit-test

# The executable without the test stage, for a target that the build machine cannot run.
FROM scratch AS untested
COPY --from=build /project/build/saml-glovebox /saml-glovebox

# The checks of the sources: `make lint`. They read the code with the headers of the
# libraries and compile nothing that runs. The build does not need this stage: run it
# locally in the dev container.
#
# The stage has the compiler and only the headers of the libraries, not the libraries: a
# machine that has the layers of this stage in a cache does not get the layers of
# `libraries`. The tools are installed first, so a new version of a library keeps
# that layer.
#
# clang-tidy-22, and not the clang-tidy of Debian (19): from version 22 it does not run its
# checks on the declarations of the system headers. clang-format stays the one of Debian: a
# new version can change the format.
FROM toolchain AS lint-sources
RUN apt-get update \
    && apt-get install --yes --no-install-recommends clang-format clang-tidy-22 cppcheck \
    && rm -rf /var/lib/apt/lists/*
ENV CXX=/usr/local/bin/fil++ PKG_CONFIG_LIBDIR=/static/lib/pkgconfig CLANG_TIDY=clang-tidy-22
COPY --from=libraries /static/include /static/include
COPY --from=libraries /static/lib/pkgconfig /static/lib/pkgconfig
COPY --from=doctest /src/doctest/include /src/doctest/include
WORKDIR /project
COPY Makefile openrpc.json descriptor.schema.json settings.schema.json entity.schema.json feed-methods.schema.json publish-methods.schema.json .clang-format .clang-tidy .clang-tidy-fast /project/
COPY tools/lint-file.sh /project/tools/
COPY src /project/src
COPY sql /project/sql

# The analyzer on all the files, with the analysis of the code of the templates and with no
# records (Makefile, `analyze`).
FROM lint-sources AS analyze
RUN --network=none make analyze && touch /analyze-passed

FROM lint-sources AS lint
# The cache of BuildKit (id saml-glovebox-lint) has a record of each file that passed, so a
# build checks only the files that changed. `--build-arg LINT_CACHE=` checks all the files.
ARG LINT_CACHE=/var/cache/lint
# The part of the files that this build checks (Makefile, `lint`). The default is all of them.
ARG LINT_PART=1
ARG LINT_PARTS=1
RUN --network=none --mount=type=cache,id=saml-glovebox-lint,target=/var/cache/lint,sharing=locked \
    make lint LINT_CACHE="${LINT_CACHE}" LINT_PART="${LINT_PART}" LINT_PARTS="${LINT_PARTS}" \
    && touch /lint-passed

# The two caches of BuildKit (ccache and lint) as files, for a machine that is new for each
# build, as a machine of GitHub Actions is. BuildKit exports its layers, and not these caches.
# `cache-load` fills the caches from the directory that the build context `saved-cache` names,
# and `cache-save` gives the directory for the next build:
#   docker build --target cache-load --build-arg CACHE_RUN=N --build-context saved-cache=DIR .
#   docker build --target cache-save --build-arg CACHE_RUN=N --output type=local,dest=DIR .
# N is a new value for each run, so that BuildKit runs the step again. Do not use --no-cache
# for that: it gives the step new and empty caches.
FROM scratch AS saved-cache
FROM ${DEBIAN_IMAGE} AS cache-load
ARG CACHE_RUN
RUN --mount=type=cache,id=saml-glovebox-ccache,target=/cache/ccache,sharing=locked \
    --mount=type=cache,id=saml-glovebox-lint,target=/cache/lint,sharing=locked \
    --mount=type=bind,from=saved-cache,target=/saved \
    cp -R --preserve=timestamps /saved/. /cache/ && echo "cache run ${CACHE_RUN}"
FROM ${DEBIAN_IMAGE} AS cache-files
ARG CACHE_RUN
RUN --mount=type=cache,id=saml-glovebox-ccache,target=/cache/ccache,sharing=locked \
    --mount=type=cache,id=saml-glovebox-lint,target=/cache/lint,sharing=locked \
    cp -R --preserve=timestamps /cache /saved && echo "cache run ${CACHE_RUN}"
FROM scratch AS cache-save
COPY --from=cache-files /saved /

# The packages of the test images below, in one layer: the openssl and xmlsec1
# commands, Python and the PostgreSQL client. No build tools and no Fil-C files.
FROM ${DEBIAN_IMAGE} AS test-base
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends \
      openssl postgresql-client python3 xmlsec1 \
    && rm -rf /var/lib/apt/lists/*

# The C++ unit tests, in the image with only the executable and no Fil-C files.
FROM test-base AS test-unit
COPY --from=unit-test-build /project/build/saml-glovebox-unit-test /test-bin/saml-glovebox-unit-test
RUN --network=none test ! -e /opt/filc \
    && /test-bin/saml-glovebox-unit-test \
    && touch /test-unit-passed

# The test environment, with only the executable, in an image without the build tools and
# without Fil-C files. The stage has no network. The tests make their keys and certificates
# with the openssl command, and sign their messages with the xmlsec1 command of Debian: a
# different build than the libraries of the executable.
FROM test-base AS test-runtime
COPY --from=build /project/build/saml-glovebox /usr/bin/saml-glovebox
COPY test /test
COPY sql /test/sql
COPY openrpc.json settings.schema.json descriptor.schema.json feed-methods.schema.json publish-methods.schema.json entity.schema.json /test/
ARG VERSION=0.0.0
# A longer mutation run for the manual/nightly fuzz job; the defaults are the test run.
ARG MUTATION_ROUNDS=4000
ARG MESSAGE_MUTATION_ROUNDS=1500
# The tests need a kernel with Landlock, so that they test the default `--sandbox full`.
# `--build-arg REQUIRE_LANDLOCK=0` is for a local or self-hosted builder with no Landlock: the
# tests then use `--sandbox syscalls` and do not test the file restrictions. Do not give it
# for a release.
ARG REQUIRE_LANDLOCK=1
ENV MUTATION_ROUNDS="${MUTATION_ROUNDS}" MESSAGE_MUTATION_ROUNDS="${MESSAGE_MUTATION_ROUNDS}" \
    SAML_GLOVEBOX=/usr/bin/saml-glovebox SAML_GLOVEBOX_VERSION="${VERSION}" \
    REQUIRE_LANDLOCK="${REQUIRE_LANDLOCK}"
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

# The time and memory limits must run on a machine that does nothing else. Copying a marker
# from each other group makes this stage wait for them.
FROM test-runtime AS test-limits
COPY --from=test-core /test-core-passed /test-core-passed
COPY --from=test-saml /test-saml-passed /test-saml-passed
COPY --from=test-metadata /test-metadata-passed /test-metadata-passed
COPY --from=test-mutation /test-mutation-passed /test-mutation-passed
RUN --network=none python3 -I /test/run_tests.py limits && touch /test-limits-passed

# The test target: the C++ unit tests and every group have passed. The final image copies
# the executable from it.
FROM test-limits AS test
COPY --from=test-unit /test-unit-passed /test-unit-passed

# The PostgreSQL replay integration tests. They need a running server, so this image has
# the client, the executable and the test. Run it on a network with a
# postgres:$POSTGRES_VERSION container and give SAML_GLOVEBOX_POSTGRES_URL:
#   docker run --rm --network saml-glovebox-pg-net \
#     -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
#     saml-glovebox-test-postgres
FROM test-base AS test-postgres
COPY --from=build /project/build/saml-glovebox /usr/bin/saml-glovebox
COPY test/postgres /test/postgres
COPY sql /test/sql
ENV SAML_GLOVEBOX=/usr/bin/saml-glovebox
WORKDIR /test
CMD ["python3", "-I", "/test/postgres/test_replay_postgres.py"]

# A smoke run for a target that the build machine cannot execute, for example arm64 under
# QEMU: the protocol and start/self-test modules only, not the timing tests.
FROM test-base AS smoke
COPY --from=build /project/build/saml-glovebox /usr/bin/saml-glovebox
COPY test /test
COPY sql /test/sql
COPY openrpc.json settings.schema.json descriptor.schema.json feed-methods.schema.json publish-methods.schema.json entity.schema.json /test/
COPY SPECIFICATION.md /test/
ARG VERSION=0.0.0
# As in `test-runtime`.
ARG REQUIRE_LANDLOCK=1
RUN --network=none test ! -e /opt/filc \
    && REQUIRE_LANDLOCK="${REQUIRE_LANDLOCK}" \
      SAML_GLOVEBOX=/usr/bin/saml-glovebox SAML_GLOVEBOX_VERSION="${VERSION}" \
      python3 -I /test/run_tests.py test_protocol test_start

# The images of the Python SDK tests, with the production executable. The suite includes
# the ReplayProtectedClient tests (the replay-guarded client), the tests that start the
# real executable, and the PostgresReplayGuard tests. The PostgresReplayGuard tests need
# PostgreSQL and run when PGUSER and PGPASSWORD are set; PGHOST and PGPORT default to
# localhost and 5432.
FROM ${PYTHON_IMAGE} AS test-python-base
RUN apt-get update \
    && apt-get install --assume-yes --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
RUN python -m pip install --no-cache-dir \
      "pydantic>=2.7,<3" "pytest>=8.4.1" "psycopg[binary]>=3.2,<4" "httpx>=0.28,<1"
COPY --from=build /project/build/saml-glovebox /usr/bin/saml-glovebox
COPY python /project/python
COPY sql /project/sql
COPY openrpc.json descriptor.schema.json entity.schema.json settings.schema.json /project/
COPY test/descriptor /project/test/descriptor
ENV SAML_GLOVEBOX=/usr/bin/saml-glovebox PYTHONPATH=/project/python
WORKDIR /project/python

# The Python SDK tests without a PostgreSQL server. Build this target with
# `docker build --target test-python .`.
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
