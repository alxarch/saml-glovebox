# Development

The development environment is the dev container of `.devcontainer/devcontainer.json`. It
has the Fil-C compiler, the libraries, the headers, the lint tools, Python and the packages
of the tests. The working tree is mounted at `/project`, so the container does not copy the
sources.

The [Dev Containers CLI](https://github.com/devcontainers/cli) starts the container and
runs commands in it:

```sh
curl -fsSL https://raw.githubusercontent.com/devcontainers/cli/main/scripts/install.sh | sh
export PATH="$HOME/.devcontainers/bin:$PATH"

devcontainer up --workspace-folder .
devcontainer exec --workspace-folder . bash
```

The dev image includes the OpenSSH client. When VS Code opens the container with the
[Dev Containers extension](https://code.visualstudio.com/docs/devcontainers/containers),
the extension forwards the host's SSH agent automatically.

In the container, `ssh-add -l` shows the forwarded keys. The first SSH connection creates
`~/.ssh/known_hosts` after you confirm the host key.

Do not bind-mount the host's `SSH_AUTH_SOCK` or set `SSH_AUTH_SOCK` in `remoteEnv`: the
bind-mounted socket is presented as `root:root` mode `0600` (it cannot be `chown`ed to the
`vscode` user because the container has no `sudo`), and `remoteEnv` would override the
extension's forwarded socket. The Dev Containers CLI does not forward the agent itself
([devcontainers/cli#441](https://github.com/devcontainers/cli/issues/441)).

In the shell of the container, and with an editor connected to it, `make` and the tools run
directly:

```sh
make build
make test
make check
make format
clang-format -i src/keys.cpp
```

### Build configurations

`CONFIG` names a file of `mk/config/`. Each one builds in its own directory,
`build/CONFIG/`, so switching between them does not compile the other one again:

| `CONFIG` | Executable | Options |
| --- | --- | --- |
| `release` (the default) | `build/release/saml-glovebox` | `-Oz -g0`, static, `--gc-sections`, stripped: the executable of a release |
| `gcverify` | `build/gcverify/saml-glovebox` | `-Oz -g0`, linked dynamically with the Fil-C runtime of `/opt/filc/pizfix/lib`, no `--gc-sections`, no strip |
| `profile` | `build/profile/saml-glovebox` | The options of `release`, with `-g` and frame pointers |

`gcverify` is for the runtimes of the Fil-C distribution that check more:
`make CONFIG=gcverify test` runs the tests with
`/opt/filc/pizfix/lib_gcverify/libpizlo.so`, which takes about two times as long.
`FILC_RUNTIME=test` or `test_gcverify` chooses another runtime, and `FILC_RUNTIME=` the
normal one, with no new build. It is not for release: it runs only where
`/opt/filc/pizfix/lib` is, and `check-symbols` needs the `--gc-sections` pass, so `make test`
runs that check only for a static configuration. `DEBUG_FLAGS=-g` gives the Fil-C runtime the
debug information for more helpful errors; `OPT` replaces the optimization level.

`build/CONFIG/compile-flags` and `build/CONFIG/link-flags` record the options of the last
build. A change of a configuration, of `CXXFLAGS` or of the libraries compiles or links
again; a change of `VERSION` compiles only `src/version.cpp`.

`make CONFIG=profile` builds `build/profile/saml-glovebox` for profilers and debuggers. The
executable keeps its symbol table for `perf`. The full debug information is in
`build/profile/saml-glovebox.debug`. The executable has a `.gnu_debuglink` section that
points to this file, so `gdb build/profile/saml-glovebox` finds it when both files are in
`build/profile`.

From the host, `devcontainer exec --workspace-folder . make test` runs a make target in the
container. An editor with the Dev Containers extension opens the environment from
`.devcontainer/devcontainer.json`; the configuration installs clangd 22 and the clangd
extension for VS Code. `.devcontainer/post-create.sh` writes `compile_commands.json`. The
VS Code tasks `build`, `test`, `check` and `format` run the make targets in the container.
The `dev` stage of the Dockerfile is the image of the container.

Pass variables to make as usual; for example
`devcontainer exec --workspace-folder . make VERSION=1.2.3 build`.

In the dev container, make runs one job for each CPU and compiles through ccache, with no
option. The cache is the directory `~/.cache/saml-glovebox/ccache` of the host: it stays when the
container is made again, and the containers of all the worktrees share it. Thus the first
build of a new worktree compiles only the files that differ, and the sources with an
`#embed`, which ccache does not support. `make -j4` gives another number of jobs, and
`make COMPILER_LAUNCHER=` compiles with no cache. `ccache -s` shows the hits. A container from
before a change of `.devcontainer/devcontainer.json` does not have the change:
`devcontainer up --workspace-folder . --remove-existing-container` makes it again.

The dev container also sets `LINKER=/usr/bin/mold`: mold links each executable of each
configuration in less than a second, and GNU ld in 5 to 15 seconds. The Dockerfile sets no
`LINKER`, so GNU ld links the executable that ships. `make LINKER=` does the same in the dev
container: use it to examine the size or the layout of the release.

## Build

```sh
docker build .
docker build --output type=local,dest=dist .
docker build --target test .
docker build --target untested --platform linux/arm64 --output type=local,dest=dist .
```

`docker-bake.hcl` names the same targets with their arguments: `docker buildx bake` writes
the tested executable to `dist/`, and `docker buildx bake test-gcverify`, `test-core`, `lint`
and the others build one target.

The Dockerfile gives the environments, and the Makefile builds. The toolchain stage runs
`mk/filc.mk`, each library stage runs its target of `mk/deps.mk`, and the `build` stage
runs `make CONFIG=release dist`. The same targets work outside Docker:

```sh
make -f mk/filc.mk filc
make -f mk/deps.mk -j"$(nproc)" all
make CONFIG=release
```

The image is a scratch image with `/usr/bin/saml-glovebox`, one static executable
(approximately 40 MB, aarch64) that needs no other file, and the license notices in
`/usr/share/doc/saml-glovebox`. The executable starts in less than 10 ms and
uses 26 MB of memory at start. The build uses the standalone Fil-C toolchain. It
compiles OpenSSL, libxml2, zlib, yyjson and xmlsec (as a
library, without the `xmlsec1` command) with Fil-C, checks the SHA-256 of each source
archive, and compiles `src/` with the Fil-C C++ compiler. A compiler warning in `src/`
stops the build.

libxml2 has only the parts that saml-glovebox and xmlsec use: the tree, the push parser, the
reader, XPath, XPointer, canonicalization and output. Catalogs, XInclude, DTD validation,
XML Schemas, RELAX NG, Schematron, HTML, SAX1, the xmlWriter, ICU and iconv are not in the
library, and xmlsec has no reader of file URIs (`--disable-files`). At run time the parser
does not substitute entities or load a DTD, and the entity loader refuses each resource
(SPECIFICATION.md, section 6.3).

The `build` stage compiles through ccache, with a BuildKit cache (id `saml-glovebox-ccache`) that
the builds of one builder share: a build compiles again only the files that changed. The
`build-gcverify` stage has its own cache (id `saml-glovebox-ccache-gcverify`). The sources of both
are a bind mount of the `sources` stage, which has only the files that the Makefile reads,
so a change of another file does not compile again.

The compiler always runs on the build machine and compiles for `--platform`, without
emulation. The default target runs the tests and copies the executable from the `test`
stage; `--target untested` builds the executable without the tests. The `test` stage runs
the executable, so the tests of another architecture need emulation.

The tests of the Docker build need a kernel with Landlock, and the build fails on a builder
with none. For such a local or self-hosted builder, run the tests with `--sandbox syscalls`:

```sh
docker build --build-arg REQUIRE_LANDLOCK=0 .
```

That build does not test the file restrictions. No workflow gives the argument.

`docker build --target test-gcverify .` builds the `gcverify` configuration and runs its C++ unit
tests and each group but `limits` with the `gcverify` runtime, in an image with the shared Fil-C
runtimes; `--build-arg FILC_RUNTIME=` runs them with the normal one. It runs them two times.
The second time has `FUGC_RAGE_MODE=1`, so the collector runs much more often, and
`FUGC_SCRIBBLE=1`, so it overwrites the memory that it frees. `FUGC_VERBOSE=1` writes a line to
stderr for each collection. Do not set it for these tests: some of them count the lines of the
log.

The Dockerfile `test` target has the group stages `test-core`, `test-saml`, `test-metadata`,
`test-mutation`, `test-load` and `test-limits`, and the C++ unit-test stage `test-unit`. The stages
without limits run at the same time when BuildKit has the CPUs for them; `test-limits`
waits for the others, because it measures time. BuildKit builds a single group with
`docker build --target test-core .` and the other group names. The `test-runtime` stage
has only the executable and Python 3, no Fil-C files and no network. The `test-unit` stage
builds the C++ tests of `src/testing/` against the objects of the executable and runs them
in an image without the Fil-C files. Those tests call the functions directly, including the
signature examination and the signed-message verification. The fixture files are in
`src/testing/fixtures/`; a test embeds the files it uses with `#embed`. The four files
that the signature tests share as setup are embedded once in the test support and
supplied by `SignatureFixture`. The test executable uses doctest; each row of a table is a
doctest subcase, so that a failure names the row.
`test/run_tests.py` runs each module in its own process, and the modules that measure time
after the others; an argument names a group or a module. The tests are for:

- the command line, each rule of the transport, the time limit, and the stop after
  `process.max_requests` responses;
- 4000 changed requests and 1500 changed messages with a fixed seed;
- large signed feeds and small ones in one process (`FEED_LOAD_ENTITIES`, 2000 by default);
- each signature rule, each decryption rule and each SAML check;
- the JSON of the content against the schema;
- the role modes, fixed method allowlists, mode-filtered discovery and removed commands;
- `feed.verify`, `descriptor.sign` and the content-addressed publication bundles;
- the Python publication artifact module and the three host scripts;
- the facts of a metadata file that `metadata.describe` gives, and its selection of
  extensions;
- signature wrapping, and the hostile messages of the published security advisories for
  other SAML implementations ([docs/assurance/advisories.md](docs/assurance/advisories.md) has the table with
  the links);
- the worst message of each shape, with a limit for its time and memory.

The replay DDL and function, and the Python SDK's optional `PostgresReplayGuard`, are
tested outside the sealed stage, against a real PostgreSQL 16, 17 or 18 server:

```sh
docker build --target test-postgres -t saml-glovebox-test-postgres .
docker build --target test-python-postgres -t saml-glovebox-test-python-postgres .
docker network create saml-glovebox-pg-net
docker run -d --name saml-glovebox-pg --network saml-glovebox-pg-net \
  -e POSTGRES_USER=saml_glovebox -e POSTGRES_PASSWORD=saml_glovebox -e POSTGRES_DB=saml_glovebox \
  postgres:16
docker run --rm --network saml-glovebox-pg-net \
  -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
  saml-glovebox-test-postgres
docker run --rm --network saml-glovebox-pg-net \
  -e PGUSER=saml_glovebox -e PGPASSWORD=saml_glovebox \
  -e PGHOST=saml-glovebox-pg -e PGPORT=5432 -e PGDATABASE=saml_glovebox \
  saml-glovebox-test-python-postgres
```

The CI job `postgres` runs the same tests against PostgreSQL 16, 17 and 18 with
the arm64 executable. The test images and the PostgreSQL container share a Docker network.

The tests sign and encrypt their messages with the `xmlsec1` command of Debian, which is a
different build than the libraries of the executable. The Python tests call the production
executable through its JSON-RPC and CLI interfaces. The C++ unit tests call its functions
directly. The final image copies the executable from the test stage, so a build fails if a
test fails.

`VERSION` (default `0.0.0`) is the version that `saml-glovebox version` gives; the
Dockerfile and the Makefile take it. The versions and the SHA-256 of the sources are not
build arguments: they are in the files of `mk/`, which `tools/update-library.py` writes.

| Source | File |
| --- | --- |
| Fil-C (`FILC_VERSION`, `FILC_SHA256_AMD64`, `FILC_SHA256_ARM64`) | `mk/filc.mk` |
| OpenSSL, libxml2, xmlsec, zlib, yyjson, doctest (`NAME_VERSION`, `NAME_SHA256`) | `mk/deps/NAME.mk` |
| The base images and the Dockerfile frontend | `Dockerfile` |

[patches/](patches/README.md) has the changes of xmlsec that are not in a release. The start
of each file states its reason.

## Tests

```sh
make test
```

In the dev container, `make test` builds `build/release/saml-glovebox`, runs
`check-symbols` and the C++ unit tests, runs the integration tests of `test/` with that
executable, and runs the Python SDK tests. `make CONFIG=gcverify test` does the same with
the gcverify executable, without `check-symbols`. `make unit-tests`, `make test-integration`
and `make test-sdk` run the parts; `make test-integration GROUP=core` runs one group. The tests
include the `ReplayProtectedClient` tests (the replay-guarded client) and the tests that
start the real executable.

The Dockerfile builds sealed test images too: `docker build --target test .` runs the C++
unit tests and the Python integration tests in images without Fil-C files, and
`docker build --target test-python .` runs the Python SDK tests in a Python image with the
production executable. `tools/test-postgres.sh` runs the replay tests of SQL and of the
Python SDK against PostgreSQL 16, 17 and 18 in containers on a Docker network. The first
Python test build gets pydantic and pytest from PyPI.

The tests of the Go SDK need Go 1.26 and a Unix system. They start a fake executable, and the tests
`TestExecutable*` start the real one of `SAML_GLOVEBOX`. They are skipped without it. On a computer
that does not run Linux, run them in a container with a released executable:

```sh
docker run --rm --init -v "$PWD:/src:ro" -w /src/go/glovebox \
  -e SAML_GLOVEBOX=/src/dist/saml-glovebox -e SAML_GLOVEBOX_SANDBOX=syscalls \
  golang:1.26 go test -race ./...
```

`SAML_GLOVEBOX_SANDBOX` is the value of `--sandbox`. The default is `full`; `syscalls` is for a
kernel with no Landlock. `--init` reaps the orphan processes that the fake executable makes.

## Checks of the sources

```sh
docker build --target lint .
```

The `lint` stage runs `make lint`: the format (`clang-format`), the static analyzer of the
Fil-C compiler (`fil++ --analyze`), `clang-tidy` 22 with the checks of `.clang-tidy`, and
`cppcheck`. They read `src/` with the headers of the libraries and compile nothing that
runs. A finding stops the build. Run them locally in the dev container.

The analyzer does not go into the code of the templates, which takes about half of the time.

A file that passed the analyzer and `clang-tidy` is not checked again while nothing that
they read has changed: the source, each header and `#embed` file that it includes, the
options and the versions of the tools (`tools/lint-file.sh`). `--build-arg LINT_CACHE=`
checks all the files. These records and the compiler cache (ccache) are caches of BuildKit,
on the persistent local buildx builder. BuildKit deletes such caches first when the disk has
little free space, and a build then compiles and checks all the files again.

In the dev container, `make lint` runs the same checks, with its records in `build/lint`. A
run after a change of one `.cpp` file takes seconds, not minutes. `make lint LINT_CACHE=`
checks all the files. `make check` runs `make lint` and the scripts
`tools/check-dependencies.py`, `tools/check-notices.py` and `tools/check-assurance.py`: run it
before a push. `make format` writes the layout of `.clang-format`.

Coverage is not measured: the Fil-C distribution has no profile runtime library, so an
instrumented executable does not link (SPECIFICATION.md, section 15.5).

## Editor

The headers of the libraries and of Fil-C are in the dev container. The dev container
configuration runs `.devcontainer/post-create.sh` when it creates the container. The script
runs `make compile-commands`, which writes `compile_commands.json` with the sources of
`ALL_SOURCES` and the compiler options of `make editor-flags`.

To write `compile_commands.json` again, run in the container:

```sh
make compile-commands
```

Git ignores `compile_commands.json`. An editor with clangd finds it by itself.

## Logo

The text of `logo.svg` and `logo-dark.svg` is outlines, so the files need no font. The
outlines are the ones of DIN Condensed Bold, a font of macOS (copyright Heidelberger
Druckmaschinen AG). The font is not in this repository and is not under its license: to
change the text, use a machine that has the font, or draw all of the text again with another
one.

## Settings of the repository

These settings are not in a file. GitHub does not have the first two and the last one for a
private repository of this plan, so a person sets them immediately after the repository
becomes public:

- Private vulnerability reporting (Settings, Advanced Security): the link of
  [SECURITY.md](SECURITY.md) needs it.
- A ruleset for `main` (Settings, Rules): it refuses a deletion and a force push, and needs a
  pull request for a change. It must not need a status check: the pull requests of the
  workflow `update` get none, so GitHub would refuse their merge.
- "Automatically delete head branches" (Settings, General): on.
- The topics (About): `saml`, `saml2`, `sso`, `security`, `sandbox`, `memory-safety`,
  `fil-c`, `json-rpc` and `cpp`.
- The interface page and the homepage: `docs/render-docs.py` writes the page, and nothing
  publishes it. To publish it, turn on GitHub Pages (Settings, Pages) with a workflow that
  runs the script, and put the address of the page in the homepage (About).

The repository has no code of conduct: it has one maintainer. Add the file when a second
person reviews contributions, with an address for reports that this person reads.

The author address of the commits is the personal address of the maintainer. It is public
with the repository, and it stays.

## CI and releases

| Workflow, job | When | What |
| --- | --- | --- |
| `pull-request` | Each pull request | The four check scripts of the workflow `test`, the format and the package of the Python SDK, and its tests that do not start the executable |
| `pull-request`, `go` | Each pull request | The format and the tests of the Go SDK, with a released executable |
| `lint` | Each pull request, and each push to `main` | `make lint` on the files that changed |
| `test`, `test` | By hand | The default target, on amd64 and on arm64 |
| `test`, `gcverify` | By hand | The C++ unit tests and each group but `limits` with the GC-verifying runtime of Fil-C, two times, on amd64 and on arm64 |
| `test`, `postgres` | By hand | The replay tests against PostgreSQL 16, 17 and 18 |
| `test`, `schema` | By hand | `docs/check-schema.py` |
| `test`, `dependencies` | By hand | `tools/check-dependencies.py` |
| `test`, `notices` | By hand | `tools/check-notices.py` |
| `test`, `assurance` | By hand | `tools/check-assurance.py` |
| `test`, `python` | By hand | The tests of the Python SDK, with the executable of the job `test` |
| `test`, `go` | By hand | The format and the tests of the Go SDK, with the executable of the job `test` |
| `fuzz` | Each week, or by hand | The `test` stage, and the `test-gcverify` stage on amd64 and on arm64, with many more changed requests and messages and with larger feeds |
| `update` | Each day, or by hand | A pull request for each new release of OpenSSL, libxml2, xmlsec, zlib, yyjson and Fil-C, and for each new digest of a base image |
| `release-python` | By hand | The package of the Python SDK, its tests with the built wheel, and the upload to PyPI or TestPyPI |
| `release` | By hand | The default target on amd64 and arm64, the PostgreSQL tests, Python SDK, schema, dependency, notices and static lint checks; then the attestations, the tag and the release, and the upload of `saml-glovebox-bin` to PyPI. With the index `testpypi`, only a rehearsal of that upload |

Each job runs on a machine of GitHub (`ubuntu-24.04`, or `ubuntu-24.04-arm` for arm64) that
is new for the job, so it has no files of an earlier one. Two workflows keep caches of GitHub:
`lint` (the image of its tools, and the records of the files that passed) and `test` (the
toolchain and the libraries, and the directory of ccache). The Dockerfile takes that
directory with `--build-context ccache-seed=DIR`, and the targets `ccache` and
`ccache-gcverify` give it back. The workflow `release` uses no cache. The two architectures run
without emulation. Do not add a self-hosted runner to the repository: it is public, and a
pull request from a fork can have a workflow that runs its code on that machine.

The workflow `release` creates a tag `vX.Y.Z` on `main` and the GitHub release after all
checks pass. Only a person starts it: no push makes a release. A run with the `version`
input releases that explicit `MAJOR.MINOR.PATCH` version, for example `0.2.0`. Without
`version`, a run releases the executable version in `VERSION`. `saml-glovebox version`
gives the version without the `v`.

Each action of a workflow has the SHA of its commit, with the version in a comment: a tag
can move, a commit cannot. Dependabot opens a pull request for a new version of an action
(`.github/dependabot.yml`). The repository setting "Require actions to be pinned to a
full-length commit SHA" (Settings, Actions, General) makes GitHub refuse a workflow with a
tag. The three images of the `Dockerfile` have their digest. The packages that `apt-get`
and `pip` install in the stages have no fixed version: they are the newest ones of the
build day. They are in the build and test stages, and the executable has only the code of
the bill of materials.

### Versioned executable releases

Each executable release is made by hand:

1. Run `make binary-version RELEASE_VERSION=0.2.0`, or `make binary-version
   RELEASE_BUMP=minor`. The underlying `tools/set-version.py binary` also accepts `0.2.0`,
   `--bump major`, `--bump minor` and `--bump patch`. It updates `VERSION` and the examples
   in `openrpc.json`. It does not change the Python package or create a tag or a release.
2. Add the section of the version to `CHANGELOG.md`. Its heading is `## 0.2.0 (unreleased)`
   until the release, and has the date of the release then: `## 0.2.0 (2026-01-31)`. The
   check of the workflow refuses a heading without a date.
3. Check each library version against the current advisories, and update
   [docs/assurance/dependencies.md](docs/assurance/dependencies.md), which says how.
4. Merge the release preparation to `main`.
5. Run the `release` workflow on `main` with the index `pypi`. Leave `version` empty to use the
   version from `VERSION`, or enter it without the `v`, for example `0.2.0`. The default index,
   `testpypi`, makes no release: see [The executable on PyPI](#the-executable-on-pypi).

The workflow checks that the requested version is a new `MAJOR.MINOR.PATCH` version newer
than the last release and runs `tools/set-version.py binary --check 0.2.0` to confirm that
`VERSION`, the OpenRPC examples and `CHANGELOG.md` match. It then runs the full test and
validation jobs before it creates the tag and the GitHub release. `tools/next-tag.sh 0.2.0`
and `tools/set-version.py binary --check 0.2.0` perform the checks locally without creating
anything.

The job `release` then writes the bill of materials of each executable
(`tools/make-sbom.py`), signs the provenance of the executables and one attestation for
each bill of materials (`actions/attest`), and only then creates the tag and the release.
An attestation needs a public repository, or GitHub Enterprise Cloud for a private one:
elsewhere the job fails, and there is no tag. The signature uses a certificate of Sigstore
for this run of the workflow, so the project keeps no signing key.

### The executable on PyPI

The package `saml-glovebox-bin` has the executable, and the version of the executable. It is one
wheel for each architecture and no source distribution. `tools/make-executable-wheel.py` puts the
tested file in the wheel with the module of `python-bin/`, the licenses and the bill of materials:

```sh
tools/make-executable-wheel.py 0.2.0 arm64 build/release/saml-glovebox dist/wheel
tools/test-executable-wheel.sh dist/wheel/*.whl build/release/saml-glovebox 0.2.0
```

In the workflow `release`, the job `wheel` makes and tests the wheels before the release, and the
job `publish` uploads them after it. That job waits for an approval: open the run and choose
"Review deployments". If the upload fails, correct the cause and run the failed job again: the
GitHub release stays, and the job skips a file that PyPI has.

A run with the index `testpypi` is a rehearsal. It builds and tests the executables and the wheels
on both architectures, and the job `rehearse` uploads the wheels to TestPyPI with the version
`0.2.0.devN`, where `N` is the number of the run. It makes no attestation of the executables, no
tag and no GitHub release, and it does not run the other checks. It can run before `CHANGELOG.md`
has the date. The range of the extra `bin` does not permit a development version of `0.2.0`, so
install that version by its name:

```sh
pip install --index-url https://test.pypi.org/simple/ saml-glovebox-bin==0.2.0.devN
```

Before the first release, add a pending publisher on
[PyPI](https://pypi.org/manage/account/publishing/), in addition to the one of the SDK: the project
`saml-glovebox-bin`, the owner `alxarch`, the repository `saml-glovebox`, the workflow
`release.yml` and the environment `pypi`. For the rehearsal, add the same one on
[TestPyPI](https://test.pypi.org/manage/account/publishing/) with the environment `testpypi`.

The extra `bin` of the SDK permits one minor version of the executable. After the release of the
next minor version, change the range in `python/pyproject.toml`, run `uv lock`, and release the SDK.

### Python SDK releases

The Python SDK has its own version in `python/pyproject.toml` and `python/uv.lock`. An
executable release does not change it, and an SDK version bump does not require an
executable release.

1. Run `make sdk-version RELEASE_VERSION=0.2.0`, or `make sdk-version RELEASE_BUMP=minor`.
   The underlying `tools/set-version.py sdk` updates `python/pyproject.toml` and
   `python/uv.lock`. It does not change `VERSION`, `openrpc.json` or create a tag or a release.
2. Add the matching section to `python/CHANGELOG.md`, with the date of the release in its
   heading: `## 0.2.0 (2026-01-31)`.
3. Test the SDK with `uv run --locked pytest` from `python/`. Then build the package, examine
   it, and run the tests with the built wheel:

   ```sh
   (cd python && uv build --clear --out-dir ../dist/python)
   tools/check-sdk-package.py dist/python
   tools/test-sdk-wheel.sh dist/python
   ```

4. Merge the release preparation to `main`.
5. Run the workflow `release-python` on `main` with the index `testpypi`. This rehearsal uploads
   the version `0.2.0.devN`, where `N` is the number of the run. It needs no date in the
   changelog, and no executable: without one, the tests that start it do not run.
6. Run it with the index `pypi` and the tag of an executable release, for example `v0.2.0`. The
   executable must be released first: the tests use it, and the README tells users to download it.

The workflow runs the tests with the wheel that it uploads. After the upload to PyPI it makes
the tag `python-v0.2.0`, and no GitHub release: that would take the place of the executable as
the latest release. PyPI never takes a version again, also after its deletion: a wrong package
needs a new version, and the wrong one is yanked.

The upload uses trusted publishing, so there is no token to keep. Set it up one time, on
[PyPI](https://pypi.org/manage/account/publishing/) and on
[TestPyPI](https://test.pypi.org/manage/account/publishing/), which have separate accounts. Add a
pending publisher with these values. It does not reserve the name: the first upload does.

| Field | PyPI | TestPyPI |
| --- | --- | --- |
| PyPI project name | `saml-glovebox` | `saml-glovebox` |
| Owner | `alxarch` | `alxarch` |
| Repository name | `saml-glovebox` | `saml-glovebox` |
| Workflow name | `release-python.yml` | `release-python.yml` |
| Environment name | `pypi` | `testpypi` |

In the repository (Settings, Environments), make the environments `pypi` and `testpypi`. Permit
only the branch `main` for each one, and add a required reviewer to `pypi`.

### Go SDK releases

The version of the Go module is a tag `go/glovebox/vX.Y.Z` on a commit of `main`, because the
module is in the directory `go/glovebox/`. The proxy of Go keeps each version for all time.
There is no upload and no GitHub release. Before the tag, write the date in
`go/glovebox/CHANGELOG.md` and run the workflow `test`.

The module is experimental and has the versions 0.0.x, independent of the executable and of the
Python SDK. The first tag is `go/glovebox/v0.0.1`.

### The interface number

The shared compatibility boundary is the JSON-RPC `interface` reported by `process.describe`.
The Go SDK knows the interface `Interface`, and `Describe` returns an `InterfaceError` for another one.
The Python SDK declares its supported interfaces in `SUPPORTED_INTERFACES`, and a client raises
`InterfaceMismatch` for another interface.

**Interface `1` is frozen from the release of 0.2.0.** The result models of the SDK are
closed, so a released SDK refuses a result with a member that it does not know. Each of these
changes needs a new interface number:

- a new, renamed or removed member of a result, also an optional one;
- a new word of a closed list in a result, or another type or meaning of a member;
- a new necessary parameter, a parameter that is removed, or a value that is no longer
  accepted.

These changes do not need one: a new method, a new optional parameter, a new member of
`limits` in `process.describe`, and a new member or word in the `data` of an error. The SDK
accepts them. `process.describe` must have the text member `interface` in each interface: the
SDK reads it before all other members.

The executable release workflow tests the current SDK with
the new executable; a future SDK release workflow should test the interface versions it
claims to support, using a separate SDK tag such as `sdk-v0.2.0`.

### Updates of the libraries and of Fil-C

A new release of OpenSSL, libxml2, xmlsec, zlib, yyjson or Fil-C comes to `main` in two
steps, and a release of `saml-glovebox` is a third step that a person starts:

1. The workflow `update` runs `tools/update-library.py` for each library. The script checks
   the archive, writes the version and the SHA-256 to `mk/`, and deletes a patch
   that the release has. It also writes the files of `licenses/` again from the sources of
   the release, and the version to `THIRD_PARTY_NOTICES`. The workflow opens the pull request.
2. A person reads the release notes and checks the pull request locally, and merges. The
   pull request names each license whose text changed: the person reads the change and
   corrects the `License:` line of `THIRD_PARTY_NOTICES` if it is different. It also says if
   the script could not write the license files. `make check` checks the versions
   and the file names, not the license texts. The workflow `release` makes no release if this
   check fails.
3. For a release with the update, set the next version (`make binary-version
   RELEASE_BUMP=patch`), add its section to `CHANGELOG.md`, merge, and run the workflow
   `release`. The release has all of `main`, not only the update.

The same workflow runs `tools/update-library.py debian`, `python` and `dockerfile`. Each
asks Docker Hub for the digest that the tag of the image has now, and the pull request
changes only the digest in the `Dockerfile`. A registry signs nothing that the script
checks. The images are for the build and the tests.

| Library | Check of the archive |
| --- | --- |
| OpenSSL, xmlsec, zlib | The signature of the project, with the fingerprint of its key in the script |
| libxml2 | The SHA-256 that GNOME publishes. There is no signature |
| yyjson, Fil-C | None: the projects publish no signature. The SHA-256 only fixes the archive that the script got, so the review of the pull request is the check |

A newer release of the same series (`MAJOR.MINOR`) has priority over a new series, and the
pull request says when the series changes. To refuse a version, close its pull request: the
workflow does not open it again. A check of one library on your machine, with `gpg`:

```sh
python3 tools/update-library.py openssl
```

The workflow needs the setting "Allow GitHub Actions to create and approve pull requests"
(Settings, Actions, General). A library update on `main` makes no release. The
script stops if a project changes its signing key: compare the new fingerprint with the one
that the project publishes, and then write it to `LIBRARIES` in the script.
