# Repository Guidelines

## Project Structure & Module Organization

- `src/`: C++23 SAML/XML/cryptography code; namespaced layers are `src/xml/`, `src/json/`, `src/rpc/`, and `src/profiles/`; replay SQL is in `sql/replay/`.
- `src/testing/`: C++ unit tests and fixtures in `src/testing/fixtures/`.
- `test/`: Python CLI/JSON-RPC integration tests and descriptor fixtures.
- `python/`: typed `saml_glovebox` SDK and pytest suite.
- `go/glovebox/`: Go module with a pool of processes and the types of the feed and publish modes.
- `python-bin/`: the module and the README of the PyPI package `saml-glovebox-bin`, which has the executable.
- `openrpc.json`, `*.schema.json`: contracts kept in sync with C++ and Python models.
- `docs/`, `tools/`, `patches/`: design notes, helper scripts, and upstream patches.

## Build, Test, and Development Commands

Use the dev container (`.devcontainer/devcontainer.json`) for Fil-C and dependencies.

- `make build`: build `build/release/saml-glovebox` (the dev container sets parallel jobs and ccache). `CONFIG` (`gcverify`, `profile`) builds in `build/CONFIG/`; see `mk/config/`.
- `make test`: run C++ unit, integration, and SDK tests. `make CONFIG=gcverify test` runs them with the GC-verifying Fil-C runtime.
- `make unit-tests`, `make test-integration`, `make test-sdk`: run one suite.
- `make lint`: C++ format and static analysis of the files that changed; `make lint LINT_CACHE=` checks all the files.
- `make check`: `make lint`, and the checks of the include boundaries, the third-party notices and `docs/assurance/`. Run it before a push.
- `make format`: C++ formatting via `.clang-format`.
- `go vet ./... && go test -race ./...`: check and test the Go module. Run it from `go/glovebox/`.
- `make check-symbols`: verify that the executable has no socket or process functions.
- `make compile-commands`: regenerate clangd's `compile_commands.json`.

## Coding Style & Naming Conventions

- Follow `docs/design/code-style.md`: prefer plain structs, free functions, explicit types, and `std::optional`; avoid inheritance and operator overloading. Warnings are fatal.
- Use 4-space indentation and 100 columns. Use `snake_case` for C++ files, functions, and variables; `PascalCase` for types; `SCREAMING_SNAKE_CASE` for constants.
- Namespace directories match their namespace (`xml::Node`, `json::decode_*`). Prefix names outside that directory; avoid nested, unnamed, or imported namespaces. Mark file-private helpers `static`.
- Python 3.13 uses Black and isort. From `python/`, run `uv run --locked black --check .` and `uv run --locked isort --check .`.

## Testing Guidelines

- In `src/testing/`, use doctest `TEST_CASE`/`TEST_CASE_FIXTURE` and `CHECK`/`CHECK_EQ`; the style guide has relaxed rules for tests. Store samples in `src/testing/fixtures/`; give table rows descriptive `name` values.
- Integration modules are `test/test_*.py`. `test/run_tests.py` isolates them and supports `core`, `saml`, `metadata`, `limits`, and `mutation` groups.
- SDK tests are `python/tests/test_saml_glovebox_*.py`; `make test-sdk` supplies the executable. PostgreSQL tests need `PGUSER`, `PGPASSWORD`, `PGHOST`, `PGPORT`, and the `postgres` extra.
- Go tests start the test program as a fake executable. `SAML_GLOVEBOX` names the real one for the
  tests `TestExecutable*`.
- Fil-C does not support coverage instrumentation; add targeted tests for each rule or boundary.

## Commit & Pull Request Guidelines

- Use Conventional Commit subjects: `<type>: <imperative summary>`, with types such as `feat`, `fix`, `refactor`, `test`, `ci`, and `build`; append `(#PR)` when available.
- PR descriptions should summarize behavior changes and validation commands, link the issue or advisory, and note protocol, schema, or fixture updates.

## Protocol and Schema Changes

Update `openrpc.json` or the relevant `*.schema.json`, C++ decoders/encoders, `python/saml_glovebox/models.py`, the types of `go/glovebox/`, and tests together. Validate with `uv run --with jsonschema docs/check-schema.py`.
