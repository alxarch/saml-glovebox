# Repository Guidelines

## Project Structure & Module Organization

- `src/`: C++23 SAML/XML/cryptography code; namespaced layers are `src/xml/`, `src/json/`, `src/rpc/`, and `src/profiles/`; replay SQL is in `sql/replay/`.
- `src/testing/`: C++ unit tests and fixtures in `src/testing/fixtures/`.
- `test/`: Python CLI/JSON-RPC integration tests and descriptor fixtures.
- `python/`: typed `saml_glovebox` SDK and pytest suite.
- `openrpc.json`, `*.schema.json`: contracts kept in sync with C++ and Python models.
- `docs/`, `tools/`, `patches/`: design notes, helper scripts, and upstream patches.

## Build, Test, and Development Commands

Use the dev container (`.devcontainer/devcontainer.json`) for Fil-C and dependencies.

- `make build`: build `build/release/saml-glovebox` (use `-j"$(nproc)" COMPILER_LAUNCHER=ccache` for ccache). `CONFIG` (`gcverify`, `profile`) builds in `build/CONFIG/`; see `mk/config/`.
- `make test`: run C++ unit, integration, and SDK tests. `make CONFIG=gcverify test` runs them with the GC-verifying Fil-C runtime.
- `make unit-tests`, `make test-integration`, `make test-sdk`: run one suite.
- `make check`: changed-file static checks; `make lint`: full CI checks.
- `make format`: C++ formatting via `.clang-format`.
- `make check-dependencies`: verify source include boundaries.
- `make check-symbols`: verify that the executable has no socket or process functions.
- `make check-notices`: verify that third-party notices match the versions in `mk/filc.mk` and `mk/deps/`.
- `make check-assurance`: verify that the tests and symbols that `docs/assurance/` names exist.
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
- Fil-C does not support coverage instrumentation; add targeted tests for each rule or boundary.

## Commit & Pull Request Guidelines

- Use Conventional Commit subjects: `<type>: <imperative summary>`, with types such as `feat`, `fix`, `refactor`, `test`, `ci`, and `build`; append `(#PR)` when available.
- PR descriptions should summarize behavior changes and validation commands, link the issue or advisory, and note protocol, schema, or fixture updates.

## Protocol and Schema Changes

Update `openrpc.json` or the relevant `*.schema.json`, C++ decoders/encoders, `python/saml_glovebox/models.py`, and tests together. Validate with `uv run --with jsonschema docs/check-schema.py`.
