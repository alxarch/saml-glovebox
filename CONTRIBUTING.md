# Contributing

## Report a problem

- **A vulnerability, or a message that the process accepts and must refuse**: do not open a
  public issue. Follow [SECURITY.md](SECURITY.md).
- **Another defect**: open an issue with the form "Bug report".
- **A new feature**: open an issue before you write the code. The executable does a small
  number of things on purpose: see section 1 of [SPECIFICATION.md](SPECIFICATION.md) and
  [docs/assumptions-of-use.md](docs/assumptions-of-use.md).

Do not put a private key, a real SAML message or the personal data of a user in an issue, a
pull request or a test file. Make the message again with test keys.

## Make a change

[DEVELOPMENT.md](DEVELOPMENT.md) has the dev container, which has the compiler and all the
tools. In its shell:

```sh
make build
make test
make check
```

- The C++ follows [docs/design/code-style.md](docs/design/code-style.md), and `make format`
  writes its layout. The Python code uses Black and isort, and the Go code gofmt.
- A change of behaviour has a test. A new rule has a test for a message that it accepts and
  one for a message that it refuses.
- A change of the JSON-RPC interface, the settings or a descriptor changes `openrpc.json` or
  the `*.schema.json` file, the C++ code, `python/saml_glovebox/models.py`, the types of
  `go/glovebox/` and the tests together. DEVELOPMENT.md says which changes need a new interface number.
- A change of a rule or a limit also changes `SPECIFICATION.md`, and
  `docs/assurance/traceability.md` if the test that exercises it changes.
- A change that a user can see has a line in `CHANGELOG.md`, `python/CHANGELOG.md` or
  `go/glovebox/CHANGELOG.md`.

## Open a pull request

- Use one pull request for one subject. The title and each commit have the form
  `<type>: <imperative summary>`, with a type such as `feat`, `fix`, `refactor`, `docs`,
  `test`, `ci` or `build`.
- Say what changes, and which commands you ran. The workflows `pull-request`
  and `lint` run only the checks that need no build: a maintainer runs the other tests before the merge.
- Put a branch on the newest `main` with a rebase, not with a merge commit.

A contribution is under the [Apache License, Version 2.0](LICENSE), as section 5 of the
license says. There is no other agreement to sign.
