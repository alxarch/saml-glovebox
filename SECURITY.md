# Security Policy

## Supported versions

Security fixes are made for the current public minor release.

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| < 0.2.0 | No |

## Reporting a vulnerability

Do not open a public issue, discussion, or pull request for a suspected vulnerability.

Report it privately through GitHub Security Advisories:

https://github.com/alxarch/saml-glovebox/security/advisories/new

Please include, when possible:

- the affected `saml-glovebox` executable version and, if applicable, the version of the Python or Go SDK;
- the `process.describe` interface version (currently `1`);
- the operating system and architecture (`linux/amd64` or `linux/arm64`);
- a minimal request, descriptor, configuration, or reproducer;
- the security impact and any preconditions;
- relevant stderr or log lines, with private keys, credentials, and sensitive SAML content removed.

Keep the report and its details private until the maintainers publish a fix and, when
appropriate, a GitHub Security Advisory.

## Scope

Security reports about the executable, its bundled dependencies, and the SDKs are in
scope. The caller owns the HTTP transport, metadata acquisition, replay storage, request
rate, memory limits, user interface, and login decision; see
[docs/assumptions-of-use.md](docs/assumptions-of-use.md). Report vulnerabilities in
caller-owned components to the owner of those components.
