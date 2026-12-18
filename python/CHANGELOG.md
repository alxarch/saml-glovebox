# Changelog

## 0.2.0

The first public Python SDK release. The SDK version is independent of the executable
version. The package requires Python 3.13 or later and supports saml-glovebox JSON-RPC
interface 1.

### Breaking changes

- The SDK provides one client for each role mode: `SpClient`, `IdpClient`,
  `PeersClient`, `FeedClient` and `PublishClient`.
- The former `GloveboxClient` entry point is removed.
- `get_process_info()` raises `InterfaceMismatch` when the executable reports an interface
  that the installed SDK does not support.
- `VerifiedSignature.element` and `RemovedElement.name` have the element name in Clark
  notation, `{urn:oasis:names:tc:SAML:2.0:assertion}Assertion`, and not the local name
  `Assertion`. The value `query`, for the signature of a redirect query string, does not
  change.
