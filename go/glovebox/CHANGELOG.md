# Changelog

## 0.0.1 (unreleased)

The initial release of the Go SDK. **It is experimental**: its purpose is to find and correct the
details of the API with real use. Each 0.0.x version can change the API with no compatibility, and
this file says what changes. It needs Go 1.26 and a Unix system, and supports saml-glovebox
JSON-RPC interface 1.

- `Pool`: a fixed number of workers, each with its own process, for all the role modes.
- `RPCError` for a refusal of a request, and `ProcessError` for a failure of a process.
- `Describe`, `FeedVerify` and `DescriptorSign`, and the types of the files of the store.
- `FeedSource.VerifyKey`: the name of the bundle of a feed body.
