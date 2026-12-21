# Changelog

## 0.1.0 (unreleased)

The first version of the Go SDK. It needs Go 1.26 and a Unix system, and supports saml-glovebox
JSON-RPC interface 1.

- `Pool`: a fixed number of workers, each with its own process, for all the role modes.
- `RPCError` for a refusal of a request, and `ProcessError` for a failure of a process.
- `Describe`, `FeedVerify` and `DescriptorSign`, and the types of the files of the store.
- `FeedSource.VerifyKey`: the name of the bundle of a feed body.
