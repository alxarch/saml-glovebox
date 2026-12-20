# Integration guide

This guide describes how an application uses `saml-glovebox`. The process owns XML
parsing, canonicalization, signature checks, encryption, decryption and SAML rules.
The caller owns the HTTP transport, the metadata source, replay protection, request
rate, memory limits, the user interface and the login decision.

`docs/assumptions-of-use.md` lists the obligations of the caller.
`openrpc.json` is the authoritative interface definition: each method, parameter,
result and error with JSON Schema descriptions.

## Transport rules

- JSON-RPC 2.0 on stdin and stdout, UTF-8.
- One request is one line. One response is one line. Each line is one complete JSON
  object and one line feed.
- The process handles requests in order, one at a time. It writes the response before
  it reads the next request.
- A request line can have 4 MiB. A response line can have 8 MiB. A longer request
  line gets the error `limit` with ID `null`.
- `params` is an object with named members. An unknown member or a duplicate member
  is `invalid_params`. A batch or a request without an `id` is `invalid_request`.
- The process logs one JSON object per line on stderr. The caller drains stderr at
  all times. A full stderr pipe blocks the process.
- The process does not enforce a time limit. The caller starts a timer for each
  request, sends SIGKILL to the process group when the timer ends, discards the
  process and reports the request as failed.
- Do not send a request again after a dead process. The process can produce a
  response that the caller did not read. A create retry makes a new message with a
  new ID. A verify has no effect in the process, but the message that stopped one process
  can stop the next one: refuse it.

The caller passes the raw `message` value from the HTTP request to the process. It
does not decode, re-encode or parse the XML. The process processes the bytes as they
came.

## Modes and methods

Each mode has a fixed context and a fixed method allowlist. A method outside the
allowlist gets `method_not_found` before parameter decoding.

| Mode | Context | Methods |
| --- | --- | --- |
| `sp` | Local SP descriptor, keys, settings, metadata directory | `rpc.discover`, `process.describe`, `response.verify`, `authn_request.create`, `logout_request.create`, `logout_request.verify`, `logout_response.create`, `logout_response.verify`, `metadata.describe`, `metadata.sign` when configured |
| `idp` | Local IdP descriptor, keys, settings, metadata directory | `rpc.discover`, `process.describe`, `authn_request.decode`, `response.create`, the four logout methods, `metadata.describe`, `metadata.sign` when configured |
| `peers` | Peer metadata folder, its trust, the profiles and the limits. No private key | `rpc.discover`, `process.describe`, `metadata.describe` |
| `feed` | Feed sources by URL with their pinned certificates, the feed input folder, the store and the limits. No private key, no clock | `rpc.discover`, `process.describe`, `feed.verify` |
| `publish` | Publisher key and certificate, the store, the publisher policy and the limits. No clock | `rpc.discover`, `process.describe`, `descriptor.sign` |

`process.describe` reports the method list, the effective limits and the context of
the mode. Its result has one shape for each mode, tagged by `mode`: `entity` and
`replay` only for `sp` and `idp`, the metadata trust for `sp`, `idp` and `peers`,
`sources` and `input_dir` for `feed`, and `publisher` and the policy for `publish`.
The `policy` of `sp` has the verification and the checks of `response.verify`; that of
`idp` has the responses that it builds. `limits` has only the limits that the methods of
the mode apply.
The Python `ProcessInfo` is the same tagged union. A request carries one item of
work: the trust anchors, the policy, the identity and the folders are fixed at
start, and a request names files only inside a folder of the process.
`rpc.discover` returns the OpenRPC document filtered to the current mode.

## Login flow for a service provider

1. Start an `sp` process for the local entity. For each request, either start one
   process and close stdin after the request, or keep a process and send one request
   at a time.
2. Call `authn_request.create` with the peer entity ID (`idp`), the binding and the
   options. Keep the request ID (`id`) and `issue_instant` of the result, and the entity ID
   of the identity provider that you gave as `idp`: it is `require.issuer` of
   `response.verify`. The caller does not edit the message.
3. Send the user to the identity provider with the encoded message.
4. Receive the `SAMLResponse` form field. Call `response.verify` with the raw value
   and a `require` object.

A solicited requirement names the request ID, the issuer and the recipient:

```json
{"mode":"solicited","request_id":"_3f...","issuer":"https://idp.example.edu/idp","recipient":"https://sp.example.org/acs"}
```

Every member is necessary. The `recipient` is the assertion consumer service that
received the response. The process refuses a recipient that is not an ACS location
of the local descriptor.

An unsolicited requirement has `mode: "unsolicited"`, an optional `issuer` and a
necessary `recipient`. The process accepts it only when
`checks.allow_unsolicited` is true.

Both modes accept the optional strict-profile members `force_authn_since`,
`authn_context` and `required_attributes`. Absence means no check. See
`docs/profiles.md` and `SPECIFICATION.md`, section 5.

5. A result is a login: it has one assertion or more. A response of the identity provider
   that reports a failure is the error `status` (-32008), and never a result. With
   `data.signed: true` the caller can use `data.status`, for example to answer
   `NoPassive`; with `data.signed: false` it has no status that it can trust.
   The result has only data that a verified signature covers. A response with no
   signed root has no `signed_response`. Its signed assertions are in `assertions`.
   Use only `response.verify` results for a login. `authn_request.decode` returns
   an unsigned shape with no identity field.
6. Apply your policy for the peer: see "Policy for each peer" below.
7. Reserve the `replay` entries before the transaction accepts the login. See
   "Replay protection" below.
8. Create the session and rotate its identifier after the login.

## Policy for each peer

The process verifies a message. The host decides if the verified message is sufficient for a
login. `SPECIFICATION.md`, section 1.1, has the boundary. The process has only these settings
for one peer: `profile`, and `restrictions` for the algorithms.

Apply each other rule for a peer to the result, before you reserve the `replay` entries. Use
the `issuer` of the assertions, or of the request, to select the rules:

| Rule | Refuse the login if |
| --- | --- |
| Signed responses | The result has no `signed_response` |
| Signed assertions | `covered_by` of an item of `assertions` is not `own_signature` |
| Encrypted assertions | `encrypted` of an item of `assertions` is false |
| No login that the peer starts | You gave the mode `unsolicited` and the peer is not permitted to use it |
| Signed requests (`idp`) | The result of `authn_request.decode` has `unsigned_request` |
| Strong authentication | Give `require.authn_context`: the process then refuses the response. Or examine `authn_statements` |
| Scopes of attributes | The part after the last `@` of a scoped attribute is not in `scopes` of the issuer |

- For the scopes, call `metadata.describe` with the issuer as `entity`, or use a list of your
  own. Compare the full text with each `value` of a `literal` scope. A peer with no `scopes`
  has no permitted scope. A `regexp` scope is a pattern from the metadata: refuse it, or
  permit it only for a peer that you know. `name_id` can also have a scope.
- Do not use `signatures` for a decision. It is a record for the log.
- A setting of the process for all peers is the minimum. The host can only be stricter.
- Show the same page as for a refusal of the process.

## Logout flow

`logout_request.create` builds, signs and encodes a logout request for a peer.
`logout_request.verify` verifies an incoming request and gives its verified `issuer`.
`logout_response.create` builds, signs and encodes the response.
`logout_response.verify` verifies the response with `request_id` and `issuer`.

`logout_response.verify` uses expectation fields as direct parameters.
`logout_request.verify` takes only the message: a logout request answers no request of
the caller, and the caller does not know the sender before the verification. Do not read
the message to find the sender.

The process does not look up sessions. After `logout_request.verify`, the caller does
this:

1. Find the sessions with the verified `issuer`, each field of `name_id` and, if the
   request has them, one of `session_indexes`. For an `sp`, the issuer is the identity
   provider of the session. For an `idp`, the issuer is a service provider that got an
   assertion in the session. The value of a name ID alone is not sufficient.
2. If a session matches, end it. An `idp` then sends a logout request to each other
   service provider of the session.
3. If no session matches, end nothing. Answer with `logout_response.create` and a status
   that is not success.

## Metadata reconciliation

When a method needs the metadata of a peer and the directory has no usable file, the
result is the error `metadata` (-32004). `error.data` has `cause`, `entity` and `path`.

| Cause | Caller action |
| --- | --- |
| `missing`, `stale`, `expired` | Fetch the `md:EntityDescriptor` of `error.data.entity` as bytes. Write it to a temporary file in the directory of `error.data.path`, rename it to `error.data.path`, and send the same request again one time |
| `invalid`, `signature` | Refuse the request. Report the bad document to the operator |
| `no_role`, `no_certificate`, `no_endpoint` | Refuse the request. Do not delete the metadata file |

The file name is the SHA-1 of the entity ID as 40 lowercase hexadecimal digits plus
`.xml`. The path depends only on the entity ID and the metadata directory. A caller
can compute the path and prefill the directory.

The caller controls requests to its metadata source. An attacker can send messages
with invented issuer IDs and cause a `missing` error for each one. Cache "no such
entity" results for a period and limit concurrent requests to the source.

The process does not use the network and does not write the metadata directory. It
reads only files with the entity ID SHA-1 name, files of at most 1 MiB, and symlinks
that resolve inside the directory.

## Errors

The error has a JSON-RPC `code`, a `message` and `data`. Use `code` and the stable
fields in `data`. `message` is English text for the operator and can change. Never
show `message` to an end user.

| Code | Name | Caller action |
| --- | --- | --- |
| -32700 | `parse_error` | Caller defect |
| -32600 | `invalid_request` | Caller defect |
| -32601 | `method_not_found` | Wrong method for the mode, or caller defect |
| -32602 | `invalid_params` | Caller defect. A create method also uses it when the parameters break an incoming message rule |
| -32603 | `internal_error` | Library failure that the message did not cause |
| -32001 | `limit` | Refuse. The message or request exceeds a limit |
| -32002 | `malformed` | Refuse. The message is not XML or not a SAML shape |
| -32003 | `signature` | Refuse. A necessary signature is missing or invalid |
| -32004 | `metadata` | See "Metadata reconciliation" |
| -32005 | `condition` | Refuse. A SAML check failed; `data.check` names it |
| -32006 | `issuer` | Refuse. The issuer rules failed |
| -32007 | `unsupported` | Refuse. The message type, binding or version is not supported |
| -32008 | `status` | No login. The response is good and the identity provider reports a failure. With `data.signed: true`, `data.status` has its status code |

For every refusal of a message, show the same page to the user. A different page for
a bad signature and a bad padding helps an attacker. Log the detail for the
operator.

## Replay protection

`response.verify` does not keep state and does not detect replay. It returns a
`replay` list with one entry for each accepted assertion. Each entry has a SHA-256
key and the earliest expiry as a millisecond time, including the clock skew. A
non-success response is the error `status` and has no entry.

The gate reserves every entry in the transaction that accepts the login. Install the
SQL with `saml-glovebox sql migrations` and call
`saml_glovebox.lock_replay_v1(namespace, replay)` in the same transaction. Roll back
and refuse the login on `P0001`, on a version mismatch, or when the database is
unavailable. `process.describe` reports the replay contract and schema version.

A gate that cannot use one transaction for both must commit the entries first, and
accept the login only after that. If the login then fails, the assertion is used and the
user must log in again. Never accept the login before the entries are committed.

The Python SDK has an optional PostgreSQL guard:
`ReplayProtectedClient.verify_login_response` with `PostgresReplayGuard` from the
`postgres` extra. The guard uses the connection of the caller, or opens its own and
commits the entries first. `PostgresReplayGuard.check` examines the schema version and the
privileges at start. A caller with another store implements the `ReplayGuard`
interface. See `python/README.md`.

Delete the expired entries at regular times: see "Replay database" in
`docs/operator-guide.md`.

## Metadata details for presentation

`metadata.describe` returns the facts of a peer metadata file that verification does
not return: endpoints, name ID formats, requested attributes, organization, contacts,
`conforms_to` computed from the peer metadata rules, and the listed elements of
`md:Extensions`. Use `extension_names` to select extension elements. The content of an
extension element is presentation data, never an authorization input. The one fact for a
decision is `scopes`: see "Policy for each peer".

## Messages that the process creates

`authn_request.create`, `response.create`, `logout_request.create` and
`logout_response.create` build, sign and encode messages. The process generates the
message ID and the time values. The caller reads them from the result.

`response.create` in `idp` mode builds a `Response` with zero or more assertions,
signs it, encrypts it if the settings require that, and encodes it. The peer entity
ID is `sp`.

The process does not hand out unsigned-assertion or unsigned-response variants that
the strict profiles refuse.

## Supported surface

This version supports the SAML 2.0 Web Browser SSO profile with HTTP-POST responses
and the Single Logout profile with HTTP-Redirect and HTTP-POST bindings. It does not
support SOAP or artifact bindings, `ArtifactResolve`, `AttributeQuery`,
`AuthnQuery`, `AuthzDecisionQuery`, `ManageNameID`, `NameIDMapping`, ECP, PAOS,
SAML 1.x or `EntitiesDescriptor` aggregates. An incoming message that uses them gets
`unsupported`.

The full rule set and limits are in `SPECIFICATION.md`, sections 5, 6, 8, 11 and 12.
The conformance baseline is in `docs/assurance/conformance-web-sso.md`.
