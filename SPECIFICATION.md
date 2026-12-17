# saml-glovebox: specification

State: each implementation step of section 17 is done, and the executable has each method
of [openrpc.json](openrpc.json), the interface. This document tells what the executable
does behind that interface, and why.

## 1. Purpose

`saml-glovebox` is one static executable. It does all the XML work of SAML: it parses,
verifies, decrypts, builds, signs and encrypts. It reads the metadata of other entities from
files that the caller gives. The program that calls it (the caller) sends JSON and gets JSON. The caller does not parse
XML and does not write XML.

The most important property is safety. All risk that comes from SAML XML is in this one
process:

- The code is C++ compiled with Fil-C. A memory error stops the process. It cannot change
  the process into a tool of the attacker.
- The executable uses xmlsec, libxml2 and OpenSSL as libraries. It does not use the
  `xmlsec1` command and it does not change those libraries.
- The executable gives a library only the work that the rules of this document permit.
- Each message has one time limit. The caller stops a process that goes over the limit.
- The process uses no network. It writes no file.
- The result is data that a signature covers, as JSON. The caller cannot read a value that
  no signature covers and think that it is verified. The result of `response.verify` has
  only signed data. The result of `authn_request.decode` has a signed or an unsigned shape,
  and only the signed shape has an identity field.

## 2. Terms

| Term | Meaning |
| --- | --- |
| Caller | The program that starts `saml-glovebox` and writes requests to its stdin. It is trusted |
| Message | One SAML protocol message: `Response`, `AuthnRequest`, `LogoutRequest` or `LogoutResponse` |
| Peer | The entity that sent a message, or that gets a message |
| Local entity | The one entity that a process serves, in one role (`sp` or `idp`). Its metadata document, the descriptor, tells the process its entity ID, endpoints and certificates |
| Descriptor | The JSON description of the local entity in its role (section 13.1): the configuration of the process. Its XML is the metadata that the operator publishes to peers and federations |
| Settings | The limits and policies that the descriptor does not have. Each one is a command line option, and an optional JSON file can give them |
| Root | The root element of a message |
| Refuse | Answer with a JSON-RPC error and no content of the message |
| Remove | Not include an element in the result, and add a record to `removed` |

## 3. Why C++ with Fil-C, and the alternatives

SAML security needs four hard parts: an XML parser, canonicalization, XML Signature and
XML Encryption. Most SAML defects in the last 15 years are logic errors in these parts or
in the code that uses them (signature wrapping, parser differences, comments in text). A
smaller part are memory errors in C libraries.

| Option | Good | Bad |
| --- | --- | --- |
| C++ with Fil-C and xmlsec, libxml2, OpenSSL (this project) | The most used XML security library, with canonicalization and algorithms that work with all identity providers. Memory errors in all the code, also in the libraries, stop the process. One static file | Fil-C is young and has one main developer. It supports only Linux on x86_64 and aarch64. The code is slower than normal C (a small response takes 8 ms) and uses more memory (25 MB at start). The executable is 55 to 62 MB. Fil-C does not find logic errors: the rules of this document are for them. xmlsec has many functions that SAML does not need, and each one needs a rule that closes it |
| Go with pure Go libraries (`crewjam/saml`, `russellhaering/gosaml2` with `goxmldsig`) | Memory safe. Static executable. Fast | The libraries have their own XML Signature and canonicalization code, which fewer people examine. Known defects: `encoding/xml` did not keep namespace prefixes and attributes stable when a document was parsed and written again, which permitted signature bypass in all Go SAML libraries (CVE-2020-29509, CVE-2020-29510, CVE-2020-29511). `goxmldsig` had a signature validation bypass (CVE-2020-15216) and a process stop on a bad signature (CVE-2020-7711). `crewjam/saml` had authentication bypasses (CVE-2020-27846, CVE-2022-41912) and a decompression problem in the redirect binding (CVE-2023-28119). `goxmldsig` has no XML Encryption. The list is from the knowledge of the author of this document: examine the current advisories before a decision |
| Rust (`samael`) | Memory safe Rust code | For signatures, `samael` calls libxml2 and xmlsec through unsafe bindings. The C code stays unsafe, in the same process. Pure Rust XML Signature libraries are new and little used |
| Zig, Rust or Go that binds to xmlsec | Good language for the new code | The libraries stay normal C. The memory risk is in the libraries, so this does not remove it |
| Java with OpenSAML and Apache Santuario | The reference implementation of SAML. Memory safe. The most complete | A Java virtual machine for each pod: more than 200 MB and a slow start. Not one static file. It has its own history of XML defects (external entities, signature wrapping). A different language to maintain |
| Python with pysaml2 and the `xmlsec1` command (the present state) | It exists | XML is parsed in the service process. One process for each operation. The checks are in many places |
| A sandbox for normal C code (seccomp, a separate container) | Limits what a memory error can do | Does not stop the error. It is an addition to this project, not a replacement: see section 16 |

Conclusion: C++ with Fil-C is the only option that keeps the proven libraries and makes
all the code memory safe. Its cost is performance, size and a dependency on a young
compiler. The Java option is the serious alternative if Fil-C stops development.
The risk that Fil-C does not decrease is logic errors. This document decreases it with a
small JSON interface, rules before each library call, and a test for each rule.

C++ is used for readability: handles of the C libraries are objects that release themselves,
text is `std::string`, and a refusal is one exception type that the request loop changes
into a JSON-RPC error. The code uses C++23 with exceptions
([docs/feasibility.md](docs/feasibility.md)). The code must be plain for a reader who knows
Go, Python and JavaScript and does not write C++: [docs/code-style.md](docs/code-style.md)
has the rules.

## 4. Process model

### 4.1 Start

```
saml-glovebox sp jsonrpc --descriptor FILE --key FILE [--key FILE ...]
                     [--retired-key FILE ...]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox sp check --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox sp self-test --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox idp jsonrpc --descriptor FILE --key FILE [--key FILE ...]
                     [--retired-key FILE ...]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox idp check --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox idp self-test --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox sp|idp sign-metadata --descriptor FILE --key FILE
                     --valid-until TIME [--now TIME]
saml-glovebox jsonrpc serve --descriptor FILE --key FILE [--key FILE ...]
                     [--retired-key FILE ...]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox jsonrpc check --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox jsonrpc self-test --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox feed verify --request FILE --url URL --body FILE --verified DIR
saml-glovebox publish --request FILE --downloads DIR --verified DIR --key FILE
               --certificate FILE --out DIR [--channel NAME ...]
saml-glovebox schema openrpc|settings|descriptor|publish-request|metadata-methods|publish-methods
saml-glovebox version
saml-glovebox help [COMMAND]
saml-glovebox COMMAND --help
```

The command line is a list of commands, and each command has its own words and options:

- **One command, one form.** Each command is one form of a union of typed structs in the
  code (`src/command.hpp`). A command has exactly one name: there is no alias, and no flag
  that changes a command into a different command. `jsonrpc check` and `jsonrpc self-test`
  are commands, not options of `jsonrpc serve`, so the process cannot get two of them. The
  `sp` and `idp` modes have the required subcommands `jsonrpc`, `check`, `self-test` and
  `sign-metadata`.
- **Role modes.** `sp` and `idp` select one fixed role. `jsonrpc` selects the service
  method allowlist. `check` does the start checks and stops; `self-test` also runs the
  known-answer signature test; `sign-metadata` signs the local descriptor and writes XML
  to stdout. The descriptor role must agree with the mode. The `jsonrpc` commands are the
  temporary compatibility wrappers of the earlier interface.
- **One table.** One table in the code has the words, the argument and the options of each
  command. The parser and the help use that table, so the help cannot be different from what
  the parser accepts. The options of the `jsonrpc` commands come from the table of the
  settings (section 13.3).
- **The values are typed at the edge.** The parser converts each value to its type (a word
  of a list of choices becomes an enum) before a command runs. A command does not read
  `argv`.
- **No default action.** A command line with no command, a command or an option that is not
  known, an option with no value or with an empty value, a value that is not one of the
  choices, and an option that is given too many times are start errors (exit status 2).
  `--help` is the only option of a command that is not in the table, and only when it is the
  one option.
- Each command starts only what it uses: `schema` and `help` start no library.

One process serves one local entity in one role. The descriptor of that entity is the
configuration of the process. The metadata that the operator publishes is the XML of the
same descriptor: `metadata.self` (section 13.1.6) or `saml-glovebox sp|idp sign-metadata` (section 13.4)
writes it. The process reads from the descriptor the entity ID, the role, the endpoints, the
certificates and the signature flags. Thus the process and the published metadata cannot
be different. Section 13 has the rules.

All that does not change between requests comes from the descriptor, the key files and the
settings (command line options, which a JSON file can also give). A request has only the data of one login. Thus a method has few parameters,
and a caller cannot give a wrong audience or a wrong endpoint.

`saml-glovebox schema openrpc` writes the OpenRPC document of the interface, the bytes of
[openrpc.json](openrpc.json), and stops. The build puts the file in the executable, so an
executable always has the schema of its own interface. The method `rpc.discover`, the
service discovery method of OpenRPC, gives the document with only the methods of the current
role mode. The legacy `jsonrpc serve` wrapper gives the full document.

The process reads the files at start. An error stops the process with status 2 and one
line on stderr that names the file and the cause. The `check` subcommand does the same
checks and stops with status 0 or 2. The `self-test` subcommand also verifies a fixed
known-answer XML signature with the libraries of the build, and signs and verifies a small
message with the local key; it stops with status 2 on a failure. After the start the process reads none of these files again. To change
the descriptor, a key or a setting, the caller starts new processes and stops the old
ones.

### 4.2 Transport

- JSON-RPC 2.0 on stdin and stdout. UTF-8.
- One request is one line: one JSON object and a line feed. One response is one line. The
  JSON text has no line feed in it.
- The process handles one request at a time, in the order of the lines. The code of the
  process starts no thread: the request loop and the methods run one after another. It
  writes the response before it reads the next request.
- A request line can have 4 MiB. A response line can have 8 MiB. For a longer request line
  the process reads to the next line feed, discards the line, and answers with the error
  `limit` and the ID `null`.
- A batch (a JSON array) is refused with `invalid_request`. A request with no `id` is
  refused with `invalid_request` and the ID `null`. This is different from JSON-RPC 2.0,
  which gives no answer to a notification: here each line gets one answer, so the caller
  cannot wait for an answer that does not come.
- `params` is an object. Parameters by position are refused.
- A parameter that the schema does not have is refused with `invalid_params`. A wrong name
  of a security parameter must not be ignored. A parameter that is two times in one
  object is refused with `invalid_params` too.
- stderr has log lines, one JSON object for each line (section 12.3). The caller must
  read stderr, or send it to a file. If stderr is a pipe that no one reads, the pipe
  becomes full and the process waits in the write. The caller's timer stops it then
  (section 4.3). The process does not stop itself.
- A read error on stdin is not the end of stdin: the process writes the `stop` log with
  the cause `stdin error` and exits with status 1. The end of stdin gives status 0.
- If stdout is closed, the write returns an error and the process writes the `stop` log
  with the cause `stdout is closed` and exits with status 1. SIGPIPE is ignored, so the
  process is not killed by a signal before it can report that.
- An ID is text or a number. The response has it with no change.
- A line that the end of stdin cuts (no line feed) is not done.
- The process stops with status 0 when stdin ends.

### 4.3 Time limit

Each request has one time limit. The default is 500 ms. It does not depend on the size of
the message. The time starts when the process has read the request line, not when the
caller put the request in a queue.

The caller enforces the time limit. It has a timer for each request and, when the timer is
over before a complete response, it sends SIGKILL to the process group and reports the
request as failed. The process does not check or enforce its own time limit and starts no
thread for it: a check of the clock does not run while the process waits in a blocking
write or in a loop of a library, and the caller must stop it in those cases too.

The process reports the configured time limit as `limits.request_ms` in `process.info` and
in the start log. The caller uses that value for its timer. The time waiting for the next
request line is not in the timer: an idle process is not a slow request, and the caller
starts the timer of a request when it sends the request line.

The process does not continue after a time limit, because its state after a hostile message
is not known. The caller starts a new process.

The process uses no network, so no request waits for a different service. The longest time
of a request is the time limit.

### 4.4 How the caller detects a dead or stuck process

- Dead: stdout gives end-of-file, or the process has an exit status. Status 133 is a
  Fil-C safety error or an exception that no code catches. Status 1 is an I/O failure:
  stdout is closed, or stdin could not be read. The caller reports an error for the
  request in progress and starts a new process. The caller does not send the same message
  again automatically.
- Stuck: the caller has a timer for each request, from `limits.request_ms` in
  `process.info` or from its own setting (section 4.3). When the timer is over, the caller
  sends SIGKILL to the process group, reports an error for the request and starts a new
  process. The process has no time limit of its own.
- A response with an ID that is not the ID of the request is a protocol error: the caller
  stops the process.

### 4.5 Processes of the caller

A process can do one request and stop, or do many requests. The process stops at the end
of stdin, after the response of the last line.

- The simplest caller starts one process for each request: it
  writes one line, closes stdin, and reads the response. The start takes about 10 ms and
  25 MB, plus the time to read the keys. Thus no state of one message is in the process for
  the next message, and a hostile message stops only its own process.
- The caller limits the processes that run at the same time, for example with a number of
  `flock` slots that all its threads and workers share. A good value is the number of CPU
  cores that the service can use. The work is CPU work in the request loop.
- A request that waits for a slot is not in the time limit of the request: the caller
  starts its timer after it gets the slot and sends the request line. The caller must
  have its own limit for the wait, and refuse the login when it is over.
- A caller that keeps processes that stay sends one request at a time to each process, and
  replaces a process that stops.
- `process.max_requests` in the settings makes a process stop with status 0 after
  that number of requests, after it writes the last response. It is a simple bound for
  memory that grows. Default: 0, no limit. The maximum is 1000000. The recommended
  one-process-per-request mode needs no limit; a process that stays should set a finite
  value.
  - Each line that gets a response counts: a correct request, a request with an error, a
    line that is not JSON, an empty line and a line that is too long. Bytes after the last
    line feed at the end of stdin are not a line and do not count.
  - After the write of response number N, the process writes the log event
    `max_requests` and stops. It does not read the next line: a request that the caller
    sent after it, also in the same write, gets no response. The caller sends it to a
    different process.
- All processes of all pools read the same metadata directory, also with no directory in
  the configuration (section 9.1). The caller writes a file one time for all of them.

### 4.6 Memory

The process cannot limit its own address space: Fil-C reserves 1.25 GB at start, and
`RLIMIT_AS` and `RLIMIT_DATA` do not work with the Fil-C runtime. The process also does not
count memory itself. A count in the allocator of one library covers only that library (not
OpenSSL, yyjson, the C++ code or the Fil-C runtime), and with the garbage collector of
Fil-C a block that a library does not release is collected but stays in the count: the
count can only increase, and the process would then refuse each request. The bounds for
memory are:

1. The size and count limits of section 11, which apply before a library uses memory.
   They refuse a message that is too large with `limit`.
2. The time limit of the caller (section 4.3).
3. A limit from outside the process. The caller starts the process with a command that it
   can configure, so a deployment can put a sandbox or a supervisor in front of the
   process (for example `bwrap`, or `systemd-run` with `MemoryMax`), or give each process
   a container. The memory limit of the container is the last bound. A process that goes
   over a limit from outside is stopped by the kernel, and the caller starts a new one.
   A good value is N times 150 MB plus the memory of the caller. The worst accepted
   message of the earlier work used 11 MB.

A program in front of the process must give stdin, stdout and stderr to it with no change,
stop with its exit status (section 4.4), and stop it when the caller stops the program.

The process does not read `/proc`.

## 5. Methods

[openrpc.json](openrpc.json) has each method with its parameters, result, errors and
examples. This section is the summary. "Role" is the role of the local entity that has the
method. A method for the other role is refused with `unsupported`.

| Method | Role | Parameters (`*` is necessary) | Purpose |
| --- | --- | --- | --- |
| `rpc.discover` | each | | The OpenRPC document of this interface, as `saml-glovebox schema openrpc` writes it |
| `process.info` | each | | Version, the effective limits, the local entity with its certificates and endpoints, and the `replay` mode and contract (section 6.6) |
| `response.verify` | `sp` | `message`* (only HTTP-POST), `require`* | Verify and decrypt a `Response`. Do the SAML checks. Give the verified content as JSON |
| `authn_request.decode` | `idp` | `message`* | Decode an `AuthnRequest` |
| `logout_request.verify` | each | `message`*, `issuer`* | Verify the `LogoutRequest` of a peer |
| `logout_response.verify` | each | `message`*, `request_id`*, `issuer`* | Verify the `LogoutResponse` of a peer to a logout request of the caller |
| `authn_request.create` | `sp` | `idp`*, `binding`, `relay_state`, `options` | Build an `AuthnRequest`, sign it if necessary, encode it |
| `response.create` | `idp` | `sp`*, `destination`, `in_response_to`, `status`, `assertions`, `extensions` | Build a `Response` with zero or more assertions, sign, encrypt if the configuration says so, encode |
| `logout_request.create` | each | `peer`*, `name_id`*, `session_indexes`, `reason`, `binding`, `relay_state` | Build, sign and encode a `LogoutRequest` |
| `logout_response.create` | each | `peer`*, `in_response_to`*, `status`, `binding`, `relay_state` | Build, sign and encode a `LogoutResponse` |
| `metadata.describe` | each | `entity`*, `role`, `extension_names` | The facts of the metadata file of a peer that the verification does not return, as JSON (section 9.8) |
| `metadata.self` | each | | The signed `md:EntityDescriptor` of the local entity, made from its descriptor. Only with the setting `self_metadata.valid_for_seconds` (section 13.1.6) |

There is one method for each kind of message, and the binding is in the parameter
`message`, a tagged union:

- `{"binding": "post", "encoded": "..."}`: the value of the form field, as it came.
- `{"binding": "redirect", "query": "..."}`: the raw query string, as it came.

The name of a method tells what the message means, and `message` tells how it came. Each
binding has only its own member, so a member of the wrong binding is `invalid_params`: the
schema has no rule "this field is necessary if that field has this value". `message` is
also the one parameter that an attacker writes. Each other parameter comes from the caller
(section 14), so the boundary between the hostile input and the input of the caller is in
the shape of the parameters. The shape is the same as the result of a `create` method.
`response.verify` accepts only `post`: the Web Browser SSO profile does not permit a
response with HTTP-Redirect. A later binding is a new shape of `message`, and not a new
method.

Each `create` method makes the message ID and the time values in the process. The caller
gets the ID in the result, to use it later as `request_id` in `require`.

`require` of `response.verify` tells what the response must be. It is an object with a
string tag, `mode`, and each mode has only its own members:

- `{"mode": "solicited", "request_id": "...", "issuer": "...", "recipient": "..."}`: the
  message must answer the request `request_id` of the caller, its issuer must be `issuer`,
  the peer that the request went to, and the bearer `Recipient` must be exactly `recipient`,
  the assertion consumer service that received the response. The members are necessary.
- `{"mode": "unsolicited", "issuer": "...", "recipient": "..."}`: the message must answer
  no request. `issuer` is not necessary; `recipient` is. For `response.verify` the setting
  `checks.allow_unsolicited` must be true: the caller cannot permit a login that the
  identity provider starts.

`recipient` is necessary because the local descriptor can have more than one assertion
consumer service; only the caller knows which one received this response. The process
refuses a `recipient` that is not an ACS location of the local descriptor. A default from
the descriptor is safe only when it has exactly one ACS, and this version does not guess.

The two modes also have the optional members of the strict profiles:

- `force_authn_since`: a time in UTC. Every `AuthnInstant` of the response must be at or
  after it (`saml2int-SDP-IDP07`). The caller takes the value from the `issue_instant`
  member of the **JSON result of its `authn_request.create`** call. The caller does not
  read the SAML XML: the process reads each `AuthnInstant` from the response and compares
  it. If the caller did not ask for `force_authn`, or has no such value, it omits the
  member, and the process does no freshness check.
- `authn_context`: the level of assurance that the response must prove. It has
  `class_refs`, a list of authentication context classes, and the optional `comparison`,
  `exact` (the default) or `minimum`. An absent member means no check; a profile can make
  it necessary. Every `AuthnStatement` of a success response must satisfy it. `exact` takes
  a class from `class_refs`. `minimum` names exactly one eIDAS LoA URI and uses the order
  low < substantial < high. Under `web_sso` an absent member means no check; under
  `saml2int` the member is optional and `minimum` is refused; under `eidas` the member is
  necessary, and the response class must be an eIDAS LoA URI.
- `required_attributes`: a list of attribute names. Each one must be in an assertion of a
  success response (`eidas-2.4.2-required-attribute`). An absent member means no check.
  The member is optional under `eidas` and accepted under the other profiles too.

`require` is necessary, and it has no default. The logout methods do not need it: a
logout request always answers no request, and `logout_response.verify` has `request_id`
and `issuer` as necessary parameters. Thus a missing value, for example an ID
that the caller lost, cannot select the weaker check: it is `invalid_params`. A request for
the weaker check names it. The process cannot know if a `request_id` is one that the caller
sent: the caller keeps it, for example in the state of the session. A new mode can be added
later without a change to the two modes.

Not in this version (the caller cannot ask for them, and a method for an incoming message
refuses them with
`unsupported`): SOAP and artifact bindings, `ArtifactResolve`, `AttributeQuery`,
`AuthnQuery`, `AuthzDecisionQuery`, `ManageNameID`, `NameIDMapping`, ECP and PAOS, SAML 1.x,
`EntitiesDescriptor` (a metadata aggregate).

## 6. Incoming messages: the `verify` and `decode` methods

The name of a method tells what a result guarantees:

- `decode` (`authn_request.decode`): the process takes
  the message out of the encoding of its binding and does all the work of this section:
  base64, inflate for the redirect binding, the XML rules and the parse, the structure and
  the SAML checks, and the signature if the message has one or a policy needs one. It is
  the word of the SAML bindings: a binding encodes a message, and the receiver decodes it.
  It is the opposite of `create`, which gives an `EncodedMessage`. A decoded message does
  not tell who sent it: a result has a verified signature only if it has `signed_request`.
  A request with no signature is the usual case, and it has the `unsigned_request` shape.
- `verify` (`response.verify`, `logout_request.verify`, `logout_response.verify`): `decode`,
  and a verified signature is necessary. Each result has one. A message with no signature is
  refused.

A method whose name has `verify` and that gives a result with no verified signature is a
defect. The two words are different in their letters, their sound and their meaning, so
that a reader whose first language is not English does not confuse them.

### 6.1 Input

The caller gives the value as it came over HTTP, in `message` with its binding. It does not
decode it.

- HTTP-POST (`binding: "post"`, member `encoded`): the
  browser sends a form. The form field `SAMLRequest` or `SAMLResponse` has the XML as base64
  text. The signature is in the XML. The caller gives the value of the form field.
- HTTP-Redirect (`binding: "redirect"`, member `query`; not for `response.verify`): the message is
  deflated, then base64 text, then a parameter of the URL. The signature is not in the XML.
  It is the URL parameter `Signature`, for the bytes of the query string as they were sent:
  `SAMLRequest=value&RelayState=value&SigAlg=value`. The caller gives the raw query string.
  If the caller parsed the URL and gave the parts, the process would have to build the
  string again, and a different percent-encoding (`%2B` and `%2b`, `+` and `%20`) would
  make the signature not valid, or would let two parsers disagree about what was signed.
  pysaml2 has this problem today: it builds the string again from parsed parameters.

The process decodes base64 and, for the redirect binding, inflates the data (raw DEFLATE,
with zlib). The inflated data stops at 2 MiB: more refuses the message with `limit`. This
stops a small message that inflates to a very large one.

All other inputs of the checks are in the settings (section 13). The process uses its
own clock.

### 6.2 Order of the work

1. Decode. Check the size (2 MiB).
2. Examine the raw bytes (section 6.3).
3. Parse with libxml2 (section 6.3).
4. Check the structure limits on the tree. Register IDs.
5. Check that the root is a permitted message type, with `Version="2.0"`.
6. Find the issuer (section 6.5). Read its certificates from its metadata file (section 9).
   If the directory has no usable file, refuse with `metadata` and the path of the file.
7. Go through the elements in document order. For each signed element: examine the
   signature, then verify it (section 6.4). For each encrypted element: examine it, then
   decrypt it, then apply steps 4 and 7 to the decrypted content (section 6.7). The
   signature of an element is verified before the decryption of the elements in it.
8. Apply the signature policy (section 6.4.4).
9. For the redirect binding: verify the signature of the query string (section 6.8).
10. Remove comments and processing instructions.
11. Do the SAML checks (section 6.6).
12. Change the verified tree to JSON (section 7).

A failure in steps 1 to 6 and 9 to 11 refuses the message.

### 6.3 Rules for the XML

Each rule has the measured attack that it stops. The measurements are from the earlier
`xmlsec1 --verify-message` work, with the same libraries.

| Rule | Stops |
| --- | --- |
| The message is 2 MiB or less after decoding | 16 MB with 4 million elements: 1.6 s and 1.9 GB |
| The bytes have no `<!DOCTYPE`. After the parser, the document has no internal or external subset | Entities: 1 KB that becomes 10 million elements |
| The text starts with `<` after an optional UTF-8 byte order mark and white space, and has no NUL byte. UTF-16 and UTF-32 are refused | The counts of the next rule are on ASCII bytes |
| Before the parser: not more than 20000 `<` bytes and 20000 `=` bytes (2 times the element and attribute limits) | 500000 empty elements in 2 MiB: more than 200 MB. The parser uses memory before the tree can be counted |
| After the parser: not more than 10000 elements and 10000 attributes. Decrypted data counts again | The same, exact |
| Not more than 64 attributes on one element | The time of canonicalization increases with the square of this number |
| Not more than 64 levels of elements, counted from the root, also in decrypted data | 300 levels. Functions call themselves for each level |
| `XML_PARSE_HUGE` is off. xmlsec sets it by default, so the process clears it in the default parser options of xmlsec | With it, the parser has no limits of its own (256 levels, 50000 bytes for a name) |
| `XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`, `XML_PARSE_DTDATTR` and `XML_PARSE_DTDVALID` are off, and `XML_PARSE_NO_XXE` and `XML_PARSE_NONET` are on. The entity loader of the process refuses each resource, also for the parser contexts that xmlsec makes | The parser must not substitute an entity, load a DTD, or open a file or a URL |
| Not more than 32 namespace declarations in scope for one element | Inclusive canonicalization with many declarations: 9.6 s. The limit also bounds the copy of an element |
| A namespace URI is 2048 bytes or less, and a prefix is 64 bytes or less | Exclusive canonicalization writes the declaration again for each sibling element that uses it, and the JSON has the URI for each element. 2000 signed elements with a URI of 100 KB: 0.81 s. 9000 elements with that URI in the JSON: more than 5 s |
| An ID value is on one element only, also after decryption. IDs are the `ID` attribute of SAML elements and the `Id` attribute of XML Encryption elements | Signature wrapping: a reference that finds a different element than the reader |
| No element has an `xml:id` attribute | The parser registers `xml:id` as an ID by itself. A message could use it to make a reference find a different element |
| The parser reports no error. A prefix with no namespace declaration is an error that the parser can continue after: such a document is refused | Two readers can understand such a document in two ways |
| A limit of the parser is reported as `limit`, other parser errors as `malformed` | Clear cause for the operator |
| Comments and processing instructions are not in the result. Text around a comment is joined | Canonicalization does not cover comments. A comment in a name ID changed the value that some libraries read (2018) |
| An element that has a text value (an issuer, a name ID, an audience and so on) has no child element | A reader that joins the text around a child element gets a different value than a reader that takes the first text |

#### 6.3.1 Namespaces

- The process finds an element or an attribute by its namespace URI and its local name. It
  does not use a prefix or a local name alone. A SAML element with a default namespace and
  one with a prefix are the same element.
- The parser resolves the prefixes. The process refuses a document for which the parser
  reports a namespace error, also in decrypted data: the process examines the parser error
  after xmlsec puts decrypted data in the document.
- The encrypted elements are found with their exact namespace: `EncryptedAssertion`,
  `EncryptedID` and `EncryptedAttribute` of the assertion namespace, `NewEncryptedID` of
  the protocol namespace.
- Exclusive canonicalization does not cover the declaration of a prefix that only text or
  an attribute value (a QName) uses, if the effective `PrefixList` of the exclusive
  canonicalization does not have the prefix. This is so also for a declaration in the signed
  element: the canonical form has a declaration only where an element or attribute name
  uses the prefix. The effective `PrefixList` is that of the exclusive canonicalization
  transform that produces the canonical form; an `InclusiveNamespaces` child of a transform
  that does not canonicalize (the enveloped-signature transform) is refused.
  An attacker could change such a declaration and not break the signature. The process
  resolves one such prefix: the `xsi:type` of an attribute value. In a message it gives the
  type only if a verified signature on the value or on an element around it has the prefix
  in the `PrefixList` of its reference (`#default` for a type with no prefix). In metadata
  the verified root signature covers the whole document: with `metadata.trust: signed`, the
  type is given only if the root signature is valid and its effective `PrefixList` has the
  prefix; with `metadata.trust: source`, the source is trusted and no signature coverage
  check applies. Then the canonical form has the declaration that is in scope. If not, the
  value is given as text with no type; a metadata file with such a type is not refused.
- A whole-document signature of the root with an empty URI covers the root and the elements
  in it, also when the root has no ID. The signature of the query string of a redirect
  covers the whole XML of the message.
- The process resolves no other QName in content. The text of an `Element` (section 7) is
  given as it is, and the prefixes of the document are not in the result: a caller cannot
  resolve a QName in that text and must not try.
- A relative namespace URI makes canonicalization fail. The signature is then not valid,
  and an element with no signature that has such a URI is given with the URI as text.
- In a message that the process builds, an `Element` cannot have the namespace
  `http://www.w3.org/2000/xmlns/`, and its namespace URIs have the same limit as those of an incoming message.
- An attribute of XML Schema type `xs:boolean` — `ForceAuthn`, `IsPassive`,
  `AllowCreate`, `xsi:nil`, `isRequired` and `isDefault` — is `true`, `false`, `1` or `0`,
  with optional white space. Another value is malformed and refuses the message, or makes
  a metadata file invalid; it is not silently false.

### 6.4 Signatures

#### 6.4.1 Examination before xmlsec

xmlsec does the work that a signature tells it to do before it gives a result. Thus the
process examines each `ds:Signature` before xmlsec gets it:

| Rule | Stops |
| --- | --- |
| The signature is a child of the element that it signs. That element has an ID of 256 bytes or less | Signature wrapping. A signed element with an ID of 1 MB: 0.6 s, because xmlsec looks for the ID for each certificate |
| Exactly one `ds:SignedInfo`. Beside it only `ds:SignatureValue` and `ds:KeyInfo`. No `ds:Object` | Manifests and data in the signature that no reader expects |
| Exactly one `ds:Reference` | A signature for a different element |
| The reference URI is `#` and the ID of the signed element. An empty URI is permitted for the root only | A reference with an XPointer expression of 2.4 KB: more than 60 s |
| Not more than 2 transforms. Only enveloped-signature and exclusive canonicalization (with or without comments). Only an exclusive canonicalization transform and `CanonicalizationMethod` can have one `InclusiveNamespaces` child, with not more than 64 prefixes in its `PrefixList`; of more than one canonicalization transform, the last gives the bytes of the digest and the `PrefixList` that covers declarations. `SignatureMethod` and `DigestMethod` have no child element | 200 transforms in 50 KB: 1 s and 804 MB. XPath transforms that select a part of the element, and a `PrefixList` under a transform that does not canonicalize |
| The canonicalization of `SignedInfo` is exclusive | Inclusive canonicalization: 9.6 s. A `PrefixList` is examined for each element: 10000 prefixes and 9000 elements took more than 5 s |
| The signature algorithm and the digest algorithm are in the permitted lists (section 10) | Weak algorithms. HMAC, where the "key" would be public data |
| An RSA-PSS signature method has no child, or one `pss:RSAPSSParams` (RFC 9231 namespace) whose present parameters are the ones that its URI means: the same digest, MGF1 with that digest, the salt length of the digest, and the trailer field 1. Every parameter is optional and takes that default when absent. Another method has no child | A PSS parameter set that differs from the one that the algorithm URI describes, and a parameter that makes xmlsec do more work |
| An element with two signature children is not verified | Which signature counts is not clear |

Only the `InclusiveNamespaces` of the effective exclusive canonicalization transform of the
reference covers a namespace prefix that only an attribute value uses. A child of another
transform, such as the enveloped-signature transform, is refused (section 6.3.1).

#### 6.4.2 Verification with xmlsec

- The key comes only from the certificates of the issuer. `KeyInfo` of the message is not
  used: xmlsec is told to read only the configured certificate (`raw-x509-cert`), and the
  process gives it the key directly.
- xmlsec is told to enable only the permitted transforms and algorithms, and only same
  document references. `XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS` is set.
- The process finds the certificate before xmlsec gets the signature. It makes the
  canonical form of a copy of `ds:SignedInfo` (a small element, so the time does not
  increase with the size of the message) and examines the signature value with the key of
  each certificate of the issuer, with OpenSSL. If no certificate agrees, the signature is
  not valid, and no digest of the signed element is calculated. This step can only refuse:
  xmlsec makes the decision that a signature is valid.
- xmlsec then verifies the signature one time, with the certificate that agrees. Thus the
  digest of the signed element is calculated one time, and not one time for each
  certificate. (A signed element of 9000 elements with 28 namespaces, a `PrefixList` of 32
  prefixes and 8 certificates: 0.64 s before this rule. 63 signatures that do not verify
  in a message of 9000 elements: 0.04 s.) Only an entity that has a key of
  the issuer can make the process calculate a digest.
- After xmlsec says that the signature is valid, the process checks again that xmlsec used
  one reference, to the signed element.
- Not more than 4 levels of signed elements in signed elements, also when the content
  between them was decrypted. Not more than 64 signatures and encrypted elements in one
  message. (Signed elements in signed elements with many certificates: 14 s.)
- The certificates are not checked against a certificate authority, and their validity
  dates are not checked. In SAML the metadata is the trust: a certificate is trusted
  because the verified metadata has it. This is the practice of SAML federations.

#### 6.4.3 What happens to an element whose signature is not valid

| Element | Action |
| --- | --- |
| The root | The message is refused with `signature` |
| An `Assertion` that is not in another assertion | The message is refused with `signature` |
| Other elements with a signature (for example in an extension or in advice) | The element is removed. `removed` gets a record with the name, the ID and the reason: `not_verified`, `wrong_reference`, `no_id`, `two_signatures`, `not_permitted` |

This is stricter than the earlier command, which removed an assertion with a bad signature
and gave the rest. A bad signature on an assertion is tampering or a wrong certificate. In
the two cases the caller must not continue with the other content.

After this step, each element in the result has a verified signature of its own, or has no
signature of its own.

#### 6.4.4 Signature policy

The policy comes from the descriptor of the local entity. A request cannot change it. For
a local `sp`: `WantAssertionsSigned="true"` gives `assertions`, and if not, the policy is
`either`. `verification.signature_policy` in the settings can select a stricter policy (`response`, or
`assertions`), and cannot select a weaker one. For a local `idp`:
`WantAuthnRequestsSigned="true"` gives `response` for an `AuthnRequest`, and if not,
`optional`.

| Policy | Rule |
| --- | --- |
| `response` | The root must have a verified signature |
| `assertions` | Each assertion that is in no other assertion must have a verified signature of its own |
| `either` | The root has a verified signature, or each such assertion has one |
| `optional` | No signature is necessary. Only for `AuthnRequest`. A `Response` and a logout message always need a signature |
| `both` | The root and each assertion that is in no other assertion must have a signature. This is the combination of `WantAssertionsSigned` in the descriptor and the setting `verification.signature_policy=response`; the setting cannot select it alone |

- For an `AuthnRequest`, the metadata of the requester also counts: if it has
  `AuthnRequestsSigned`, a request with no signature is refused.
- A missing root signature that the policy needs refuses the message.
- An assertion with no signature that the policy needs is removed with the reason
  `not_signed`. The process does not verify or decrypt the elements in it. The result does
  not contain it; `removed` has it with the reason `not_signed` (section 6.9).
- Incoming POST responses: the default `either` accepts a signed response whose assertion
  has no signature of its own. This is a named `web_sso` relaxation of Web SSO 4.1.4.5,
  kept for interoperability with identity providers that sign only the response. `saml-glovebox`'s
  own output always signs each assertion, because `response.signing=response` is not
  permitted. A strict profile (`saml2int`, `eidas`) can require the assertion signature.
- The owner's rule: an assertion with no signature in a signed response is acceptable under
  `either`, as the named relaxation above. An assertion with no signature in the advice of
  an assertion that has no verified signature and is not in a signed root must never be in
  the result. The process enforces it this
  way: an element is in the result only if it, or an element around it, has a verified
  signature that the policy accepts. Each assertion in the result has the field
  `covered_by`: `own_signature`, `response_signature` or `enclosing_assertion`.
- A `Response` with the status `Success` that has no assertion left is refused with
  `signature`.
- A `Response` with no verified signature on its root and none on an assertion that is in
  no other assertion is refused with `signature`. With no assertions, the rule "each
  assertion has a signature" is true for each response, so an error response with no
  signature would pass the policy `either`.
- A signature that is present and not valid is never ignored, with each policy.
- The process makes one verification pass, with the certificates of one issuer.

### 6.5 Issuer

This closes a gap of the earlier work: nothing checked that the issuer of an assertion is
the entity whose certificates verified it.

- The issuer of the message is the text of the `saml:Issuer` child of the root. If the root
  has none, it is the issuer of the first assertion of the root that is not encrypted. A
  message with no such issuer is refused: the process needs the certificates of the issuer
  before it goes through the message, and it decrypts while it goes through it.
- The `Format` of an issuer must be absent or the entity format.
- The issuer of each assertion that is in no other assertion must be equal to the issuer
  of the message, byte for byte. If not, the message is refused with `issuer`.
- If `require` has `issuer`, the issuer must be equal to it. With the mode `solicited` it is
  necessary: the caller gives the peer that its request went to. This stops a response of a
  different identity provider for the same request.
- All signatures of the message are verified with the certificates of that one issuer, for
  the role that is not the role of the local entity. There is no "any" role:
  this closes the gap that pysaml2 uses the certificates of each role.
- The issuer of an assertion in the advice of another assertion can be a different entity.
  Such an assertion is covered by the signature of the assertion around it. If it has its
  own signature, that signature cannot be verified with the certificates of the message
  issuer, and the assertion is removed.

### 6.6 SAML checks

The checks move from Python into the process. The inputs are in the settings, with two
exception that is data of one login: `require` (section 5).

| Check | Rule | Input |
| --- | --- | --- |
| Message type | The root is the type of the method | The method |
| Version | `Version` is `2.0` on the root and on each assertion | |
| Destination | If the root has `Destination`, it must be equal to the location of an endpoint of the local entity of the correct kind (assertion consumer, single sign-on, single logout). If the root has a signature, or the query string has one, `Destination` must be present | The endpoints of the descriptor |
| InResponseTo | With the mode `solicited`: the `InResponseTo` of a `Response` or `LogoutResponse` must be equal to `request_id`, and a `LogoutRequest` is refused. With the mode `unsolicited`: a `LogoutResponse` is refused, and a `Response` must have no `InResponseTo` and needs `checks.allow_unsolicited` | `require` of the request |
| Status | Not a check: the status is in the result. If it is not `Success`, the result has no assertions | |
| Message age | The `IssueInstant` of the root of each incoming message (`Response`, `AuthnRequest`, `LogoutRequest`, `LogoutResponse`) is not older than `checks.max_message_age_seconds` plus the clock skew. A signed message in a URL, a log or the history of a browser cannot be sent again later | The setting, default 300 |
| Assertion version, ID, issue time | Present and correct. The issue time is not more than the clock skew in the future | |
| Conditions | `NotBefore` and `NotOnOrAfter` with the clock skew. Each `AudienceRestriction` must have the entity ID of the local entity. At least one `AudienceRestriction` must be present. A condition element that the process does not know refuses the message, as SAML tells | The entity ID of the descriptor |
| Subject confirmation | At least one confirmation with the bearer method whose data has: `Recipient` equal to `require.recipient`, the assertion consumer service that received the response, `NotOnOrAfter` in the future (with the clock skew), no `NotBefore`, and `InResponseTo` by the rule above | `recipient` of the request |
| Authentication statement | For a `Response` with status `Success`: at least one assertion has an `AuthnStatement`. `SessionNotOnOrAfter` is not in the past | |
| Logout request | `NotOnOrAfter`, if present, is in the future. A session participant (SP) has at least one `SessionIndex`; a session authority (IdP) may omit it | The local role and the profile of the peer |
| Assertion consumer service | For an `AuthnRequest`: the URL or the index of the request must select an assertion consumer service of the metadata of the requester. The result has that endpoint as `response_endpoint`. With no URL and no index it is the default endpoint | The metadata of the requester |
| Name ID policy | For an `AuthnRequest`: the `SPNameQualifier` of `NameIDPolicy`, if present, is the issuer of the request | The issuer |
| AuthnRequest subject | The `Subject` of an `AuthnRequest` has no `SubjectConfirmation`; one is refused as `malformed` with the detail `subject_confirmation` | |
| AuthnRequest subject identifier | The `Subject` of an `AuthnRequest` has at most one identifier; more refuses the request as `malformed` with the detail `subject`. A `BaseID` is refused as `malformed` with the detail `subject`, also in an unsigned request. A `Subject` with neither an identifier nor a `SubjectConfirmation` is refused as `malformed` with the detail `subject`. The result has the `NameID` of a signed request, also when it was the content of an `EncryptedID` that the process decrypted. A signed request refuses an encrypted identifier that no key decrypts, rather than return no subject. An unsigned request has no identity field | The identifier, and the keys |

- For a `LogoutRequest`, the caller matches the session to end by `issuer`, by each field of
  the name ID and, if present, by one of the session indexes. The value of a name ID alone
  is not sufficient: a transient value can be the same for two identity providers, and a
  persistent value is unique only for its issuer.
- A check that fails refuses the message with `condition` and the name of the check. The
  result has no content: a caller cannot use an assertion that failed a check.
- The clock skew is `checks.clock_skew_seconds` in the settings. Default: 60.
- The maximum age of a message is `checks.max_message_age_seconds`, 60 to 86400. Default:
  300. It cannot be turned off.
- Time values must be UTC (`Z`). Other text refuses the message.
- Each check is on. `checks` in the settings can relax three of them for a deployment
  that needs it: `enforce_audience`, `enforce_destination_when_signed`,
  `enforce_authn_statement`. A request cannot relax a check.

Replay detection: the process reports, the gate reserves.

- The process does no replay detection and keeps no state. Each accepted assertion of a
  successful `response.verify` is one entry in `replay`:
  `{"replay_key": "<64 lowercase hex>", "expires_at_ms": <int64>}`.
- `replay_key` is `SHA-256("saml-glovebox-replay-v1" || 0x00 || issuer || 0x00 || assertion_id)`,
  over UTF-8 bytes, as 64 lowercase hexadecimal digits. NUL cannot occur in XML 1.0 text,
  so the two separators are unambiguous. The database key is the digest: the raw issuer
  and assertion ID are never stored.
- `expires_at_ms` is the earliest of `Conditions.NotOnOrAfter` when present and the
  accepted `SubjectConfirmationData.NotOnOrAfter`, plus `checks.clock_skew_seconds`, as
  Unix milliseconds. The subject confirmation check requires `NotOnOrAfter`; if it is
  missing for a checked assertion the process fails closed with `internal_error` and emits
  no entry rather than a weaker one.
- A response whose status is not `Success` has no assertions and therefore `replay: []`.
- `replay_contract` for PostgreSQL is
  `{"authority":"gate","dialect":"postgres","contract_version":1,"schema_version":1,"function_version":1}`.
  `process.info.replay` has `mode: "report"` and the same contract. It is the startup
  interlock of the gate: the gate refuses to start with an unknown dialect or version.
- The gate maps `function_version` through a fixed allowlist to `saml_glovebox.lock_replay_v1`.
  The RPC carries no SQL text, no function name and no executable code.
- The gate calls `saml_glovebox.lock_replay_v1(namespace, entries)` in the same transaction that
  accepts the login, with the `replay` array as `jsonb`. The function validates the array,
  inserts each key with `ON CONFLICT DO NOTHING`, and raises SQLSTATE `P0001` if the number
  inserted is smaller than the array: an assertion was used. The gate refuses the login and
  rolls the transaction back. A partial set is never committed, also when two logins race,
  because the primary key and the transaction decide. If the database is unavailable the
  gate fails closed; it does not fall back to no replay control.
- The function validates the namespace, the array size, each key's exact 64-character
  lowercase form, each integer future time, exactly two fields per entry and duplicate
  keys within the array. Malformed data raises SQLSTATE `22023`; more than 256 entries
  raises `54000`. It is `SECURITY INVOKER`, has a fixed `search_path`, uses no dynamic SQL,
  and `PUBLIC` has no privilege on the schema, the table or the function. The gate grants
  only `USAGE`, the table DML that it needs and `EXECUTE` to the runtime role.
- The root maximum age bounds the message; it is not the replay control for an assertion
  inside a fresh root. A lost response is a cost, not a replay: the gate must not repeat a
  login after it may have committed the keys unless it can prove that no commit happened,
  because the second attempt then fails closed.
- The schema and the function are operator artifacts in `sql/replay/0001_replay.sql`. They
  are immutable and versioned; `saml-glovebox sql migrations` writes the exact canonical bytes,
  `saml-glovebox sql migrations --format json` writes the version, name, SHA-256 and SQL, and
  `saml-glovebox sql schema-version` writes the schema version. The DDL records the schema version in
  `saml_glovebox.schema_version` (`component = 'replay'`), so the gate can compare it with
  `process.info.replay.schema_version` and refuse to start on a mismatch. The gate installs
  the DDL before it starts the process and grants the runtime role `USAGE` on the schema,
  `SELECT` on `saml_glovebox.schema_version`, `SELECT`, `INSERT` and `DELETE` on
  `saml_glovebox.replay`, and `EXECUTE` on the function.
- The process has no PostgreSQL client, no libpq, no child process and no network. The SQL
  is inert embedded data.
- Redis (future): the same `replay` array with a dialect-specific `replay_contract`
  (`script_version`, `script_sha256`) and a Lua script plus CLI later. It is not
  implemented in this version.

### 6.7 Encrypted elements

The elements that can be decrypted are `EncryptedAssertion`, `EncryptedID`,
`NewEncryptedID` and `EncryptedAttribute`, in the SAML namespaces.

| Rule | Stops |
| --- | --- |
| The element has only the XML Encryption and XML Signature element names of an allow-list (`EncryptedData`, `EncryptedKey`, `EncryptionMethod`, `CipherData`, `CipherValue`, `KeyInfo` and the names in it, `ReferenceList`, `DataReference`, `KeyReference`, `RetrievalMethod`, `MGF`, `DigestMethod`, `OAEPparams`, `KeySize`, `CarriedKeyName`) | `xenc:CipherReference` with XPointer: 19 s. Transforms |
| `RetrievalMethod`, `DataReference` and `KeyReference` have a URI that is `#` and an ID of letters, digits, `_`, `-`, `.`, and no children. The ID must be the ID of an `EncryptedKey` (for `DataReference`: of the `EncryptedData`) in the same encrypted element. The process then puts each encrypted key in the `KeyInfo` of the encrypted data and removes the `RetrievalMethod`, so xmlsec follows no reference | References that make xmlsec look in other parts of the document or outside it |
| The `KeyInfo` of the `EncryptedData` has only `EncryptedKey` elements or one `RetrievalMethod` to one. The encrypted element has one `EncryptedData`, encrypted keys, and no other child: a direct `ds:Signature` is not part of the SAML shape. Encrypted data with no encrypted key is not decrypted. The content of the `KeyInfo` of an `EncryptedKey` is not used to select a key | This closes the gap "KeyInfo of encrypted data is not restricted to an encrypted key for our key", and content beside the encrypted data is not read |
| Not more than 8 `EncryptedKey` elements in one encrypted element | 56 encrypted elements with 8 encrypted keys each and 8 keys: 6.3 s |
| Not more than 64 private key operations for one message. Each key that is tried counts one operation for each encrypted key of the element. The count is for each try, not for each element | 56 encrypted elements with 8 encrypted keys each and 8 keys: 6.3 s. One operation takes 2 to 3 ms with Fil-C, so 64 operations take 0.2 s. The earlier limit of 512 gave 1.1 s. The earlier work also had a defect here: the count was repeated in a wrong way and hid the ninth key |
| The algorithms of the data and of the key transport are in the permitted lists | Weak algorithms |
| Not more than 4 levels of encrypted elements in encrypted elements. Not more than 8 encrypted elements in one child of the root | Many decryptions |
| The decrypted data goes to a buffer. The `<` and `=` counts apply to it. Then the parser reads it in the context of the encrypted element, and the process examines the result before it is in the tree. Only data that obeys each rule of this table replaces the encrypted data | Decrypted data that is larger than the limits. A decryption that fails does not change the document |
| The decrypted data must be the one element that the encrypted element is for (`Assertion` in `EncryptedAssertion`, `NameID` in `EncryptedID`, `Attribute` in `EncryptedAttribute`). All structure rules apply again, with the levels and namespaces of the elements around it. An ID in it must not be in the document | A depth limit that starts again in decrypted data (a defect of the earlier work) |
| Only the content of an encrypted element that the process decrypted is read. An element that is beside encrypted data in an encrypted element that stays encrypted is never in the result | Signature wrapping: a plain assertion in a `saml:EncryptedAssertion`, beside data that the process cannot decrypt |
| Each decryption key of the local entity is tried. The key that decrypted the last element is tried first | Key rotation |
| An element that no key decrypts stays encrypted. It is not in the JSON result. `not_decrypted` counts it. Decrypted data that breaks a rule of this table has the same result | It can be for a different recipient |
| The exception: an `EncryptedID` in the subject of a verified assertion that no key decrypts refuses the message with `malformed`/`subject`. The assertion is for the local entity (the audience check), so the cause is a fault of the keys. Each cause has this one answer | A login with no subject, which would continue with a different identity |

Padding oracles: an attacker who sends many changed ciphertexts and sees a difference
between "bad padding" and "bad content" can decrypt data.

- The process gives one answer for each cause of a failed decryption: the element is "not
  decrypted". This is also the answer for decrypted data that is not XML, which is the
  result of changed encrypted data, and for data that is XML but breaks a rule: a namespace
  error, a limit, an ID that is in the document, or an element that is not the one
  expected. If XML data had a different answer, an attacker could learn the plain text
  from the answers of the parser (Jager and Somorovsky, "How to Break XML Encryption",
  2011). The log has no more detail.
- Not closed: time. Data that is XML takes more time to examine than data that is not.
  The time limit of a request and the small size of the data make this difference hard to
  measure from outside.
- OpenSSL 3.2 and later do implicit rejection for RSA PKCS #1 v1.5: a bad padding gives
  random key bytes and not an error.
- `decryption.signed_only` in the settings, default false: if true, the process
  decrypts only elements that a verified signature covers. A verified signature of the
  query string of a redirect covers the whole XML of the message. A signature of an element
  covers the elements in it, also after its decryption. Then an attacker cannot send a
  changed ciphertext. It is off by default because many identity providers sign the
  assertion in the encrypted data and not the response.
- An `AuthnRequest` with no verified signature (of the root, or of the query string of the
  redirect binding) does not decrypt: an encrypted element in it is refused with
  `signature` and the detail `not_signed` before the process tries a key. The element can
  be an `EncryptedID` in a `Subject` or in an extension. This is a local rule: the
  profiles permit an unsigned request and do not forbid encrypted content, but the result
  of an unsigned request has no field that needs decrypted content. Thus an unauthenticated
  caller cannot make the process use its private keys. An unsigned request with a plaintext
  `Subject` is still accepted, and its result has no identity field. A signed request
  whose `EncryptedID` no key decrypts is refused with `malformed` and the detail `subject`:
  the requester's identity constraint would otherwise disappear from the result.
- AES-GCM has authentication and no padding oracle. The permitted lists are fixed in this
  version (section 10.3): a setting that removes AES-CBC and RSA PKCS #1 v1.5 is not in it.
- An `xmlenc11#rsa-oaep` key transport has one digest and one MGF, both SHA-256 or a longer
  SHA-2 hash, and the two have the same hash. Other children are refused. It is an eIDAS
  transport: the content is AES-GCM with 128 or 256 bits, and the local RSA key has 3072
  bits at least.
- An ECDH-ES key agreement has one ConcatKDF with a SHA-2 digest of 256 bits or longer, one
  originator EC public key on NIST P-256, P-384 or P-521, and one recipient key
  information. A `KA-Nonce` is refused: this version does not add it to the derived key.
  This is a **reduced profile** for an eIDAS Connector/SP only: the supported key transport
  is RSA-OAEP with RSA 3072. A peer that uses ECDH-ES with a nonce is refused. The content
  is AES-GCM with 128 or 256 bits, and the AES key wrap matches the size of the content key.
- For a local eIDAS entity, an EC key is P-384 or P-521. P-256 is accepted only for
  incoming peer certificates and messages (`eidas-KEY-04`).

### 6.8 Redirect binding signature

For `binding: "redirect"` with a `Signature` parameter:

- The signed bytes are `SAMLRequest=value` or `SAMLResponse=value`, then `&RelayState=value`
  if present, then `&SigAlg=value`, with the values as they are in the query string.
- `SigAlg` must be in the permitted signature algorithms.
- The signature is verified with OpenSSL and each certificate of the issuer. The count of
  certificates is bounded by section 9.6.
- A query string with a parameter of the binding two times is refused. A parameter that is
  not of the binding is ignored, and the signature is not for it.
- An ECDSA signature value is the two numbers r and s, as in XML Signature.
- `RelayState` must be UTF-8 text after decoding, because the result is JSON.
- `SAMLEncoding`, if present, must be the DEFLATE encoding.
- A verified query signature counts as a root signature for the policy.
- `RelayState` is in the result, decoded.
- A message of this binding must have no `ds:Signature` in the XML (SAML bindings, 3.4.4.1).
  If it has one, it is verified as usual.

### 6.9 Result

Each method for an incoming message has its own result type (`VerifiedResponse`,
`DecodedAuthnRequest`, `VerifiedLogoutRequest`, `VerifiedLogoutResponse`). The result has, as JSON data (section 7): the ID,
the issuer, the destination, the status, the assertions, the fields of the request types,
`relay_state`, `signatures` (which elements have a verified signature, and the SHA-256
fingerprint of the certificate), `removed`, `not_decrypted`, `metadata` (the path and the
age of the metadata file that was used), and, for `VerifiedResponse`, `replay` (one entry
for each accepted assertion) and `replay_contract` (the gate contract of section 6.6).

The result has no XML text, and no data from an element that was removed because its
signature is not valid. A signature that is not valid never gives data.

The result shows what is signed, and only what is signed:

- `VerifiedResponse` has `signed_response` (the fields of the root, only if the root has a
  verified signature) and `assertions` (each one is covered by a verified signature:
  `covered_by`, and has its `issuer`). A root with no signature has no fields in the
  result; its signed assertions are in `assertions`. A message with a root that has no
  verified signature and no assertion that has one is refused.
- `DecodedAuthnRequest` has exactly one shape: `signed_request` if the root or the query
  string has a verified signature, and `unsigned_request` otherwise. A request with no
  signature is the usual case. `UnsignedAuthnRequest` has only the facts that a caller can
  safely use: the ID, the relay state, `ForceAuthn`, `IsPassive`, the requested
  authentication context, the issuer (bound to `response_endpoint`), and a name ID format
  that the metadata of the requester permits. It has no identity field. A field about an
  identity, such as the subject name ID, is only in `signed_request`.
- `VerifiedLogoutRequest` and `VerifiedLogoutResponse` have all their data: a logout
  message always needs a signature.

There is no parameter that permits a missing signature. The method name is the contract:
`decode` accepts a request with no signature, and `verify` requires one. For a response,
the process never returns data of a root that has no signature alongside signed data; the
caller cannot mistake the unsigned root fields for verified data because they are not in
the result.

`signatures` is a record of each verified signature for the log and for key rotation. It
is not the signal to decide on: a message can have signatures on elements that are not the
root (for example in `extensions`). The signals are `signed_response` and `covered_by` in
`VerifiedResponse`, and `signed_request` in `DecodedAuthnRequest`.

| Result | Signed shape | Unsigned shape |
| --- | --- | --- |
| `VerifiedResponse` | `signed_response` (the fields of the root with its `issuer`, if the root has a verified signature), `assertions` (each one is covered by a verified signature) | None. A signed assertion in a response whose root has no signature is in `assertions`; the fields of the unsigned root are not in the result |
| `DecodedAuthnRequest` | `signed_request`: the request has a verified signature in the XML or of the query string; it has every field, including the subject name ID (the `NameID`, or the `NameID` of an `EncryptedID` that the process decrypted). A subject with a `BaseID` is refused because the JSON has no shape for it | `unsigned_request`: the usual case; the facts only, with no identity field |
| `VerifiedLogoutRequest`, `VerifiedLogoutResponse` | All: a logout message always needs a signature | Not in the type |

`VerifiedResponse` has no issuer at the top. The process selects the metadata file with
the issuer of the root, or of the first assertion if the root has none (section 6.5), and
verifies each signature with the certificates of that entity. The issuer is given only
with the element that has it: in `signed_response` or in each assertion, from a verified
signature. Each assertion in `assertions` has the same issuer as the message, so a caller
takes the issuer from its assertion.

`DecodedAuthnRequest` has `signed_request` or `unsigned_request`, and
`response_endpoint`, at the top. The `issuer` of the request is the entity of the metadata
file that the process used. `response_endpoint` is from that metadata, so a response goes
only to that entity, also for a request with no signature. A deployment that needs signed
requests sets `WantAuthnRequestsSigned` in the descriptor: the process then refuses a
request with no signature, and the request is always in `signed_request`.

The `SPNameQualifier` of `NameIDPolicy` must be the requester (SAML core 3.4.1.1), also in a
signed request: a signature shows who sent the request, and not that it can ask for a name
ID of a different entity. A different value refuses the request with `condition` and the
check `name_id_policy`. This version has no affiliations.

A `Response` whose root has no signature can be made by an attacker around a signed
assertion of a different response. The checks examine the destination and `InResponseTo`
of such a root. The root fields are not in the result; the signed assertion is the content.

An assertion with no signature that the policy removes is not in the result. The process
did no checks on it (section 6.6) and decrypted nothing in it. `removed` has its name, ID
and the reason `not_signed`. An assertion in its advice with a signature of its own is not
given, because the process did not verify that signature.

## 7. The JSON shape of SAML data

[openrpc.json](openrpc.json) has the schemas. The rules:

- One shape for input and output: an assertion that `response.verify` gives can be given to
  `response.create` with small changes. A proxy uses this.
- Names are `snake_case`. Time values are text in UTC, `YYYY-MM-DDThh:mm:ssZ`. On input
  the caller gives lifetimes in seconds, not times: the process has the clock.
- A value that the message does not have is absent. It is not `null`.
- White space at the start and the end of an identifier (issuer, name ID value, audience,
  URI attributes) is removed, as XML Schema tells for these types. The text of an attribute
  value is not changed.

| SAML | JSON |
| --- | --- |
| `Issuer` | Text (the entity ID) |
| `NameID` | `{value, format, name_qualifier, sp_name_qualifier, sp_provided_id}` |
| `Subject` | `{name_id, confirmation: {method, recipient, not_on_or_after, in_response_to, address}}`. `confirmation` is only the bearer confirmation that passed the checks (section 6.6). An assertion that no check examined (in the advice, or with no signature) has none |
| `Conditions` | `{not_before, not_on_or_after, audiences: [[...]], one_time_use, proxy_restriction: {count, audiences}}`. Each restriction is one list |
| `AuthnStatement` | `{authn_instant, session_index, session_not_on_or_after, context: {class_ref, decl_ref, authenticating_authorities}, subject_locality}` |
| `Attribute` | `{name, name_format, friendly_name, values: [...]}` |
| Attribute value with text only | Text |
| Attribute value with `xsi:nil="true"` | `null` |
| Attribute value with `xsi:type` other than `xs:string` | `{type: {namespace, name}, text}`. The prefix of the type is resolved to its namespace, if a verified signature covers the declaration of the prefix (section 6.3.1). If not: text |
| Attribute value with one `NameID` child (eduPersonTargetedID) | `{name_id: {...}}` |
| Attribute value with other element content | `{element: Element}` |
| `Advice` | `{assertion_id_refs, assertion_uri_refs, assertions: [Assertion], elements: [Element]}` |
| `Status` | `{code, sub_codes: [...], message, detail: [Element]}` |
| `Extensions` | `[Element]` |
| `RequestedAuthnContext` | `{comparison, class_refs, decl_refs}` |
| `NameIDPolicy` | `{format, sp_name_qualifier, allow_create}` |
| `Scoping` | `{proxy_count, idp_list: [{provider_id, name, loc}], requester_ids}` |

`Element` is the general shape for XML that is not SAML core:
`{namespace, name, attributes: [{namespace, name, value}], children: [text or Element]}`.
It has no prefixes: each name has its namespace. The limits of section 6.3 bound its size.
On input, the process makes the prefixes, and it refuses a name that is not an XML name and
an element in the XML Signature or XML Encryption namespace.

An `AuthnContext` has a `class_ref` or a `decl_ref`, or neither on input (the default
class), and not the two: SAML gives the authentication context one choice. A message
with both is refused as `malformed` with the detail `authn_context`; a `response.create`
parameter with both is refused as `invalid_params` with the detail `authn_context`.

Deliberately not representable:

- Comments, processing instructions, the document type, entity references, CDATA markers
  (the text of a CDATA section is plain text).
- Namespace prefixes, except that the `xsi:type` of an attribute value is resolved to
  `{namespace, name}`. A QName in other text is not resolved (section 6.3.1).
- `ds:Signature` and XML Encryption elements, and the encrypted SAML wrappers
  (`EncryptedAssertion`, `EncryptedID`, `EncryptedAttribute`, `NewEncryptedID`). The
  process omits such an element and its content from an `Element` result. The result tells
  which elements were signed. The caller cannot give a signature: the process makes it.
- The order between SAML core children of different kinds. The order in a list is kept.
- Attributes of SAML core elements that the JSON has no field for. An attribute that the
  process does not read, including an attribute of an unknown namespace, is refused as
  `malformed`; it is not dropped. A request cannot set one.
- `SubjectConfirmation` methods other than bearer. The result has only the bearer
  confirmation that passed the checks; the other confirmations were not examined and are
  not in the JSON.
- An `AuthzDecisionStatement` in an assertion is refused as `unsupported`: the JSON has no
  shape for it, and omitting it would change the meaning of the assertion. A direct child
  of an assertion that is not a modelled SAML element is refused as `malformed`. An
  element that can change the meaning of an assertion is never silently omitted. An
  assertion in an `Advice` that has such an element makes the whole advice absent; it does
  not refuse the outer assertion.
- The same fail-closed rule applies inside every SAML core container that the process
  reads: an element that the schema does not allow or the process does not read is refused
  as `malformed`, unless the schema of that container defines arbitrary content. An
  `AuthnRequest` with `Conditions` is refused as `unsupported`, and so is an
  `AuthnContextDecl`; the JSON has no shape for them.
- `Advice` is advisory: SAML core 2.6.1 permits an application to ignore it without
  affecting the semantics or validity of the assertion. If any part of an `Advice` has no
  shape in the JSON -- an assertion with an `AuthzDecisionStatement` or another refusal, an
  encrypted assertion that stays encrypted, or an element that no `Element` result can
  hold -- the whole `advice` member is absent from the assertion. The assertion is not
  refused for a gap in its advice. A limit or an internal fault in the advice is not a
  representation gap and still refuses the message.
- A `BaseID` is an abstract extension type with no shape in the JSON. A `BaseID` as the
  identifier of a `Subject` or a `LogoutRequest` is refused as `malformed`: the JSON has
  no field that tells the caller the identifier is of another type. A `BaseID` in other
  content is not an identifier and follows the rules of that content.

## 8. Outgoing messages

### 8.1 Common rules

- The process builds the XML tree with the libxml2 tree functions. It does not join text.
  Thus a value of the caller cannot become markup.
- The process makes each ID (`_` and 40 hexadecimal digits from the OpenSSL random
  generator) and each time value. The caller gives lifetimes in seconds, or uses the
  defaults of the settings.
- The issuer is the local entity. The key that signs is in section 10.1.
- The request names the peer by its entity ID. The process reads the metadata of the peer
  and takes the destination from it: the single sign-on service, an assertion consumer
  service, or the single logout service. The caller cannot send a message to a URL that
  the metadata does not have.
- The signature is enveloped, with exclusive canonicalization, one reference to the ID of
  the signed element, and the certificate in `KeyInfo`. The signature element is at the
  place that the SAML schema gives (after `Issuer`). The exclusive canonicalization of the
  reference has the `PrefixList` `xs`: the prefix of the type of a typed attribute value,
  which only the value uses.
- The algorithms of a signature that the process makes are fixed: RSA or ECDSA with
  SHA-256, by the type of the key, and the SHA-256 digest. An RSA key uses the PKCS #1
  v1.5 padding by default; `signature.rsa_padding=pss` selects RSASSA-PSS with MGF1 and a
  salt length that is the length of the digest, as the eIDAS cryptographic profile
  requires. PSS needs an RSA key of 3072 bits at least, at start. An elliptic curve key
  always makes an ECDSA signature. A request cannot select an algorithm.
- For a POST message, after the signature the process serializes the XML, parses it
  again, and verifies the XML signatures with its own rules of section 6.4. It also checks
  the structural rules that the message of the method must have, including the one choice
  of each `AuthnContext`. A POST message that the process would refuse is not given to the
  caller.
- For a redirect message, the signature is over the query string. The process signs it but
  does not re-verify the produced query at runtime. The tests verify it with an independent
  `xmlsec1`/`openssl` and a second saml-glovebox process.
- HTTP-POST: the result has `encoded`, the base64 text for the form field, and the name of
  the field. The caller writes the HTML form. HTTP-Redirect: the process deflates, encodes,
  adds `RelayState` and, for a signed message, `SigAlg` and `Signature`. The result has
  `query`, the query string to add to the destination URL. The XML of a redirect message
  has no signature.
- `relay_state` can have 80 bytes (SAML bindings).

### 8.2 `response.create`

- Input: the service provider, the destination, `in_response_to`, the status, and zero or
  more assertions in the shape of section 7.
- A response with the status `Success` has one assertion or more. A response with a
  different status has none. A different combination is refused with `invalid_params`.
  The assertions of a success response have at least one `AuthnStatement` together;
  otherwise the response is refused with `invalid_params` and the detail
  `authn_statement`. A caller that supplies `audiences` can omit the local entity; the
  default audience is the service provider, and the strict profiles (`saml2int`, `eidas`)
  enforce the service provider audience.
- An assertion authentication context has at most one of `class_ref` and `decl_ref`;
  both is refused with `invalid_params` and the detail `authn_context`.
- `destination` must be the location of an assertion consumer service in the metadata of
  the service provider. This stops a response that goes to a URL that the service provider
  did not register: the URL of an `AuthnRequest` can come from a request with no signature.
- For each assertion the process sets the issuer to the local entity, and makes the ID,
  the issue time and the times from the lifetimes. The JSON-RPC layer sets the defaults of
  the parameters that `openrpc.json` gives: the status, the lifetimes, the audience and the
  class of the authentication context. The defaults that need the metadata, the time or a
  new random value (the recipient, the destination, the authentication time and the
  session index) are set by the method.
- `response.signing` in the settings: `assertions` or `both` (default). A response is
  never sent with no signature: with `response.signing=assertions`, a response with no
  assertion is signed at the root. `response.signing=response` alone is not permitted: the
  Web SSO profile requires each assertion in an HTTP-POST response to be signed, and saml-glovebox
  never emits that shape.
- `response.encryption` in the settings: `never`, `required`, or `if_supported`
  (default: encrypt if the metadata of the service provider has an encryption certificate).
  The key is a new random key for each assertion.
- `encrypted` in the result is true only if the response has an assertion that the process
  encrypted. A response with no assertion has `encrypted` false, also with encryption
  enabled.
- Default encryption: AES-256-GCM for the data, RSA-OAEP with MGF1 and SHA-1 for the key
  (the form that most service providers can read). `response.encryption_algorithm` in the
  settings selects AES with 128 or 256 bits, GCM or CBC. `response.key_transport` selects
  the key transport: `rsa-oaep-mgf1p` (the default) or `rsa-oaep-sha256`, the eIDAS form
  `xmlenc11#rsa-oaep` with SHA-256 and MGF1-SHA256, or `ecdh-es`, the eIDAS key agreement.
  The RSA-OAEP form needs an RSA encryption certificate of 3072 bits at least. The ECDH-ES
  form needs an elliptic curve certificate of 256 bits at least and AES-GCM content
  encryption; the process refuses another combination at start. With a certificate that
  the selected transport cannot use, the process refuses the response instead of sending
  the assertion unencrypted. An RSA-OAEP encryption certificate has an RSA key of 2048
  bits at least, and 3072 bits for the eIDAS `rsa-oaep-sha256` form.
- Order: sign the assertion, then encrypt it, then sign the response.
- Encrypted name IDs and encrypted attributes are not in this version.

### 8.3 `authn_request.create`, `logout_request.create`, `logout_response.create`

- `authn_request.create`: the assertion consumer service of the request is the default one
  of the descriptor, or the one that `options.assertion_consumer_service_index` selects.
  The request is signed if the descriptor has `AuthnRequestsSigned="true"` or if the metadata of
  the identity provider has `WantAuthnRequestsSigned`.
- The logout methods always sign. A logout request has a `NotOnOrAfter` of 5 minutes. An
  encrypted name ID in a logout request is not in this version.
- A logout request of a session participant (a local SP) has at least one `SessionIndex`;
  a session authority (a local IdP) may omit it to terminate all sessions. The same
  conditional rule is on verify: a local IdP requires one from an SP, and a local SP
  accepts an IdP request without one. The profile is selected per peer, default
  `web_sso`.
- `binding`: default `redirect` if the metadata of the peer has an endpoint for it, `post`
  if not.

### 8.4 The metadata of the local entity

The process makes the metadata of the local entity from its descriptor (section 13.1).
The method `metadata.self` gives it as a signed `md:EntityDescriptor` (section 13.1.6).
The caller serves those bytes. The operator writes no XML.

## 9. Metadata of peers

### 9.1 The metadata directory

The process reads the metadata of a peer from one directory. It only reads: it makes no
network request, and it writes, changes and deletes no file in the directory. The caller
fills the directory.

- All processes of a user share one directory, also processes of different pools. The
  metadata of a peer does not depend on the local entity, so one file serves each pool.
- `metadata.dir` in the settings names the directory. It must exist, be a directory, and
  not be writable by group or other users; the process refuses with status 2 otherwise.
  The caller must be able to write it.
- With no `metadata.dir`, the directory is `saml-glovebox-UID/metadata` in the directory of
  the `TMPDIR` environment variable, or in `/tmp`. UID is the number of the user of the
  process. The name does not change, so each process of that user gets the same directory
  and the caller fills it one time.
- If the default directory does not exist, the process makes it at start, with mode 0700.
  This is the one thing that the process creates. Two processes that start at the same
  time are not a problem: the directory that exists is used.
- The default name is known to each user of the machine. Thus at start the process refuses
  the default directory, with status 2, if it or `saml-glovebox-UID` is a symbolic link, is
  not a directory, has a different owner than the user of the process, or can be written by
  other users. A different user cannot prepare the directory with files of its own.
- `process.info` gives the absolute path of the directory.
- The directory starts empty. The caller adds a file when the process asks for it
  (section 9.3). The caller can also add files before the first login.

### 9.2 Files

- One file is one `md:EntityDescriptor` for one entity: the bytes that the caller got from
  its source, with no change. The caller does not parse them.
- The name of a file is the SHA-1 of the entity ID as 40 lowercase hexadecimal digits, and
  `.xml`. This is the identifier of the Metadata Query Protocol without `{sha1}`. The
  entity ID of a message never becomes a part of a path. The process reads no file with a
  different name.
- A file can have 1 MiB.
- A file can be a symbolic link that resolves inside the metadata directory: each file of a
  Kubernetes ConfigMap or Secret volume is one. A link that resolves outside the directory
  is not used. The process opens the file one time, and the file type, the modification
  time and the bytes come from that open file.
- The caller must write a file under a temporary name in the same directory (a name that
  does not end in `.xml`) and rename it. Then a process never reads a part of a file.
- The process reads the file again for each request (a small file takes less than 1 ms to
  parse). It keeps no copy between requests, so a new file is used by the next request of
  each process, and no process must start again.
- The process does not read a metadata aggregate (`EntitiesDescriptor`): an aggregate of a
  federation is tens of megabytes, which is against each limit here. The source of the
  caller must give one document for one entity, as an MDQ service
  does.

### 9.3 Missing and old files: the caller reconciles

When a method needs the metadata of a peer and the directory has no usable file, the
answer is the error `metadata` (-32004) with:

| Field of `error.data` | Content |
| --- | --- |
| `cause` | `missing`, `stale` or `expired` (section 9.7 has all causes) |
| `entity` | The entity ID of the peer |
| `path` | The absolute path where the file of that entity must be |

The caller then:

1. Gets the `EntityDescriptor` of `entity` from its source, as bytes.
2. Writes the bytes to a temporary name in the directory of `path` and renames it to `path`.
3. Sends the same request again, one time.

If the source of the caller has no such entity, the caller refuses the login. The caller
decides how many requests it sends to its source: an attacker can send messages with
invented issuers, and each one makes one `missing` answer. The caller must keep "no such
entity" answers for some minutes and must have a limit for parallel requests to the source.
The process cannot be made to use the network, and no process waits while the caller gets
a file.

The path is a function of the entity ID and the directory only (section 9.2), so the
caller can also compute it, and can fill the directory before a login.

### 9.4 Validity

A metadata file is used only if all of these are true:

- All XML rules of section 6.3 pass. The same parser options apply. The file is hostile in
  its form: the caller did not examine it.
- The root is `md:EntityDescriptor`. The white space at the two ends of its `entityID`
  attribute is not part of the ID; the rest of the value is equal to the entity ID that was
  asked for, byte for byte. Thus a source that gives the document of a different entity
  cannot put it in the place of this one. A JSON descriptor refuses this white space
  (section 13.1.2), so only an XML source can give it.
- The age of the file (from its modification time) is not more than
  `metadata.max_age_seconds`, default 3600. An older file gives the cause `stale`. The
  value 0 is no limit, for a directory that the operator fills by hand.
- `validUntil`, if present, is in the future. If not, the cause is `expired`. A value that
  is not a UTC time makes the document invalid. `metadata.require_valid_until: true`
  refuses a document without it.
- The trust decision is explicit:
  - `metadata.trust: signed`: the signature of the root is valid with one of the
    `metadata.trust_certificate` certificates, with the rules of section 6.4 (one reference
    to the root, the permitted transforms and algorithms).
  - `metadata.trust: source`: the caller's source is trusted; a signature of a metadata
    file is not examined. This mode refuses a `metadata.trust_certificate`.
  - If `metadata.trust` is not set, certificates mean `signed`. With no setting and no
    certificate the process refuses to start: there is no implicit trust decision.

`cacheDuration` is not used.

### 9.5 Who vouches for the metadata

The trust decision is explicit. There is no default that silently trusts an unsigned
source.

- `metadata.trust: signed` (the default when `metadata.trust_certificate` is set): a file
  that the source did not sign is refused, and write access to the directory is not
  sufficient to add a peer. The root signature covers the whole document: an `xsi:type` of
  an attribute value is typed only if the effective `PrefixList` of the root reference has
  the namespace prefix of the type (section 6.3.1). Otherwise the value is text and the
  file is still accepted.
- `metadata.trust: source` (necessary when the source does not sign): the certificates
  of a peer are trusted because the caller wrote the file, and the caller is trusted. The caller is responsible for the source: an HTTPS connection that it
  verifies, or a service in the same cluster. The process defends against metadata that is
  wrong in form (the XML rules, the entity ID check), and not against metadata that a false
  source gives. No signature coverage check applies to an `xsi:type` in this mode. Thus the
  metadata source is in the trusted computing base in this mode.
- `saml-glovebox publish` (section 13.5) makes a directory of descriptors that it verified and
  signed. With it, `metadata.trust: signed` and the publisher certificate replace
  `source` mode.

A process with neither setting is refused at start, and `metadata.trust: source` with a
trust certificate is refused as contradictory. `process.info` gives the effective
`metadata_trust` and `metadata_trust_certificates`, and the start log line has the same two
fields. An operator therefore sees whether the signature check is active.

The directory must be writable only by the caller. A process that can write a file there
can add an identity provider; in `source` mode that is enough, in `signed` mode it is not.

### 9.6 What the process reads from a file

Only what the process itself uses, from the role descriptor of the role that the local
entity does not have (`IDPSSODescriptor` for a local `sp`, `SPSSODescriptor` for a local
`idp`):

| Data | Use |
| --- | --- |
| `entityID`, `validUntil` | Lookup and validity |
| Signing certificates: `KeyDescriptor` with the use `signing` or with no use | Verification of messages |
| Encryption certificates: the use `encryption` or no use | Encryption of assertions |
| `SingleSignOnService`, `AssertionConsumerService`, `SingleLogoutService` | The destination of outgoing messages. The check of the assertion consumer URL of a request |
| `WantAuthnRequestsSigned`, `AuthnRequestsSigned`, `WantAssertionsSigned` | Signature decisions |

- All other content is ignored by the verification and by the create methods: other role
  descriptors, UI information, the organization, contacts, entity attributes, scopes and
  other extensions. A caller that needs it (for a consent page, or for attribute release)
  gets it with `metadata.describe` (section 9.8).
- The process uses the first 8 different certificates for each use. More are ignored, and
  the log says so. (Many certificates multiply the cost of each
  signature that does not verify.)
- Only `X509Certificate` is read. `KeyValue`, `KeyName` and `RetrievalMethod` are not.
- A certificate that OpenSSL cannot read makes the metadata invalid.

### 9.7 Errors

`metadata` errors have a `cause`:

| Cause | Meaning | What the caller does |
| --- | --- | --- |
| `missing` | The directory has no file for the entity | Write the file to `path`, send the request again |
| `stale` | The file is older than `metadata.max_age_seconds` | The same |
| `expired` | `validUntil` is in the past | The same |
| `invalid` | The file is not the metadata of the entity, breaks an XML rule or a limit, or cannot be read (a permission error, an I/O error or a link outside the directory) | Refuse. Tell the operator: the source gives a bad document |
| `signature` | `metadata.trust: signed` (or certificates with no setting, which mean signed) and the signature is not valid | The same |
| `no_role` | The file has no role descriptor for the role of the method. A message can cause it, because the message names the entity and the method selects the role | Refuse. Do not remove the file and do not get a new one |
| `no_certificate` | The message has a signature, and the metadata has no signing certificate for the role. A message with no signature does not need a certificate: a service provider that does not sign its requests has none | Refuse |
| `no_endpoint` | The metadata has no endpoint that the method needs | Refuse |
| `no_issuer` | The message names no entity. The error has no `path` | Refuse |

`path` is present for each cause that has an entity.

### 9.8 `metadata.describe`

The method gives the facts of a metadata file that the verification does not return, so that
the caller does not parse the XML of the metadata. It reads the file with the rules of
sections 9.2 to 9.5 and gives the same errors. A file that does not have the role gives
`no_role`.

- Parameters: `entity`, the entity ID of the peer. `role`, the role descriptor to read
  (`sp` or `idp`). The default is the role that the local entity does not have.
  `extension_names`, a list of element names (`{namespace, name}`), 64 at most.
- The result is a projection of the descriptor (section 13.1): the content of the file for
  one role, with the names and the forms of `descriptor.schema.json`. It has `role` and
  `entity_id`, the flags of the role, the endpoint lists (`assertion_consumer_services`,
  `single_sign_on_services`, `single_logout_services`), `name_id_formats`, `ui_info`,
  `attribute_consuming_services`, `discovery_responses`, `eidas`, `attributes`, `scopes`,
  `disco_hints`, `organization`, `contacts`, `registration`, `entity_attributes` and
  `algorithm_support`. It does not have `keys` and `conforms_to`. It also has `metadata`,
  the facts of the file (`MetadataUse`), which the descriptor does not have.
- An endpoint list has the endpoints with the bindings of the descriptor, in document
  order. An endpoint with another binding is not in it, and an assertion consumer service
  is in it only with the binding HTTP-POST and an `index`. `default_index` of an indexed
  list is the index of the item that the rule of SAML Metadata 2.2.3 selects: the first item
  with `isDefault` true, else the first one with no `isDefault`, else the first one. The
  process uses the same function to select the default assertion consumer service.
- `eidas` has the eIDAS facts that the process reads for the rules of the eIDAS profile:
  `eidas:NodeCountry` of the role descriptor, and for `sp` `eidas:SPType`.
- `entity_extensions` and `role_extensions` have the elements of `md:Extensions` of the
  entity descriptor and of the role descriptor that the descriptor has no type for, in the
  form of the extension element of the descriptor (section 13.1.4). An element of a
  namespace that the descriptor has a type for (for example `mdui`, `mdattr`, `shibmd`) is
  never in them: it is a typed member of the result. An element is in the result only if
  its name is in `extension_names`, and the same rule applies at each level: a child that
  is not in the list is not in the result, with all its content. An element whose child
  elements are not in the result has the content `empty`. Text directly in
  `md:Extensions` is not in them.
- The interface has no XPath. An expression of the caller would run on metadata that a
  third party wrote, and its time is difficult to limit.
- Extensions at a different place (on an endpoint, a key descriptor or a contact) are not
  in the result.
- The result has the limit of a response (section 11).
- The method refuses no file that the other methods accept, so that a login does not stop
  at the description of a peer whose messages the process verifies. The rules for each
  value:
  - A text has no white space at its start and its end. A text is the text that is
    directly in its element: the text of a child element is not in it. The text of an
    extension element is the text that the XML has.
  - A `saml:AttributeValue` with `xsi:type` is typed only if the namespace prefix of the
    type is covered as section 6.3.1 states: with `metadata.trust: signed`, the effective
    `PrefixList` of the verified root signature has the prefix (`#default` for a type with
    no prefix); with `metadata.trust: source`, there is no coverage check. If not, the
    value is text.
  - A value that does not have its form in `descriptor.schema.json` is not in the result:
    for example a text with no `xml:lang` in a list that needs one (`lang` is never `""`),
    an e-mail address with no `mailto:`, an `index` that is not a number of 0 to 65535, an
    `isDefault` or an `isRequired` that is not a boolean, an algorithm that the process
    does not permit, or an extension element with text and child elements together.
  - An object that then does not have a necessary member is not in the result: for
    example an `md:Organization` with no `md:OrganizationURL` that has its form, or an
    `md:AttributeConsumingService` with no `md:RequestedAttribute` that has its form.
  - A list with no item is not in the result. An item after the maximum of a list is not
    in it, and an item that is equal to an earlier item of a list of unique items is not
    in it.
  - The rules with a code of the descriptor (section 13.1) are not applied: two items of a
    list can have the same index or the same language.
- With two `md:Organization` elements, two `mdui:UIInfo` elements, or two `md:Extensions`
  in one parent, the result has the first one. The schema permits one.

## 10. Keys and algorithms

### 10.1 Keys

- The certificates of the local entity are those of the descriptor. The private keys are
  files (PEM) that the `--key` options name. The process has no certificate files.
- At start the process pairs each private key with the certificates of the descriptor that
  have the same public key. It checks that the key size is sufficient (RSA 2048 bits or
  more, EC P-256 or more). Section 13.2 has the rules for a key or a certificate that has
  no pair.
- Keys are files that are named at start. A request cannot give a private key or a path.
  Reason: a path in a request would let a caller with a defect read any file, and a key in
  a request would put key bytes in the request line, in buffers and maybe in logs.
- Each command that reads a private key (`jsonrpc serve`, `check` and `self-test`,
  `sign-metadata`, `publish`) has the same rules for the key file. It is a regular file of
  64 KiB at most, with one PEM private key with no password. A symbolic link to such a file
  is permitted: each file of a Kubernetes secret is a symbolic link.
- If the group or other users have a permission for the key file, the log has the warning
  `key_permissions`, and the command continues. It is not an error, because a Kubernetes
  secret has the mode 0644 by default, and a process that is not root reads a secret with
  the permission of its group (`fsGroup`).
- A request cannot give a certificate. The certificates of a peer come from its metadata.
- The key that signs is the key of the first signing certificate of the descriptor, in
  document order, that has a private key.
- Key rotation for signatures: add the new certificate to the descriptor as the second
  signing certificate and give its key. Publish. Wait until the peers have the new
  metadata. Move the new certificate to the first place. Wait. Remove the old certificate
  and its key.
- Each key that has an encryption certificate in the descriptor is tried for decryption,
  and each retired key (section 13.2).
- The process has no limit for the number of keys. The limits are for what a message or
  the metadata of a peer controls.

### 10.2 What is never in a result or a log

- Private keys, and bytes of them.
- Decrypted session keys.
- The paths of key files in a result. An error at start and the warning `key_permissions`
  have the path, on stderr. The log line `start` does not have it.
- The content of a message in a log.

`process.info` gives the names of the keys and their certificates.

### 10.3 Permitted algorithms

The lists for incoming messages. They keep SHA-1, Triple DES and RSA PKCS #1 v1.5, because
pysaml2 makes them and identity providers use them. The lists are constants of the code in
this version (`src/algorithms.cpp`): no setting changes them. A setting that makes a list
shorter is a possible addition, when a deployment needs to refuse SHA-1.

| Type | Permitted |
| --- | --- |
| Signature | RSA with PKCS #1 v1.5, RSA-PSS with SHA-256, SHA-384 or SHA-512, and ECDSA, with SHA-1, SHA-224, SHA-256, SHA-384, SHA-512. HMAC is never permitted. An RSA-PSS key has 3072 bits at least |
| Digest | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 |
| Data encryption | AES-CBC and AES-GCM with 128, 192, 256 bits. Triple DES CBC |
| Key transport | RSA-OAEP (two identifiers), RSA PKCS #1 v1.5. The `xmlenc11#rsa-oaep` form must have one `ds:DigestMethod` and one `xenc11:MGF`, both SHA-256 or a longer SHA-2 hash, with the same hash |
| Key agreement | ECDH-ES with ConcatKDF (SHA-256 or a longer SHA-2 hash) and KW-AES-128 or KW-AES-256. Inbound peer curves: NIST P-256, P-384, P-521. Local eIDAS EC keys: P-384 or P-521 only. No `KA-Nonce` (reduced profile for a Connector/SP) |
| Canonicalization | Exclusive, with or without comments. Fixed |
| Transforms | Enveloped signature, exclusive canonicalization. Fixed |

For messages that the process makes: RSA or ECDSA with SHA-256 and the SHA-256 digest,
with the RSA padding of `signature.rsa_padding`; AES-GCM or AES-CBC with 128 or 256 bits
(`response.encryption_algorithm`); the key transport of `response.key_transport`: RSA-OAEP
or ECDH-ES. The eIDAS transports use AES-GCM.

An algorithm that is not permitted in a signature makes the signature not valid for the
rules of 6.4.3. An encrypted element with an algorithm that is not permitted stays
encrypted.

### 10.4 The private keys in the memory

- A key file is read one time and parsed one time. The text of the file is set to 0 in the
  memory after that, also after an error. The process keeps one parsed key for each key
  file, and xmlsec and OpenSSL use that key: a signature or a decryption makes no copy of
  the file and parses no key.
- Before a command reads a private key, it makes the memory of the process private
  (`PR_SET_DUMPABLE` is 0). The kernel then writes no core dump, and a different process of
  the same user cannot read the memory (`ptrace`, `/proc/PID/mem`). A command that cannot
  do this stops with status 2. The process does not use `RLIMIT_CORE`: it does not stop a
  core dump that goes to a program, and it does not stop a read of the memory.
- A process with the capability `CAP_SYS_PTRACE`, and the kernel, can read the memory. The
  memory can go to the swap: the deployment must encrypt the swap or have none.
- Fil-C makes the process safe against memory errors. It does not clear memory, and it does
  not hide it from the system.
- A decrypted element is not a key. It is in the result, so the process does not clear
  each copy of it.

## 11. Limits

"Fixed" is a constant of the code. The other limits have the name of their setting (section 13.3) and the range that the process checks. No request can change a limit.

The defaults are for the time limit of 500 ms: the tests measure the worst messages with them, and each takes 0.2 s or less. A larger limit makes a hostile message cost more. The measured cost of a namespace URI is its size times the number of elements that use it: 9000 signed elements with a URI of 2048 bytes take 0.2 s. An operator who raises a limit must measure again, or raise `limits.request_ms` with it. A limit from outside the process (section 4.6) stops a process that uses too much memory.

| Limit | Default | Kind |
| --- | --- | --- |
| Request line | 4 MiB | Fixed |
| Response line | 8 MiB | Fixed |
| Time for a request | 500 ms | `limits.request_ms`, 50 to 5000 |
| Message after decoding | 2 MiB | Fixed |
| Elements, with decrypted data | 10000 | `limits.elements`, 100 to 100000 |
| Attributes, with decrypted data | 10000 | `limits.attributes`, 100 to 100000 |
| Attributes of one element | 64 | Fixed |
| Levels of elements | 64 | Fixed |
| Namespace declarations in scope | 32 | `limits.namespaces`, 8 to 256 |
| Namespace URI | 2048 bytes | `limits.namespace_uri_bytes`, 64 to 65536 |
| Namespace prefix | 64 bytes | `limits.namespace_prefix_bytes`, 8 to 1024 |
| Prefixes in a `PrefixList` | 64 | `limits.inclusive_prefixes`, 0 to 1024 |
| Signatures and encrypted elements | 64 | `limits.signatures`, 1 to 1024 |
| Levels of signed in signed, and of encrypted in encrypted | 4 | `limits.nested_levels`, 1 to 16 |
| Encrypted elements in one child of the root | 8 | `limits.encrypted_in_child`, 1 to 64 |
| Encrypted keys in one encrypted element | 8 | Fixed |
| Private key operations for one message | 64 | Fixed |
| Transforms in a reference | 2 | Fixed |
| ID of a signed element | 256 bytes | Fixed |
| Metadata document | 1 MiB | Fixed |
| Certificates of one role and use | 8 | `limits.certificates`, 1 to 32 |
| Entity ID | 1024 bytes | Fixed |
| `relay_state` of a message that the process builds | 80 bytes | Fixed |
| Names in `extension_names` of `metadata.describe` | 64, each text 2048 bytes | Fixed |
| Depth of the JSON of a request | 64 | Fixed |

The earlier command had `--huge` (no parser limits) and `--id-attr`. They are not here:
the ID attribute of SAML is `ID`, and no deployment needs a parser without limits.

## 12. Errors and logs

### 12.1 JSON-RPC errors

| Code | Name | Meaning |
| --- | --- | --- |
| -32700 | `parse_error` | The line is not JSON |
| -32600 | `invalid_request` | Not a JSON-RPC 2.0 request object |
| -32601 | `method_not_found` | The method does not exist, or (detail `role`) it is not for the role of the local entity: a fault of the deployment, which `process.info` shows |
| -32602 | `invalid_params` | A parameter is missing, has a wrong type, or is not in the schema. For a create method also: the message that the parameters make breaks a rule for incoming messages; `detail` names the rule |
| -32603 | `internal_error` | A library failed for a cause that is not the message |
| -32001 | `limit` | The request or the message is more than a limit. With `response_too_large` the result is: for a create method the parameters are the cause |
| -32002 | `malformed` | The message is not XML, or not the SAML shape |
| -32003 | `signature` | A necessary signature is missing or not valid |
| -32004 | `metadata` | The metadata directory has no usable file for the peer. `data.cause` is from 9.7, and `data.path` is where the caller writes the file |
| -32005 | `condition` | A SAML check failed. `data.check` names it |
| -32006 | `issuer` | The issuer rules of 6.5 |
| -32007 | `unsupported` | A message type, an encoding or a version that this version does not have |

The codes from -32001 to -32007 are faults of the message, except `internal_error`, the
`metadata` causes of 9.7 that are faults of the source, and `response_too_large` of a
create method. A fault of the deployment or of the caller has a JSON-RPC code.

`error.data` has `reason` (the name of the table), a `detail` code that is stable (for
example `too_many_elements`), and for some errors `entity`, `cause`, `path`, `check`. `message` is
English text for the operator and can change. The caller must use the code and `data`.

`message` can contain text of the message, for example the name of the element that failed
a rule, but it must not contain a private key or decrypted data. The caller must not show
it to the user (section 12.2); it is not the machine contract. `entity` is the entity ID of
the issuer, limited to 1024 bytes, as a JSON string. `path` is the metadata directory and
a SHA-1.

### 12.2 What the caller shows to a user

The caller must show the same page for each refusal of a message. The detail is for the
log of the operator. A different page for "bad signature" and "bad padding" helps an
attacker.

### 12.3 Log

One JSON object for each line on stderr: the time, the level, the event, the request ID,
the method, the result code, the times in milliseconds, the counts. Text from a message
(the issuer) is limited to 256 bytes, is cut between UTF-8 characters, and is a JSON
string, so it cannot make a new log line. Bytes that are not UTF-8 become U+FFFD, so each
line is strict UTF-8 JSON.

| Event | Level | When | Fields |
| --- | --- | --- | --- |
| `start` | `info` | The process reads requests | `version`, `request_ms`, `metadata_trust`, `metadata_trust_certificates` |
| `request` | `info`, or `warning` for an error | One response is written | `id`, `method`, `code`, `ms` |
| `key_permissions` | `warning` | The group or other users have a permission for a private key file (section 10.1). It is before `start` | `path`, `message` |
| `stop` | `info` | The end of stdin, a stdin read error, or stdout is closed | `cause`: `end of stdin`, `stdin error` or `stdout is closed` |
| `max_requests` | `info` | The process wrote the response of its last request (section 4.5) and stops with status 0 | `requests` |

## 13. Configuration: the descriptor, the keys and the settings

### 13.1 The descriptor

`--descriptor FILE` names the descriptor of the local entity. It is one JSON document
with the protocol `saml`: the JSON form of one `md:EntityDescriptor` with one SAML 2.0
role.
[descriptor.schema.json](descriptor.schema.json) is its JSON Schema, and
`saml-glovebox schema descriptor` writes that file.

The descriptor has the facts of the entity and the list of the profiles that it obeys
(13.1.3). It has no validity and no private key: the settings have the keys (13.2), and
the process makes the validity when it makes the XML (13.1.6).

The process uses these members:

| Member | Use |
| --- | --- |
| `conforms_to` | The profiles whose rules the descriptor must obey (13.1.3) |
| `role` | The role of the entity: `sp` or `idp`. The setting `role` is removed |
| `entity_id` | The issuer of outgoing messages. The audience that an assertion must have |
| `assertion_consumer_services`, `single_sign_on_services`, `single_logout_services` | `Destination` and `Recipient` of an incoming message must be one of them. The assertion consumer service of an outgoing `AuthnRequest` |
| `keys` | Paired with the private keys (13.2) |
| `authn_requests_signed`, `want_assertions_signed`, `want_authn_requests_signed` | What the process signs and what it needs signed (6.4.4, 8.3) |
| `scopes`, `eidas`, `algorithm_support` | The start rules of saml2int and eIDAS |

All other members are published in the metadata and have no other effect. The process
reads no member that it does not check: the descriptor has no content that is ignored.

#### 13.1.1 The form of the file

- The file is strict JSON: UTF-8, no comment, no member two times in an object, no data
  after the value, 64 levels and 1 MiB at most (`descriptor-JSON-01`).
- `document` is `saml-glovebox-descriptor` and `version` is `1`. The process refuses another
  value (`descriptor-VERSION-01`). `version` is one number for all protocols.
- `conforms_to` is necessary: the list of the profiles that the descriptor obeys
  (13.1.3).
- `protocol` is the tag of the document: the protocol of the entity. It is necessary, and
  the one word is `"saml"`. The process refuses another word
  (`descriptor-PROTOCOL-01`). Each protocol has its own form of the descriptor; all
  members below are members of the SAML form.
- `role` is the tag of the SAML form. With `"role": "sp"` the file is the descriptor of a
  service provider, with `"role": "idp"` that of an identity provider. Each form has only
  its own members: a member of the other role is refused.
- Each object is closed. The process refuses a member that it does not know, a value of a
  wrong type and a value out of its range (`descriptor-JSON-02`). The error names the
  place as a JSON pointer.
- A member that is absent means that the XML has no such element or attribute. No member
  has a default. A list is never empty and a value is never null.
- Each other choice also has a tag: a member with a fixed word that says which form the
  object has. The tags are `use` (a key), `source` (a certificate), `match` (a scope),
  `type` (an attribute value) and `content` (an extension element).
- A text has no white space at its start or its end, and no character that XML 1.0 cannot
  have (`descriptor-TEXT-02` for U+FFFE and U+FFFF). The XML has exactly the text of the
  JSON.
- A relative path is relative to the directory of the descriptor file.
- The parser of the process states each rule of the schema in code. The process does not
  load the schema. A test compares the two for each example and for changed documents.

An example for a service provider:

```json
{
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": ["saml2int"],
  "role": "sp",
  "entity_id": "https://sp.example.org/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": false,
  "keys": [
    {"use": "signing",
     "certificate": {"source": "file", "path": "certs/sp-signing-2026.pem"}},
    {"use": "encryption",
     "certificate": {"source": "file", "path": "certs/sp-encryption-2026.pem"},
     "content_encryption_methods": ["aes256-gcm", "aes128-gcm"],
     "key_transport_methods": ["rsa-oaep-mgf1p"]}
  ],
  "assertion_consumer_services": {
    "default_index": 1,
    "endpoints": [
      {"index": 1, "binding": "post", "location": "https://sp.example.org/acs"}
    ]
  },
  "single_logout_services": [
    {"binding": "redirect", "location": "https://sp.example.org/slo"}
  ],
  "contacts": [
    {"type": "technical", "email_addresses": ["mailto:ops@example.org"]}
  ]
}
```

#### 13.1.2 The members

The XML has an entity descriptor and a role descriptor. The JSON has one object. The
column **Level** gives the place in the XML.

| Member | Level | XML | Notes |
| --- | --- | --- | --- |
| `protocol` | none | No element of its own: the XML is SAML metadata | `saml`. The tag of the document |
| `conforms_to` | none | Not in the XML | `["web_sso"]`, `["saml2int"]`, `["eidas"]` or `["saml2int", "eidas"]` |
| `entity_id` | entity | `entityID` | An absolute URI, 1024 bytes at most (`descriptor-ID-01`) |
| `role` | role | `md:SPSSODescriptor` or `md:IDPSSODescriptor` with the SAML 2.0 protocol | The tag of the SAML form |
| `authn_requests_signed`, `want_assertions_signed` (sp); `want_authn_requests_signed` (idp) | role | The attributes of the role | Necessary. The XML always has the attribute |
| `keys` | role | `md:KeyDescriptor` with one `ds:X509Certificate` | `use` is `signing`, `encryption` or `signing_and_encryption` (no `use` attribute). One key at least can sign |
| `certificate` of a key | role | The certificate | `{"source": "file", "path"}` or `{"source": "inline", "der_base64"}`. Exactly one certificate (`descriptor-CERT-01`) |
| `content_encryption_methods`, `key_transport_methods` of a key that encrypts | role | `md:EncryptionMethod` | The preferred algorithm first. The XML has the data methods first |
| `assertion_consumer_services` (sp) | role | `md:AssertionConsumerService` | `default_index` and `endpoints`. The binding is `post`. The indexes are different and the default is one of them (`descriptor-INDEX-01`, `-02`) |
| `single_sign_on_services` (idp) | role | `md:SingleSignOnService` | `binding` is `post` or `redirect` |
| `single_logout_services` | role | `md:SingleLogoutService` | `response_location` is optional |
| `name_id_formats` | role | `md:NameIDFormat` | |
| `attribute_consuming_services` (sp) | role | `md:AttributeConsumingService` | `default_index` and `services` |
| `attributes` (idp) | role | `saml:Attribute` of the role | |
| `scopes` (idp) | role | `shibmd:Scope` | `{"match": "literal", "value"}` or `{"match": "regexp", "pattern"}` |
| `ui_info` | role | `mdui:UIInfo` | One item at most for a language in a list (`descriptor-LANG-01`) |
| `disco_hints` (idp) | role | `mdui:DiscoHints` | |
| `discovery_responses` (sp) | role | `idpdisc:DiscoveryResponse` | |
| `eidas` | role and entity | `eidas:NodeCountry` in the role, `eidas:SPType` (sp) in the entity | Necessary with `eidas` in `conforms_to`, and not permitted without it |
| `role_extensions` | role | Other elements of `md:Extensions` of the role | Section 13.1.4 |
| `organization`, `contacts` | entity | `md:Organization`, `md:ContactPerson` | An e-mail address is a `mailto:` URI |
| `registration` | entity | `mdrpi:RegistrationInfo` | A registrar writes it |
| `entity_attributes` | entity | `mdattr:EntityAttributes` | A value is `{"type": "text", "text"}` or `{"type": "typed_text", "xsi_type", "text"}` |
| `algorithm_support` | entity | `alg:DigestMethod`, `alg:SigningMethod` | |
| `entity_extensions` | entity | Other elements of `md:Extensions` of the entity | Section 13.1.4 |

A plain name is the entity level where SAML has a construct at the two levels
(`organization`, `contacts`, `algorithm_support`). A later member of the role level that
has such a twin gets the prefix `role_`.

#### 13.1.3 Profiles: `conforms_to`

`conforms_to` is the list of the profiles that the author says the descriptor obeys:
`["web_sso"]`, `["saml2int"]`, `["eidas"]` or `["saml2int", "eidas"]`. `web_sso` is the
base profile with no more rules, and it is alone in its list. The lists have one order
and no profile two times.

- **The descriptor must obey the rules of each profile of the list.** The schema applies
  the rules that need no certificate, so an editor shows them. The process and
  `saml-glovebox sp|idp sign-metadata` apply all of them. The error has the rule ID (`eidas-MD-04`).
- **A missing member is an error.** A descriptor that names `eidas` and has no `eidas`
  member is refused (`eidas-MD-05`). A descriptor with no `conforms_to` is refused.
- **The `eidas` member and the list agree.** The `eidas` member is necessary with `eidas`
  in the list, and it is not permitted without it.
- **The list only checks.** The XML has each member of the descriptor with each list. The
  list leaves no member out, adds none and gives no default, and it is not in the XML.
- **The settings decide the behaviour.** The setting `profile` (13.3) names the default
  profile and the profile of each peer. At the start, each profile that the settings name
  must be in `conforms_to` (`descriptor-CONFORM-01`); `web_sso` is in each list. The start
  also applies the start rules of each of those profiles that need the keys or the
  settings. If a rule fails, the process stops with status 2. A profile of the list that
  no setting uses is permitted.
- **One descriptor for more than one profile.** A descriptor for more profiles is also a
  correct descriptor for fewer. The rules of the profiles are nested but for one: an RSA
  signing key. saml2int needs RSA-SHA256 and eIDAS needs RSA-PSS, so a descriptor with an
  RSA signing key names one of the two. A descriptor with an EC signing key can name the
  two (`design.md`, section 4.3).

#### 13.1.4 Extension elements with no type

`entity_extensions` and `role_extensions` have the elements of `md:Extensions` that the
descriptor has no member for.

```json
{"content": "empty", "namespace": "urn:example:federation:metadata",
 "name": "ServiceLevel", "attributes": {"level": "gold"}}
```

- `content` is the tag: `empty`, `text` (with `text`) or `elements` (with `elements`). An
  element with text and child elements together cannot be written.
- `attributes` is an object. A member name is the local name of the attribute, or
  `{namespace}local`.
- The element always has a namespace. It cannot be a namespace that the descriptor has
  members for (`md`, `saml`, `ds`, `alg`, `mdui`, `mdattr`, `mdrpi`, `idpdisc`, `shibmd`,
  `eidas`), a namespace of messages, signatures or encryption, a namespace that is kept
  for a later member, or `xsi`, `xs`, `xml`. The same rule applies at each level and to
  each attribute, but for `xml:lang`. So an element that has a member cannot be written
  with no type.
- A value cannot have the form of a QName with a prefix of the XML writer: the JSON has no
  prefixes.
- 4 levels, 32 elements in a list, 256 elements in all (`descriptor-EXT-01`).

#### 13.1.5 JSON and XML

The process has two functions.

- **Write.** It makes the `md:EntityDescriptor` of a descriptor. The output is fixed:
  fixed prefixes, the element order of the XML schemas, a fixed attribute order, no white
  space between elements, no comment. Each flag of the role is in the XML. The default of
  an indexed list has `isDefault="true"` and the other items have no `isDefault`. `conforms_to` is
  not in the XML.
- **Read.** It makes the descriptor of an `md:EntityDescriptor`, or refuses the document.
  The caller of read gives the list `conforms_to`, because the XML does not have it.
  `protocol` is `saml`.
  A certificate becomes an `inline` certificate.

The rules:

1. Read of write gives the same descriptor, with each `file` certificate as an `inline`
   certificate. The process does this check on its descriptor at each start and for each
   `metadata.self`. If the result is different, the executable has a defect: the start
   stops with status 133, and the method gives an internal error (`descriptor-SELF-01`).
2. Write of read gives XML that is equal to the document as an XML infoset. Only these
   things can be different: prefixes and the place of namespace declarations; the order of
   attributes; white space between elements; comments; the signature of the root,
   `validUntil`, `cacheDuration` and `ID`; the form of a boolean or of white space around
   a value whose XML type permits more than one form; a flag that is absent and is written
   as `false`; the `isDefault` attributes, with the same default endpoint; the order
   between different kinds of elements where the XML schema gives it no meaning.
3. Read refuses what the descriptor cannot hold. It drops nothing. The reader marks each
   element, attribute and text that it uses, and a node with no mark refuses the document
   (`descriptor-XML-01`). The other causes have the codes `descriptor-XML-02` to `-16`
   (`design.md`, section 5.4).

The reader of the metadata of a peer (sections 9.4 and 9.6) is not this reader and does
not change: it reads what the process uses and ignores the remainder.

#### 13.1.6 `metadata.self`

The method gives the metadata of the local entity. It has no parameter: the caller selects
no profile, as for each other method.

| Member of the result | Content |
| --- | --- |
| `xml` | The `md:EntityDescriptor`, as text |
| `valid_until` | The `validUntil` of the document |
| `sha256` | The SHA-256 of the UTF-8 bytes of `xml`, 64 hexadecimal digits |

- **The content** is the write of the descriptor (13.1.5), with `validUntil` and a
  signature. The start already applied the rules of each profile in use (13.1.3), so the
  method checks no profile rule.
- **`validUntil`** is the present time and the setting `self_metadata.valid_for_seconds`
  (3600 to 31622400). The setting has no default. With no value, the process does not have
  the method, and `process.info` does not list it. `validUntil` is not after the end of a
  certificate of the descriptor: the earlier time is used. If a certificate is not valid
  at the time of the call, the method refuses (`descriptor-CERT-03`): metadata must not
  publish a key whose certificate is not valid.
- **The signature** is enveloped, the first child of the root, with one reference with an
  empty URI, exclusive canonicalization, SHA-256, and the signing certificate in
  `ds:KeyInfo`. The `PrefixList` has `xs`, the prefix that the type of an attribute value
  uses (6.3.1). The key is the signing key of the entity: the first key of `keys` that
  signs and has a private key. `saml-glovebox sp|idp sign-metadata` makes the same signature (section
  13.4.3).
- **The signature method** is the method of the messages of the process: ECDSA-SHA256 for
  an EC key; for an RSA key, RSA-SHA256 or RSA-PSS as the setting `signature.rsa_padding`
  says. The start rules connect that setting with the profiles: saml2int needs `pkcs1`,
  and eIDAS needs `pss` for an RSA key. So the metadata has the method that each profile
  in use needs, and one process gives one document.
- **The check.** Before the answer, the process reads the XML again with the strict
  reader, compares the descriptor (rule 1 of 13.1.5), and verifies the signature with the
  signing certificate.
- **Two calls** give the same document but for `validUntil`, `DigestValue` and
  `SignatureValue`.
- The caller keeps the result and calls again before `valid_until`: a good time is half
  of the period. The method uses the signing key, so it is in the time limit of a request
  as each other method.
- The method needs no metadata directory and no peer. Its errors are `limit` and the
  internal error.

`process.info` gives `descriptor_sha256`, the SHA-256 of the bytes of the descriptor
file, and the certificates, as before. It does not identify the XML, which is different
for each call.

### 13.2 Keys and certificates must agree

| At start | Action |
| --- | --- |
| A `--key` whose public key is in no certificate of the descriptor | Error. The process would use a key that the peers do not know |
| An encryption certificate (the use `encryption`, or no use) with no key | Error. A peer would encrypt for a key that the process does not have |
| A signing certificate with no key | Permitted, with a log line. It is the usual state for the new certificate at the start of a rotation, before the key is deployed. One signing certificate at least must have a key |
| `signature.rsa_padding=pss` and a signing key that is not RSA | Error. PSS describes an RSA signature; an ECDSA key cannot make one |
| A `--retired-key` whose public key is in a certificate of the descriptor | Error. A retired key is one that the descriptor does not have |

`--retired-key FILE` names a private key that is used only to decrypt, and that no
certificate of the descriptor has. It is for the time after an encryption certificate left
the descriptor: peers with old metadata encrypt for that certificate for some time. The
operator removes the option when that time is over.

A certificate of the descriptor is the certificate of a key of `keys` (section 13.1). The
rows have these codes:

| At start | Code |
| --- | --- |
| A `--key` whose public key is in no certificate of the descriptor | `descriptor-PAIR-01` |
| A certificate of a key that encrypts, with no private key | `descriptor-PAIR-02` |
| No certificate of a key that signs has a private key | `descriptor-PAIR-03` |
| A `--retired-key` whose public key is in a certificate of the descriptor | `descriptor-PAIR-04` |
| A certificate two times in keys that have a use in common | `descriptor-CERT-02` |

`saml-glovebox sp|idp sign-metadata` (section 13.4) has one more code: `descriptor-PAIR-05`, a `--key`
whose public key is in no certificate, or in more than one certificate, of the keys that
sign.

The private keys stay in the settings (`key`, `retired_key`). The descriptor has public
content only.

### 13.3 Settings

Each setting is a command line option. Each setting has a default. A JSON file can give
the same settings: `--settings FILE`. A command line option overrides the value of the
file.

The name of an option is the path of the setting in the file, with `-` in the place of `.`
and `_`:

| In the file | On the command line |
| --- | --- |
| `{"limits": {"request_ms": 500}}` | `--limits-request-ms 500` |
| `{"checks": {"clock_skew_seconds": 60}}` | `--checks-clock-skew-seconds 60` |
| `{"checks": {"allow_unsolicited": true}}` | `--checks-allow-unsolicited true` |
| `{"metadata": {"dir": "/var/lib/saml-glovebox/metadata"}}` | `--metadata-dir /var/lib/saml-glovebox/metadata` |
| `{"metadata": {"trust": "source"}}` | `--metadata-trust source` |
| `{"process": {"max_requests": 10000}}` | `--process-max-requests 10000` |
| `{"key": ["a.key", "b.key"]}` | `--key a.key --key b.key` |

- A setting that is a list is an option that can be given more than one time. If the
  command line has it, its values replace the list of the file.
- The descriptor and the keys are settings too: `descriptor`, `key` (a list) and
  `retired_key` (a list) in the file are the same as `--descriptor`, `--key` and
  `--retired-key`. Thus one file can have the full configuration, and a
  process can start with no file.
- The trust decision is not implicit: `metadata.trust` is `signed` or `source`. A trust
  certificate without the setting means `signed`; no certificate and no setting is a start
  error. `source` with a trust certificate is a start error. The process refuses an option
  and a field that it does not know, a value of a wrong type, and a value out of its range.
  The error names the option or the field.
- An option with an empty value, an option that is not a list and is given more than one
  time, and a field of the file that is given more than one time, including a group object,
  are start errors. Thus `--settings` is single-valued, its value is not empty, and a
  repeated setting cannot silently replace an earlier value.
- One table in the code defines each setting: its name, type, default and range. The
  options, the file and the help come from that table, so they cannot be different.
- A relative path in the file is relative to the directory of the file.
- The setting `profile` is an object in the file and has no command line option. It gives
  the interoperability profile of each peer: `web_sso` (the default), `saml2int` or
  `eidas`. The shape is a tagged union, not flags:
  `{"profile": {"default": {"name": "saml2int"}, "peers":
  {"https://idp.example.org/metadata": {"name": "web_sso"}}}}`. The `default` and `peers`
  members are optional. A peer is an exact entity ID; there are no patterns. The caller
  never selects a profile. A profile that the process cannot enforce refuses the start with
  the profile name in the error. `process.info` gives the default, the peer map and the
  rule IDs of each profile in use.

A full file:

```json
{
  "descriptor": "sp.xml",
  "key": ["/keys/sp-2026.key"],
  "limits": {"request_ms": 500},
  "checks": {"clock_skew_seconds": 60, "allow_unsolicited": false},
  "profile": {"default": {"name": "web_sso"}},
  "signature": {"rsa_padding": "pss"},
  "response": {"key_transport": "rsa-oaep-sha256"},
  "metadata": {
    "dir": "/var/lib/saml-glovebox/metadata",
    "max_age_seconds": 3600,
    "trust": "source"
  }
}
```

For the role `idp`, the settings also have `response` (`signing`, `encryption`, the
encryption algorithm and the default lifetimes).

The baseline that every profile adds to, and the tests that prove it, is
[docs/conformance-web-sso.md](docs/conformance-web-sso.md).

[settings.schema.json](settings.schema.json) is the JSON Schema of the file.
The executable has the file as bytes, and `saml-glovebox schema settings` writes them. A test
checks that the schema states the table of the settings: each setting with its type, its
description, its limits, its default and its words. A setting is added to the table in the
step that first uses it: the table has no setting that does nothing.

A deployment that makes entities at run time (for example one virtual identity provider
for each community) writes one descriptor for each entity and starts a pool for it. No
method has a parameter that changes the entity.

### 13.4 Metadata generation and signing

`saml-glovebox sp|idp sign-metadata` is an offline subcommand. It writes the signed metadata of the local
entity to stdout, from the descriptor of section 13.1: the file that the process reads. A
release job or an operator uses it where no process runs, or to publish a document with a
key that the process does not have. The mode word names the role; the descriptor role must
agree with it.

The command and `metadata.self` (section 13.1.6) use the same write (13.1.5), the same
signature and the same check. They are different only in the source of the key, of
`validUntil` and of the signature method.

#### 13.4.1 The command line

```
saml-glovebox sp|idp sign-metadata --descriptor FILE --key FILE
                     --valid-until TIME [--now TIME]
saml-glovebox sp|idp sign-metadata --help
```

| Option | Meaning |
| --- | --- |
| `--descriptor FILE` | The descriptor of section 13.1. One file, necessary |
| `--key FILE` | The private key that signs the metadata. One file, necessary |
| `--valid-until TIME` | The `validUntil` attribute, as an absolute UTC time. Necessary |
| `--now TIME` | The present time for the certificate and validity checks, as an absolute UTC time. Optional: the default is the system clock |

- The subcommand has no profile option and reads no settings. The profiles are the list
  `conforms_to` of the descriptor.
- `TIME` has the form `2030-01-01T00:00:00Z`. An offset other than `Z`, a date with no
  time, a leap second, a time that is not after `--now`, and a time more than 366 days
  after `--now` are errors. There is no smaller margin: a time one second after `--now` is
  correct if the certificates permit it.
- The subcommand writes the signed XML to stdout and no file. It has no `--out` option.
- `saml-glovebox schema descriptor` (section 4.1) writes `descriptor.schema.json`. It needs no
  file and no crypto library.
- The subcommand does no JSON-RPC work: it reads no stdin. The result is the XML on stdout
  and one log line on stderr: the event `metadata_sign`, the SHA-256 of the XML,
  `conforms_to` and `validUntil`. The line has no key material and no output path.
- The exit status is 0 for success, 2 for an input that the subcommand refuses (the mode,
  the descriptor, the key, a certificate, the time, or the options), 1 for a failure of a
  file operation, and 133 for an unexpected error, as at the start (section 4.1). For a
  defect of the executable (`descriptor-SELF-01`, or a signature that does not verify), the
  status is 133. stdout is empty in each refusal case.

#### 13.4.2 The checks

The subcommand refuses the input with status 2 before it writes stdout. The error starts
with the code of the rule.

1. **The descriptor**, with the code of the start: the strict JSON and the form of the
   schema (`descriptor-JSON-01`, `-02`, `-VERSION-01`, `-PROTOCOL-01`, `-ID-01`,
   `-TEXT-01`, `-TEXT-02`), the rules with a code (13.1.1), and the rules of each profile
   of `conforms_to` (13.1.3). A relative certificate path is relative to the directory of
   the descriptor (`descriptor-CERT-01`, `descriptor-CERT-02`).
2. **The validity of the certificates.** Each certificate of the descriptor is valid at
   `--now` (or the system clock), and it does not end before `--valid-until`
   (`descriptor-CERT-03`).
   Metadata must not publish a key whose certificate is not valid.
3. **The key.** The key file has the form of section 10.1: RSA of 2048 bits at least, or EC
   of 256 bits at least. The command reads it one time
   and does not write it to a log. Its public key is in exactly one certificate of the keys
   that sign (`descriptor-PAIR-05`). That certificate is in `ds:KeyInfo`.
4. **The signature method** (13.4.3) is in `algorithm_support`, if the descriptor has
   signing methods, for the size of the key (`descriptor-ALG-01`), as at the start.
5. **The start rules of the profiles that need the certificates**, for each profile of
   `conforms_to`: for example the size of each key, a local eIDAS EC key of P-384 or P-521
   (`eidas-KEY-04`), and an encryption certificate for a service provider. The command
   reads the XML of the descriptor with the reader of the metadata of peers, as the start
   does. Each certificate of a key that encrypts has a private key at the start
   (`descriptor-PAIR-02`), so the command applies these rules as if it had them. The start
   rules that need the settings are not applied: the command reads no settings.

The subcommand does not apply the other start rules: the keys that the process gets
(`descriptor-PAIR-01` to `-04`) and `descriptor-CONFORM-01`. `saml-glovebox sp check` or
`saml-glovebox idp check` with the same descriptor, the keys and the settings of the
deployment applies them.

#### 13.4.3 The signature

The signature is the signature of `metadata.self`: enveloped, the first child of the root
`md:EntityDescriptor`, one reference with an empty URI, exclusive canonicalization with
`xs` in the `PrefixList`, a SHA-256 digest, and the signing certificate in `ds:KeyInfo`.
xmlsec makes it (`signature_template` and `sign_template` in `src/build.cpp`).

The key and `conforms_to` give the signature method:

| Key | `conforms_to` has `eidas` | `conforms_to` does not have `eidas` |
| --- | --- | --- |
| RSA | RSA-PSS-SHA256 | RSA-SHA256 (PKCS #1 v1.5) |
| EC | ECDSA-SHA256 | ECDSA-SHA256 |

This is the method that each profile of the list needs (section 13.1.3): saml2int needs
RSA-SHA256 and eIDAS needs RSA-PSS for an RSA key, so a descriptor with an RSA signing key
does not name the two. The setting `signature.rsa_padding` of the process is not read.
There is no option for a different method or digest.

The signature value of two runs with the same input can be different: an RSA-PSS and an
ECDSA signature have a random part. The two documents are the same but for
`SignatureValue`.

#### 13.4.4 Write, sign, check, output

1. Write the descriptor (13.1.5) with `validUntil` of `--valid-until`. `conforms_to`
   changes nothing in the XML. The XML has, among the other members:
   - the `md:EncryptionMethod` elements of each key that encrypts: the data methods
     first, then the key transport methods, each list with the preferred algorithm first.
     `rsa-oaep-sha256` has the `ds:DigestMethod` and `xenc11:MGF` children that say
     SHA-256. There is no `alg:EncryptionMethod`: the algorithm-support standard has
     `alg:DigestMethod` and `alg:SigningMethod` only;
   - for an eIDAS identity provider, which has no encryption key, the entity attribute
     `supported-encryption-algorithms` of `entity_attributes`, which the operator writes.
     Only an identity provider has it (`descriptor-EIDAS-01`);
   - `eidas:SPType` in `md:Extensions` of the entity descriptor, and `eidas:NodeCountry` in
     `md:Extensions` of the role descriptor.
2. Sign the root (13.4.3).
3. Check the result as `metadata.self` does: the strict reader gives the descriptor, with
   each certificate inline, and `validUntil` again (`descriptor-SELF-01`), and the
   signature verifies with the signing certificate. A failure is a defect of the
   executable: status 133.
4. Write the XML to stdout. The caller writes any file.

The subcommand does not call the start of section 4.1: it reads no settings and starts no
request loop. It starts the crypto libraries, checks, signs and stops.

#### 13.4.5 Tests

`test/test_metadata_sign.py` gives new keys to each valid example of `test/descriptor`
(an SP and an IdP for each list of `conforms_to`) and proves that:

- the subcommand signs it, `saml-glovebox sp check` or `saml-glovebox idp check` accepts the same descriptor and key, and the
  strict reader gives the descriptor, with each certificate inline, and `validUntil` from
  the output;
- the signature verifies with the signing certificate, has the method of the table of
  13.4.3, and has `xs` in its `PrefixList`;
- two runs give the same document but for `SignatureValue`;
- `descriptor-PAIR-05`, `descriptor-ALG-01`, `descriptor-CERT-03`, a rule of a profile and
  a code of the descriptor refuse the input with status 2 and no output;
- a wrong `--valid-until`, a wrong `--now`, a descriptor of the other role, and an option
  that the subcommand does not know (`--descriptor-json`, `--profile`, `--out`) give
  status 2;
- a failure of the write leaves the old output and no temporary file;
- `saml-glovebox schema descriptor` writes `descriptor.schema.json`;
- the log line has no key material.

#### 13.4.6 Not in this version

- An encrypted private key, a passphrase, PKCS #11, an HSM or a key that an agent holds.
  The key is one unencrypted PEM file, as in section 10.1.
- Certificate chains in `ds:KeyInfo`: the command puts one signing certificate.
- `--valid-for` or a default `validUntil`. The time is absolute and explicit.

### 13.5 Publication of a signed metadata directory

`src/publish.cpp`, `src/xml/stream.cpp`, `src/xml/changes.cpp` and `src/json/publish.cpp`
implement this section; `test/test_publish.py` has its tests. The *host* is the program
that gets the feeds, writes the request and starts the two commands. It is not in this
repository.

#### 13.5.1 The decision: the host gets the feeds, saml-glovebox verifies and signs

An MDQ service that does not verify the signatures of the federation feeds, or does not
sign what it serves, makes the process run with `metadata.trust: source`. Then the MDQ
service is in the trusted computing base (section 9.5).

`saml-glovebox publish` makes a directory of signed descriptors from the feeds:

1. It verifies each feed with xmlsec and the certificates that the operator pins for it.
2. It selects one descriptor for each entity of each channel, with the priorities and the
   omit lists of the request.
3. It signs each selected descriptor with the publisher key.
4. It writes a new manifest for each channel and makes it current with one rename.

The host pushes each channel as a release to an OCI registry, and a server
serves it with MDQ paths. The process then runs with `metadata.trust: signed`
and the publisher certificate: a writer of the metadata directory, or a false MDQ server,
cannot add a peer, and the `validUntil` of each descriptor is a limit that no host can
extend.

The rule of the split is the rule of the SATOSA modules: the host does the network, saml-glovebox
does the XML and the cryptography. The host downloads
the feeds to a directory and writes the request; `saml-glovebox publish` reads files only. It has
no network code and no HTTP library. A second executable with curl in it was rejected: it
puts an HTTP and TLS stack in the process that has the publisher key, and it needs a second
build.

xmlsec does each signature verification and each signature. saml-glovebox has no
canonicalisation, digest or signature code of its own (section 6.4).

#### 13.5.2 The two commands

The publication has two stages, each a command:

- **Stage A, `saml-glovebox feed verify`**: one body of one feed. It verifies the body (pass 1)
  and extracts its descriptors (pass 2) into a verified directory (13.5.4). It is the
  stage that needs memory (13.5.11). The host runs one process for each source, several
  at a time within a memory budget. A body is verified one time: a second run for the
  same body and the same trust settings reads only `verified.json` and stops.
- **Stage B, `saml-glovebox publish`**: the manifests of the channels, from verified bodies only.
  It reads no feed. The host runs one process for each channel, several at a time; each
  channel has its own lock, and the signature of one descriptor is made under the lock
  of its place in the store (13.5.9), so that two processes do not sign it two times.

```
saml-glovebox feed verify --request FILE --url URL --body FILE --verified DIR
saml-glovebox publish --request FILE --downloads DIR --verified DIR --key FILE
               --certificate FILE --out DIR [--channel NAME ...]
saml-glovebox schema publish-request
```

| Option | Meaning |
| --- | --- |
| `--request FILE` | The JSON request (13.5.3). The two commands read the same request |
| `--url URL` | Stage A: the source of the body, an entry of `sources` |
| `--body FILE` | Stage A: the body, a file of the downloads (13.5.4) |
| `--verified DIR` | The verified directory: stage A writes it, stage B reads it |
| `--downloads DIR` | Stage B: the downloads of the host, for `confirmed_at`. Read only |
| `--key FILE` | Stage B: the publisher private key, PEM. Read one time, with the rules of section 10.1 |
| `--certificate FILE` | Stage B: the publisher certificate, PEM. It must agree with `--key` (section 13.2), and it must be valid at the time of the run: not before `notBefore`, and before `notAfter` |
| `--out DIR` | Stage B: the output directory (13.5.9) |
| `--channel NAME` | Stage B: only these channels. Repeatable. Default: each channel of the request |

Each option but `--channel` can be given one time; a second time is refused, as is an
option that the command does not know. The command has no option for the time: the clock
of the process is the time of the run.

Stage B refuses the start when the publisher certificate is not valid at the time of the
run. A run time before `notBefore`, or at or after `notAfter`, is an input error. The
validity of each published descriptor is limited by `notAfter` (13.5.8), so a certificate
with no positive remaining validity would otherwise remove every selected descriptor and
leave an empty channel.

`saml-glovebox schema publish-request` writes the bytes of
[publish-request.schema.json](publish-request.schema.json), which the build puts in the
executable with `#embed`, as `openrpc.json`, and stops.

The commands read no stdin and write no stdout. Their log is the log of section 12.3 on
stderr, one JSON object on each line. The last line has the result and the peak memory of
the run (`getrusage`). No log line has key bytes or a body of a feed.

| Exit status | `ExitStatus` | Meaning |
| --- | --- | --- |
| 0 | `OK` | The work is done |
| 1 | `IO` | A file cannot be read or written |
| 2 | `INPUT` | The request, an option, the key or the certificate is not correct |
| 3 | `LOCKED` | Stage B: a different run holds the lock of a channel |
| 4 | `PARTIAL` | Stage B: one channel or more is not published (13.5.10); the others are |
| 5 | `REFUSED` | Stage A: the body is refused (13.5.5) |
| 133 | | An unexpected error, as at start (section 4.1) |

The code has the statuses as an `enum class` and gives the numbers in one `switch` with a
`case` for each value, so that a new status cannot be without its number. The commands do
not call the start path of section 4.1: they read no descriptor and no settings.

#### 13.5.3 The request

The request is strict JSON (13.4.3), at most 16 MiB, with `"version": 1`. The schema
[publish-request.schema.json](publish-request.schema.json) has its shape. In summary:

- `settings`: `valid_for_seconds` and `republish_before_seconds` (1 hour to 30 days each),
  `keep_manifests`, and `mdrpi` (null, or an object with `publisher`).
- `sources`: each feed URL one time, with `trust`, `max_validity_seconds` and
  `max_stale_seconds` (1 hour to 366 days each). A duration under one hour is refused: it
  would refuse each body, with no error that tells why.
- `trust` is one of two shapes, by `mode`:
  `{"mode": "signature", "certificates": [PEM, ...], "require_valid_until": b}` with 1 to 16
  pinned certificates, or `{"mode": "configured", "require_valid_until": b}`. A member of
  the other shape is an unknown member and is refused. Thus a configured source with
  certificates, or a signature source with none, cannot be written. The code has the same
  two shapes: `Trust` is a `std::variant` of `SignatureTrust` and `ConfiguredTrust`.
- `channels`: each channel with its name, its sources (`url`, `priority`, a finite
  number from -10^9 to 10^9, and `omit`) and `assets_base_url`: null, or the URL under
  which the server of the release serves the logos of the channel (13.5.14).

Each member is required. The host sets the defaults (the TOML files); the executable has no
default. The decoder makes typed structures, and the executable checks again each rule that
matters for safety, also when the host checked it:

- the URLs of `sources` are different, and the names of `channels` are different;
- each `url` of a channel is the `url` of an entry of `sources`;
- each certificate is one X.509 certificate that OpenSSL can read, with a public key that
  section 10.3 permits for a signature;
- `republish_before_seconds` is smaller than `valid_for_seconds`;
- each name of `--channel` is the name of a channel of the request, and `--url` is the URL
  of an entry of `sources`.

The request has no path. The download directory of a source is a function of its URL, the
verified directory of a body a function of its SHA-256 (13.5.4), and the output directory of
a channel a function of its name (13.5.9).

#### 13.5.4 The downloads and the verified directory

```
<downloads>/<sha256 of the url>/
  source.json                     {"url": ...}
  bodies/<sha256 of the body>.xml
  bodies/<sha256 of the body>.json

<verified>/<sha256 of the body>/
  verified.json                   the URL, the trust record, verified_at, the feed
                                  validUntil, the root mdrpi:PublicationInfo, skipped
                                  counts, and the SHA-256 of entities.jsonl
  entities.jsonl                  one line for each descriptor: [entity ID, descriptor
                                  hash, validity limit or null, [logo text, ...]]
  descriptors/<descriptor hash>.xml
<verified>/<sha256 of the body>.refused.json
```

- The directory of a source is the SHA-256 of the bytes of `url`. The `url` of
  `source.json` must be equal to the `url` of the request, byte for byte.
- A body is the bytes that the source served, with no change. Its JSON has `size`,
  `fetched_at` and `confirmed_at`: UTC times, whole seconds. `confirmed_at` is the last
  time that the source served exactly these bytes.
- The executable writes nothing in `--downloads`. The host owns the directory: it adds
  bodies, updates `confirmed_at`, and removes old bodies, but never a body that a current
  manifest names (13.5.9).
- Stage A writes a verified directory under a temporary name and renames it in its place:
  a reader sees all of it or nothing. It is named by the SHA-256 of the bytes that the two
  passes read, which must be equal to the name of the body file.
- `verified.json` has the **trust record**: the mode, the SHA-256 of each pinned
  certificate, `require_valid_until` and `max_validity_seconds`. Stage A does not read a
  body again when its record is equal to the record of the request; stage B uses a
  verified directory only when its record is equal. A change of a pinned certificate
  therefore makes a new verification.
- A refused body gets `refused.json` with the record and the reason. Stage A does not
  read it again with the same record, and stops with the status 5.
- A line of a `.jsonl` file is a JSON array, so that no text of a descriptor (an entity ID
  with a tab or a line feed) can break the line.
- The host removes the verified directories and refused files of bodies that its
  downloads no longer have.
- **A chain of hashes.** `verified.json` has the SHA-256 of `entities.jsonl`, and the name
  of each descriptor file is the SHA-256 of its bytes. Stage B reads `entities.jsonl` only if
  its bytes have that hash (else the channel is not published), and signs a descriptor only
  if its bytes have the hash of its name (else the descriptor is skipped). A file that
  changed after stage A, or that a stopped write left in part, is therefore not used.

**Trust of the files between the stages.** The verified directory, the downloads, the store
and `--out` are in the trusted computing base, as the Secret of the publisher key is: the
chain of hashes finds a changed or broken file, but not a file that an attacker wrote with
its hashes. The deployment keeps them in that base: the emptyDir of the publisher pod, and
the registry storage and its write credential, from which the publisher restores them;
no server mounts them. Both stages run in the
publisher pod.

A signature of stage A over `verified.json`, with a key of its own that stage B verifies, is
the design for a deployment in which the stages are not in one trust domain: different pods,
users, volumes or nodes, or a publisher key in an HSM. Stage A would have only that key, and
stage B only its public key and the publisher key; a compromise of stage A, which parses data
from the network, would then not give the signature of stage B. It is not in this version:
with both stages in one Job, a process that can write the volume can also read the Secrets
of the Job.

#### 13.5.5 Stage A: read and verify a body

A body is read in two passes. Neither pass keeps the body in memory: each reads the file in
chunks through the I/O callbacks of libxml2 (`xmlCtxtReadIO`, `xmlReaderForIO`).

**The read callback** counts, for each chunk, before it gives the chunk to libxml2: the
bytes, the `<` characters and the `=` characters. It refuses a NUL byte and `<!DOCTYPE`
(also across two chunks), and it computes the SHA-256 of the bytes. When a limit of the
table below is passed, it returns an error, and libxml2 stops. These are the rules of
`check_bytes` and `count_markup` (`src/xml/xml.cpp`) for a stream.

| Limit | Value |
| --- | --- |
| Size of a body | 160 MiB |
| `<` in a body | 1300000 |
| `=` in a body | 1300000 |
| One descriptor after the changes of 13.5.7 | 1 MiB (section 11) |
| Depth, names, text | The defaults of libxml2. `XML_PARSE_HUGE` is not set |

Under Fil-C, the memory follows the number of nodes, not the size: about 1.1 KB of peak for
each `<`, and 1.5 bytes for each byte of text. With these limits, the peak of the worst body
is about 1.7 GB. The job has a memory limit of 2 GiB (13.5.11). A larger limit needs the
counts and the memory to change together.

**Pass 1, verify.** Parse the body to a DOM, with the parser options of section 6.3,
except that the document has a dictionary and `XML_PARSE_COMPACT` (one dictionary for each
body, freed with it; the messages of the RPC keep `XML_PARSE_NODICT`). Then:

1. The root is `md:EntitiesDescriptor` or `md:EntityDescriptor`.
2. `trust: signature`: the root has one `ds:Signature` child, with one reference to the
   root, the transforms and the algorithms of section 6.4. xmlsec verifies it with one of
   the pinned certificates. The key of a certificate is used; `KeyInfo` of the feed is not
   used to find a key, and no chain is built. A signature of a child descriptor does not
   replace the signature of the root.
3. `validUntil` of the root: present if `require_valid_until`; in the future; not more
   than `max_validity_seconds` after the time of the run. A nested
   `md:EntitiesDescriptor` can have its own `validUntil`; the earliest one on the path to
   a descriptor applies to it.
4. Free the DOM and its dictionary. Force a collection of the Fil-C runtime
   (`zgc_request_and_wait`, then `zscavenge_synchronously`).

**Pass 2, extract.** Read the body again with the libxml2 reader. For each
`md:EntityDescriptor`: expand it, copy it to a new document with no dictionary, apply
13.5.6 and 13.5.7, and free the copy before the next one. After the last byte, the SHA-256
of pass 2 must be equal to the SHA-256 of pass 1 and to the name of the body. If not, the
body changed between the passes: it is refused, and the work of pass 2 for it is not used.
Nothing that the signature does not cover is published.

A URL that more than one channel uses is read and verified one time in a run.

#### 13.5.6 Which body, and which descriptors

**The body of a source (stage B).** Stage B uses the newest body (by `confirmed_at`) that has
a verified directory with the trust record of the request (13.5.4), for which
`confirmed_at + max_stale_seconds` is in the future, and whose feed `validUntil`, if it has
one, is in the future. These limits are examined again in each run of stage B; the
verification is not. A source with no such body has failed (13.5.10). The host runs stage A
on the newest body first, and on the next older body when a body is refused.

**A descriptor is skipped**, with a WARNING, if it has no `entityID`, an `entityID` over
1024 bytes, no `md:IDPSSODescriptor` and no `md:SPSSODescriptor`, or if the check of
13.5.8 refuses it. A skipped descriptor does not fail its feed.

**Omit.** An entity is not in a channel if the `omit` list of each source of the channel
that gives the entity names it. The host puts the omit list of the channel into the `omit`
list of each of its sources.

**Selection.** For each channel and entity: the descriptor of the source with the highest
`priority`; with equal priorities, the lowest SHA-256 of the descriptor after step 2 of
13.5.7; then the first source in the order of the channel.

The *descriptor hash* is the SHA-256 of the serialised copy after steps 1 and 2 of 13.5.7,
before the other changes. It identifies the content that a federation published, and it
does not change when only the publication data of the feed changes.

#### 13.5.7 The changes of a descriptor

The rules are fixed in the code. The request cannot add a rule; there is no XPath and no
XSLT. Each change is made on the copy, never on the DOM of the feed.

1. **A document of its own.** Declare on the copy the namespaces that it uses
   (`xmlReconciliateNs`). If a prefix must change, skip the descriptor with a WARNING.
2. **Inherited registration data.** `mdrpi:RegistrationInfo` and `mdrpi:PublicationPath`
   of an ancestor apply to the descriptor (MDRPI 2.1, 2.3). If the descriptor has none of
   its own, copy the one of the nearest ancestor into its `md:Extensions`, and make the
   `md:Extensions` if necessary. `mdrpi:PublicationInfo` is not inherited (MDRPI 2.2) and is
   not copied.
3. **Signatures.** Remove each `ds:Signature` child of the descriptor.
4. **Validity.** Remove `cacheDuration`. Set `validUntil` (13.5.8).
5. **Comments and processing instructions.** Remove them: the publisher signature does not
   cover comments.
6. **MDRPI of the publisher**, only when `settings.mdrpi` is not null:
   - `mdrpi:PublicationInfo` with `publisher` = `settings.mdrpi.publisher`,
     `creationInstant` = the time of the run, `publicationId` = the manifest ID. An
     `mdrpi:PublicationInfo` of the descriptor is removed first (there can be one only);
     `manifest.json` keeps its values.
   - `mdrpi:PublicationPath`: first an `mdrpi:Publication` from the `mdrpi:PublicationInfo`
     of the root of the body, then the `mdrpi:Publication` elements of the path that the
     descriptor has or inherits. With no `mdrpi:PublicationInfo` on the root and no path,
     no path is added.
   - The prose of MDRPI 2.3.2 names the attribute of `mdrpi:Publication` `publisher`, its
     XSD `publisherID`. **TODO:** use the name that OpenSAML and pyFF read; check both
     before the code is written.
7. **Logos**, only when the channel has `assets_base_url`: the text of each `mdui:Logo`
   that has a path becomes `assets_base_url` + path, a fixed URL on the server of the
   release (13.5.14). Its attributes do not change.
8. Everything else stays as libxml2 parsed it: white space, `xsi:type`, the other role
   descriptors, the `ID` attribute, the descriptor's own MDRPI elements, and extensions
   that the code does not know.

Without `settings.mdrpi`, the provenance is only in `manifest.json` (13.5.9).

#### 13.5.8 `validUntil`, the signature and the reuse of a signature

**`validUntil`** of a published descriptor is the earliest of:

- the time of the run + `valid_for_seconds`;
- the `validUntil` that applies to the descriptor in its body (13.5.5, step 3);
- `confirmed_at` of its body + `max_stale_seconds`;
- the `notAfter` of the publisher certificate.

Thus the publisher never extends a validity that a federation signed, and the data of a
source that cannot be reached expires on its own time.

**The signature** is the function of `sign-metadata` (13.4.5): enveloped on the root
`md:EntityDescriptor` as its first child, one reference with an empty URI, the transforms
enveloped and exclusive canonicalisation, SHA-256, `KeyInfo` with the publisher
certificate. The signature method follows the key: RSA-SHA256 for an RSA key, ECDSA-SHA256
for an EC key.

**The check before a write.** The signed document is parsed again with the parser, the
XML rules (section 6.3), the metadata rules (sections 9.4 and 9.6) and the default limits
(section 11) of the RPC, with the code of the RPC, not a copy, and its signature is
verified with the publisher certificate. A document that fails is skipped with a WARNING.
The command never publishes a file that the process would refuse.

**Reuse.** A descriptor gets no new signature, and a signed file of its place in the store
(13.5.9) is used again, if all of these are true:

- the place is that of the same descriptor hash and the same signing inputs: the SHA-256 of
  the publisher certificate, `settings.mdrpi`, and the version of the rules of 13.5.7 in
  the code;
- the `validUntil` of the file is more than `republish_before_seconds` after the time of the
  run, and not after the limits above, computed now;
- the `validUntil` in the file is equal to the one in its name. The name is only where to
  look; the reader of libxml2 reads the root of the file to compare, so that a name cannot
  disagree with the content.

A federation that makes its validity shorter therefore gets a new signature, and a
descriptor is signed again when its own validity becomes short, not at the same time as
all others. A descriptor is signed one time for all channels that select it, also by
processes that run at the same time (13.5.9). With `settings.mdrpi`, a file that is used
again keeps the `creationInstant`, `publicationId` and path of the run that signed it.

When no file of the place can be used again, the new signed document is written atomically
to the name of its `validUntil`, and replaces a file with that name if it exists. The file
of an earlier manifest is a hard link (13.5.9), so the earlier manifest keeps the bytes that
it published. A run reports a new signature only for a file that it wrote, and the manifest
references that file. An existing file with the selected name that the reuse rules do not
accept is never used, and a new signature is never discarded because of it.

Each new body is verified (13.5.5) also when its descriptors did not change: nothing is
taken from a body that is not verified.

#### 13.5.9 The output directory

```
<out>/
  .store.lock
  store/<descriptor hash>-<signing inputs hash 16>[-<logos key 16>]/
    .lock
    <validUntil, 20261209T120000Z>.xml
    entity-2.json                         the JSON file of the entity, version 2
  <channel>/
    .lock
    manifests/<manifest ID>/
      entities/<sha1 of entityID>.xml       a hard link to a file of store/
      entities/<sha1 of entityID>.json      a hard link to entity-2.json of the same place
      manifest.json
      entities.jsonl
      logos.jsonl                           the images manifest: [path, text] (13.5.14)
    current -> manifests/<manifest ID>
```

- `--out` is on one file system: the entity files are hard links to `store/`. With
  Kubernetes it is the emptyDir of the publisher pod: the processes of stage B are in one
  pod, where `flock` holds between them.
- The manifest ID is `<time of the run, 20261205T120000Z>-<first 12 digits of the
  digest>-<first 8 digits of the signing inputs key>`, and `-2`, `-3` and so on if a
  manifest with that ID exists, so that a new manifest never has the ID of an existing one.
  The digest is the SHA-256 of the sorted list of (entity ID, descriptor hash, logos key
  if the descriptor has one: 13.5.14).
- **The locks.**
  - A channel: an exclusive `flock` of `<channel>/.lock`, without waiting. A channel whose
    lock a different process holds is not changed, and the status is 3.
  - A place of the store: an exclusive `flock` of its `.lock` while the process looks for
    a file to use again and, if there is none, signs and writes one. A second process
    waits, then finds the file and uses it. A file of the place that cannot be used again
    is replaced under the lock, by a temporary file and a rename, even if it has the name
    of the new file.
  - The store: each process holds a shared `flock` of `.store.lock` while it works. The
    clean-up of the store takes the exclusive lock without waiting, so it runs only when no
    other process of stage B works, and no file that a process is about to link is
    removed.
- **A run with no work for a channel.** Stage B compares the channel with its current
  `manifest.json` before it reads an `entities.jsonl`. If each source uses the body that the
  manifest used, no limit of a body (its feed `validUntil`, `confirmed_at +
  max_stale_seconds`) comes before the time of the run + `republish_before_seconds`, the
  earliest `validUntil` of the manifest is more than `republish_before_seconds` away, the
  signing inputs are the same, and `entities/` of the manifest has as many JSON files as
  XML files, the channel does not change.
- **A new manifest.** When the digest is equal to the current one and no descriptor needs
  a new signature, the channel does not change. Otherwise the command writes the new
  manifest under a temporary name: each file with `O_CREAT|O_EXCL`, `fsync`, then `fsync`
  of the directory, then a rename to its name. It makes a symbolic link with a temporary
  name and renames it over `current`, then `fsync` of the channel directory.
- **Clean-up.** It removes the manifests of a channel that are older than the last
  `keep_manifests`, never the current one. Under the exclusive lock of the store, it
  removes the signed files with a link count of 1, and the places with no signed file.
- A failure before the rename of `current` leaves the current manifest as it was and
  removes the temporary files.

**`manifest.json`** is small: the no-op check of each run reads it, and nothing else.

| Member | Content |
| --- | --- |
| `channel`, `manifest_id`, `published_at`, `digest` | The channel and the manifest |
| `valid_until` | The earliest `validUntil` of the manifest: the time left before the channel stops working |
| `signing_inputs` | The SHA-256 of the publisher certificate, `mdrpi_publisher`, `rules_version` |
| `sources` | For each source: `url`, `body_sha256`, `confirmed_at`, `newest`, `feed_valid_until`, and `publication`: the `mdrpi:PublicationInfo` of the root of the body |
| `entities` | The number of entities |
| `skipped` | The number of skipped descriptors, by reason |
| `logos` | null, or `base_url` (the `assets_base_url` of the channel) and `count` (the lines of `logos.jsonl`) |

**`entities.jsonl`** has the provenance of each entity: one JSON array for each line,
`[entity ID, index of its source in sources, descriptor hash, validUntil, removed
mdrpi:PublicationInfo or null, logos key or null]`. About 150 bytes for each entity; no run reads it but
for `settings.mdrpi`.

**`entities/<sha1>.json`** has the facts of the descriptor of the entity for discovery
and display, so that a server of a release reads no XML. The
command makes it from the signed file of the place, under the lock of the place, when the
place has no `entity-2.json`: the file has the facts of the XML that the release serves. The
facts do not depend on the signature, on `validUntil` or on `mdrpi:PublicationInfo`, so one
file serves each signed file of the place. The number in the name is the `version` of the
file: a new version has a new name, and the clean-up of `store/` removes the files of an
earlier version that no manifest uses. The command refuses only a document that is not the
descriptor of the entity, or that has no SAML 2.0 role: it does not publish that
descriptor. The JSON is not signed: the digest of the release covers it, and no trust
decision uses it. `entity.schema.json` is the schema of the file.

**The file is a projection of the descriptor (13.1).** Each member has the name and the
form of the member of the descriptor, and a definition of `entity.schema.json` with the
name of a definition of `descriptor.schema.json` is that definition. The reader is the
lenient reader of `metadata.describe` (9.8), one time for each role, with no extension
name: a value that does not have the form of the descriptor schema is not in the file, an
object that then has no necessary member is not in the file, and a list with no item is
not in the file. A text with a language always has a language: a text with no `xml:lang`
is not in the file. The file has no keys, no flags of a role (`authn_requests_signed` and
the others), no extension element with no type and no `conforms_to`.

| Member | Content |
| --- | --- |
| `version` | `2` |
| `protocol` | `saml`: the word of `protocol` of the descriptor. A file of another protocol has another word and its own members |
| `entity_id` | The `entityID` |
| `organization`, `contacts`, `registration`, `entity_attributes`, `algorithm_support` | The members of the entity level of the descriptor, as in `metadata.describe` |
| `idp`, `sp` | The first SAML 2.0 `md:IDPSSODescriptor` and `md:SPSSODescriptor` (the protocol in `protocolSupportEnumeration`). Absent for a role that the entity does not have. One of the two at least is present |

`idp` and `sp` are members, and not the tag `role` of the descriptor, because a published
entity can have the two roles. Each one has the members of the role level of the
descriptor for its role, with the same names and forms:

| Role | Members |
| --- | --- |
| `idp` | `single_sign_on_services`, `single_logout_services`, `name_id_formats`, `ui_info`, `attributes`, `scopes`, `disco_hints`, `eidas`, `other_endpoints` |
| `sp` | `assertion_consumer_services`, `single_logout_services`, `name_id_formats`, `ui_info`, `attribute_consuming_services`, `discovery_responses`, `eidas`, `other_endpoints` |

- **The endpoint lists** have the bindings of the descriptor: `post` and `redirect`, and
  `post` only for `assertion_consumer_services`. An endpoint of
  `assertion_consumer_services` with no `index` is not in the file.
- **`default_index`** of an indexed list is the index of the endpoint or service that the
  process uses as the default: the function of SAML Metadata 2.2.3 of the request loop
  (`default_position`), on the items of the list. It is not a second reading of
  `isDefault`.
- **`other_endpoints`** has each endpoint of the role with a binding that the list of its
  kind does not have, for example `HTTP-Artifact`, or `HTTP-Redirect` for an assertion
  consumer service: `kind` (`single_sign_on_service`, `assertion_consumer_service`,
  `single_logout_service`), `binding_uri` (the URI of the binding) and `location` (an
  http or https URL). The descriptor has no such endpoint, so the name is not a name of
  the descriptor. The first kind of the role comes first, then `single_logout_service`,
  each kind in the order of the document; 64 endpoints at most. An endpoint with no
  `Binding`, or whose `Location` is not an http or https URL, is not in it. It has no
  default: an endpoint of another binding is never the default of the process.

An example, for an identity provider with no other member:

```json
{
  "version": 2,
  "protocol": "saml",
  "entity_id": "https://idp.example.org/idp",
  "organization": {
    "names": [{"lang": "en", "text": "Example University"}],
    "display_names": [{"lang": "en", "text": "Example"}],
    "urls": [{"lang": "en", "url": "https://www.example.org/"}]
  },
  "registration": {"authority": "https://ra.example.org/"},
  "entity_attributes": [
    {
      "name": "http://macedir.org/entity-category",
      "values": [{"type": "text", "text": "http://refeds.org/category/research-and-scholarship"}]
    }
  ],
  "idp": {
    "single_sign_on_services": [
      {"binding": "redirect", "location": "https://idp.example.org/sso"}
    ],
    "ui_info": {
      "display_names": [{"lang": "en", "text": "Example University"}],
      "logos": [{"url": "https://idp.example.org/logo.png", "width_pixels": 80, "height_pixels": 60}]
    },
    "scopes": [{"match": "literal", "value": "example.org"}],
    "other_endpoints": [
      {
        "kind": "single_sign_on_service",
        "binding_uri": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact",
        "location": "https://idp.example.org/artifact"
      }
    ]
  }
}
```

A manifest whose `entities/` does not have as many JSON files as XML files is not current
(a run with no work, above): the next run writes a new manifest.

A server of the releases can serve the entities of each channel for
`GET /channel/<channel>/entities/%7Bsha1%7D<hex>`, and for the URL-encoded entity ID in the
path.

#### 13.5.10 Failures

- **A failed source**: it has no usable body (13.5.6) — no download, each body refused,
  or each body past its limits. Each channel that uses it is not published: it keeps its
  current manifest, whose descriptors expire on their own. The other channels publish. A
  channel is not published without one of its sources, because an entity of that source
  would then come from a source of lower priority with no sign of it.
- **A refused descriptor** is skipped (13.5.6); it does not fail its source.
- The log has a WARNING for each source that uses a body that is not its newest, with its
  `confirmed_at` and the time left, and an ERROR for each channel that is not published,
  with the cause.

#### 13.5.11 Memory and time

Measured with eduGAIN (95 MB, 10790 descriptors) under Fil-C:

| Work | Time with 2 CPUs | Peak |
| --- | --- | --- |
| Pass 1 and pass 2, no signature | 8 s | 0.99 GB |
| One RSA-2048 signature for each descriptor | 25 s more | |
| One ECDSA P-256 signature for each descriptor | 17 s more | |

- The host starts the commands with `FUGC_THRESHOLD_MULTIPLIER=1.05`. The collector of
  Fil-C starts a cycle when the heap grows by this factor; the default lets garbage of the
  canonicalisation in xmlsec raise the peak to 1.7 GB.
- **Stage A in parallel, within a memory budget.** One process of stage A reads one body.
  The host estimates its memory as 50 MiB + 11.5 bytes for each byte of the body (eduGAIN:
  about 1.1 GB), or 50 MiB for a body that has a verified directory, and starts a process
  only when the estimates of the processes that run fit in its budget (`verify_memory_mib`,
  default 1600 MiB). A body whose estimate is more than the budget runs alone. Thus a large
  feed runs alone, and small feeds run together around it.
- **Stage B in parallel, one process for each channel** (`channel_workers`, default 2). A
  process of stage B needs the memory of signing, about 150 to 250 MB.
- The job has a memory limit of 2 GiB and 2 CPUs. The memory limit is the cgroup limit of
  the container: the last protection, not the mechanism; the limits of 13.5.5 are the
  mechanism. `RLIMIT_AS` and `RLIMIT_DATA` are not used with the Fil-C runtime.
- With the reuse of 13.5.8, a run signs only the descriptors that changed or must be
  renewed: 39 for one hour of eduGAIN on 2026-12-05.

#### 13.5.12 Tests

`test/test_publish.py`, with feeds that the test makes and signs with test keys:

- The schema: `saml-glovebox schema publish-request` gives the bytes of the file; the examples of the
  schema agree with it; unknown members, a duplicate member, a channel source with no
  source, `signature` without a certificate, `configured` with one, a duration under one
  hour, and `republish_before_seconds` not smaller than `valid_for_seconds` give status 2.
- The command line: no option for the time; an option two times; an unknown option; a URL
  that is not a source.
- Stage A: a body is verified one time and refused one time; a new pinned certificate
  verifies again; stage B does not publish a body that stage A did not verify.
- Parallel runs: two processes of stage B for two channels with the same descriptors sign
  each descriptor one time; a held channel lock gives the status 3.
- Verification: a valid feed; a bad signature; a signature with a certificate that is not
  pinned; a signature of a child only; two references; an expired `validUntil`; a missing
  `validUntil` with `require_valid_until`; a too long validity; a nested group with an
  earlier `validUntil`. Each refusal fails the channels of the source.
- Limits: a body over each limit of 13.5.5, a NUL byte, a DOCTYPE across two chunks; a
  body whose bytes differ from its name; a body that changes between the passes.
- Selection: priorities, ties, omit lists, the omit list of a channel, a URL in two
  channels read one time.
- Changes: inherited `RegistrationInfo` and `PublicationPath`, removed signatures,
  comments and `cacheDuration`, `validUntil` from each of the four limits, `mdrpi` on and
  off, a descriptor over 1 MiB, a prefix that must change.
- Every published file passes `metadata.describe` and `response.verify` of a process with
  `metadata.trust: signed` and the publisher certificate.
- Failures: a source with no usable body keeps its channel; an older body is used when the
  newest is refused; `max_stale_seconds` ends the use of an old body.
- The JSON file of each entity: an IdP with each member, an SP with a discovery response,
  an entity with the two roles, an entity with no extension, values that do not have
  their form, the default index and the endpoints of other bindings, the definitions of
  `entity.schema.json` that are those of the descriptor schema, a manifest with no JSON
  file that the next run replaces, and the reuse of `entity-2.json` of a place.
- Output: the swap; a failure before the swap; the lock; the clean-up of manifests and of
  `store/`; a run with no XML work; the reuse of signed files, and a new signature when a
  limit becomes earlier or the signing inputs change.
- The key bytes are never on stderr.

#### 13.5.13 Not in the first version

- The fetcher, the TOML files and the deployment (CronJob, server, volume, alerts). They
  are in the host and in its configuration.
- An aggregate output (`md:EntitiesDescriptor`).
- A key in an HSM or an agent, as in 13.4.10.
- A search or a list endpoint. `manifest.json` lists the entities of a channel.

#### 13.5.14 Logos

A page that shows an identity provider shows its `mdui:Logo`: a URL on the host of the
entity, or the image itself as a base64 data URL (727 logos of eduGAIN on 2026-12-06). A
sample of 200 logo URLs of eduGAIN (2026-12-06) gave an error or no answer for 39 of them,
and a page would need a Content-Security-Policy that permits images of about 3800 hosts.
Thus the published descriptor names each logo by a **fixed URL on the server of the
release**, and a separate job of the host gets the image later.
Publication never waits for a logo, a logo never makes a new signature, and a logo that the host does not have yet is a placeholder. saml-glovebox fetches no
image and decodes no image, also no base64.

**The text of a logo** is the text of an `mdui:Logo` of `mdui:UIInfo` in `md:Extensions`
of an `md:IDPSSODescriptor` or `md:SPSSODescriptor`, with the white space at its two ends
removed. A logo has a **path** if its text is:

- an http or https URL with no white space, of at most 2048 bytes; or
- a data URL `data:<type>;base64,<data>` with the type `image/png`, `image/jpeg`,
  `image/gif`, `image/webp`, `image/svg+xml`, `image/x-icon` or
  `image/vnd.microsoft.icon` (in these lowercase letters, and `;base64` too), whose data is
  not empty and has only base64 characters (`A`–`Z`, `a`–`z`, `0`–`9`, `+`, `/`, `=`) and
  white space, of at most 1.5 MiB (the text with the white space at its two ends removed).
  Its text is taken with each white space character removed. The limit of one descriptor
  (1 MiB, 13.5.5) applies to the descriptor before change 7 too: a descriptor that a large
  data URL makes larger than 1 MiB is skipped.

The path is `<SHA-256 of the text, 64 hex>.png`. The same text gives the same path in each
descriptor, channel and release. A logo with another text has no path and does not change.

**Stage A** writes the texts of the logos of each descriptor that have a path in its line of
`entities.jsonl` (13.5.4), each text one time, in the order of the document.
`verified.json` has `"version": 3`; a verified directory of an earlier version is read
again.

**`assets_base_url`** of a channel is null, or an http or https URL of at most 1024 bytes
that ends with `/` and has no `?` and no `#`: the URL under which the server of the channel
answers `<path>` (for example
`https://mdq.example.org/channel/default/logos/9f2c…e1.png`).

**Stage B**, for a channel with `assets_base_url`:

- Change 7 (13.5.7) sets the text of each `mdui:Logo` that has a path to
  `assets_base_url` + path. Its attributes do not change. A data URL thus leaves the
  descriptor.
- **The place in the store.** A descriptor with at least one logo that has a path has the
  place `<descriptor hash>-<inputs key>-<logos key>`. The logos key is the first 16 digits
  of the SHA-256 of `assets_base_url`. A descriptor with no such logo keeps the place of
  13.5.9. Thus a channel with no `assets_base_url`, and a descriptor with no logo, sign what
  they signed before.
- **The digest of a selection** has the logos key after the descriptor hash, for a
  descriptor that has one.
- **A run with no work** (13.5.9) also needs `logos.base_url` of the current manifest equal
  to the `assets_base_url` of the channel, and so does the second check (an equal digest
  and no new signature): a channel whose base URL changes, also with no descriptor with a
  logo, gets a new manifest.
- **`logos.jsonl`** of a manifest has a line `[path, text]` for each logo with a path of the
  descriptors of the manifest, in the byte order of the paths, each path one time: the
  images manifest of the job that gets the images. A data URL is in it with its data.
- The entity file (13.5.9) is made from the signed file: its `logos` have the fixed URLs.
- The line of the entity in the `entities.jsonl` of a manifest has the logos key, so that
  the host can link a restored signed file into its place.

A channel with no `assets_base_url` has no change 7, no logos key and an empty
`logos.jsonl`.

Tests (`test/test_publish.py`): the texts of stage A (an IdP and an SP, two roles, a URL
with white space at its ends, a `javascript:` URL, a URL over 2048 bytes, a data URL of
each type, a data URL with white space in its base64, a data URL with a character that is
not base64, a data URL over 1.5 MiB, `data:image/png,` with no base64); a verified directory
of version 2 is verified again; `assets_base_url` with `?`, with no `/` at its end, or not
http(s) gives status 2; the rewrite of a URL and of a data URL to `assets_base_url` + path,
with the path the SHA-256 of the text; a logo with no path keeps its text; the signed file
verifies with the publisher certificate and the entity file has the fixed URL; a channel
with no `assets_base_url` has the places and the digest of a run without logos; a second
run with the same feed and base URL is current; a new `assets_base_url` signs again only
the descriptors with logos; `logos.jsonl` and `logos` of `manifest.json`.

## 14. Threat model

### 14.1 Trusted

| What | Why |
| --- | --- |
| The caller, and each request field that is not the message (`message`) | It is our code, in the same pod. A caller with a defect is a risk that the strict schema decreases, but the process does not defend against a hostile caller |
| The descriptor, the key files, the command line and the settings file | The operator writes them. Kubernetes secrets and config maps |
| The metadata directory, in `metadata.trust: source` mode | The caller writes it, with the bytes of a source that the caller selected. The process trusts that the content is true, and does not trust its form (section 9.5) |
| The clock | |
| `metadata.trust_certificate`, in `signed` mode | |

The obligations that this trust puts on the caller are in
[docs/assumptions-of-use.md](docs/assumptions-of-use.md): stderr, memory, rate, replay
reservation, the UI page, the typed result, the opaque message strings, and the metadata
source.

### 14.2 Hostile

| Input | Who controls it | Time bound | Memory bound |
| --- | --- | --- | --- |
| The message (`message`) | Any person on the internet, before authentication | The time limit of the caller, enforced with SIGKILL. Before it: the rules of 6.3, 6.4.1 and 6.7, which make the cost linear in a size that has a limit | 2 MiB of text, inflate stops at 2 MiB, element, attribute and depth limits before and after the parser, a memory limit from outside the process |
| The issuer in a message | The same | One file lookup. The process makes no request for it: the caller decides if it gets a file (section 9.3) | 1024 bytes |
| The form of a metadata file | The administrator of that entity, and the source of the caller | The same XML rules. 8 certificates for a role and use | 1 MiB |
| Certificates in metadata | The peer | Parsed by OpenSSL only. No chain is built, and no CRL, OCSP or AIA request is made | |

The process opens no socket. No input can make it use the network.

### 14.3 What an attacker can still do

- Stop one process with a message that causes a memory error in a library (status 133) or
  that makes the caller kill it at the time limit. The cost for the service is one new
  process. The log has the event. Many such messages are a denial of service that the
  ingress must limit by rate.
- Make the caller ask its metadata source for invented issuers. The caller must limit
  this (section 9.3).
- Add a false identity provider, if the attacker controls the metadata source of the
  caller or can write to the metadata directory, and the process runs with
  `metadata.trust: source` (section 9.5). The start refuses an implicit trust decision.
- Send a replay of a valid message, if the gate does not reserve the `replay` entries in
  the login transaction, or if it falls back to no reservation when the database fails.
- Give a wrong result if the process has a logic error. The tests of section 15 and the
  small interface are the defence.

### 14.4 Not in the model

- A hostile caller.
- Side channels by time on the private key operations, more than what OpenSSL does against
  them.
- The safety of the HTML form and of the redirect that the caller makes.

## 15. Tests and checks

### 15.1 The owner's rule for checks

Checks that work on the sources with no second build of the libraries by a different
compiler are the default. A check that needs such a build is not added without a decision
of the owner. Section 15.6 has the question.

### 15.2 Tests, in the Docker build, with the Fil-C executable

The `test-runtime` stage has only the executable, Python 3 (standard library only) and the
Debian `xmlsec1` package. The stage has no network. The `test` target has the stages
`test-core`, `test-saml`, `test-metadata`, `test-mutation` and `test-limits`. The stages
without limits run at the same time; `test-limits` waits for the others because it measures
time. The `test-unit` stage builds the C++ tests from `src/testing/` against the objects of
the executable and runs them directly. The final image copies the executable
from the `test` stage, so a build of the default target runs the tests and fails if one
fails. The `untested` target has the executable without the tests. The CI job `test` and
the release build the `test` target, and take the executable only after it passes.

| Test set | Content |
| --- | --- |
| Unit tests | The functions with no library state (time values, base64 and query string decoding, the SHA-1 file name, the markup count) have tests through the methods that use them and through the C++ tests of `src/testing/`, which call the functions directly. The C++ tests also cover the signature examination rules, the verification of the signed fixture messages, and the content parser rules for identifiers, attributes and child elements. Their message, metadata and key fixtures are files under `src/testing/fixtures/` embedded with `#embed`; table cases have a name |
| Protocol tests | Python sends lines to the process: each JSON-RPC error, a line of 4 MiB and one byte more, a line at each buffer boundary (the earlier work had a defect there), a field that the schema does not have, deep JSON, text that is not UTF-8, end of stdin in a line, a closed stdout, and a stdin read error |
| Rule tests | One test at least for each row of the tables in sections 6, 8 and 9 and each limit in section 11: a message at the limit passes, a message one over the limit is refused with the correct `detail` |
| Worst messages | The 42 messages of `test/verify-message.sh` of the earlier work, as JSON-RPC requests, each with a limit for time (500 ms) and for resident memory. New ones for inflate, the redirect signature, metadata and the JSON result |
| Signature wrapping | The eight known wrapping forms (a copy of the signed assertion with a changed sibling, in the response, in an extension, in the advice, in an attribute value), duplicate IDs, a comment in a name ID, a signature moved to a different element |
| Advisories | `test/test_advisories.py`: the hostile message of each published security advisory for the SAML implementations of other languages that has a message (signature wrapping, parser, canonicalization, keys, transforms, encryption, redirect binding, SAML checks, metadata). [docs/advisories.md](docs/advisories.md) has the table with the links |
| Independence | Messages that the Debian `xmlsec1` signs and encrypts are verified and decrypted by the process. Messages that the process makes are verified and decrypted by the Debian `xmlsec1`; an encrypted element is decrypted out of its message, as a service provider does, so it declares each namespace that is in scope at it. Thus the process and a different build must agree |
| Round trip | The JSON of a verified assertion, given to `response.create`, and verified again, gives the same JSON |
| Metadata | Files in a test directory: no file, an old file, an expired document, a document for a different entity, a file of more than 1 MiB, a file that breaks each XML rule, a file with no certificate for the role, more than 8 certificates, a name that is not the SHA-1. Each `metadata` error has the correct `cause` and `path`. A file that the test writes after a `missing` answer is used by the same request, sent again. With `metadata.trust: signed` and a trust certificate: a good and a bad signature. The start refuses no trust decision, signed with no certificate, and source with a certificate; certificates without the setting mean signed; `process.info` and the start log give the effective mode and count. With no `metadata.dir`: two processes give the same directory in `process.info`, and the process refuses a default directory that is a symbolic link, that a different user owns, or that other users can write. The directory is the same after the tests: the process wrote nothing |
| Start | Each code of the descriptor (section 13.1) at start: the form, the version, the protocol, the profiles of `conforms_to`, the certificates and law 1 of section 13.1.5. A key with no certificate, an encryption certificate with no key, a signing certificate with no key, a retired key that the descriptor has, a key that is too small: each one gives the action of section 13.2. Each setting as an option and in the file, the option over the file, an unknown option, an unknown field, a value out of range. `process.info` gives the entity ID, the endpoints, the certificates and the SHA-256 of the descriptor |
| Key files and memory | `test/test_key_files.py`, for each command that reads a private key: the permissions that give the warning, the symbolic links of a Kubernetes secret, a pipe, a directory, a file that does not exist, the maximum size, and no bytes of a key in the output of a correct run or of an error. A different process of the same user cannot open the memory of the process |
| Time limit | The process does not stop itself at a time limit: `test/test_time_limit.py` uses the production executable for the setting and for a blocked stdout write. `python/tests/test_saml_glovebox_transport.py` tests the caller timer that kills the process |
| Schema | Each example of `openrpc.json` is a real request in the tests. Each result of the tests is checked against the result schema |
| Mutation | A Python program changes test messages and requests at random with a fixed seed (bit changes, repeated parts, removed parts, swapped elements) and sends them for a fixed time. A process that stops with status 133, a response that is not JSON, or a result that breaks an invariant is a failure. An invariant: each assertion in a result has `covered_by` |
| PostgreSQL replay | `test/postgres/test_replay_postgres.py`: the canonical DDL against a real PostgreSQL 16 or later, idempotent install, `SECURITY INVOKER`, public revokes, exact millisecond expiry, conflict `P0001` with no partial set, rollback, concurrent one-winner, bad entries, namespace isolation, entry limit. It is outside the sealed `test` stage; CI runs it in the job `postgres` |

### 15.3 Traceability, mutation and the self-test

`docs/traceability.md` maps each rule and limit to the tests that exercise it. This is the
answer to "which rule has no test?"; a normal-build coverage report is not, because it
does not speak for the Fil-C artifact.

`test/test_mutation.py` is the black-box mutation test of the actual executable. The
`fuzz` CI job runs it with many more rounds on a schedule or by hand.
The job `test` runs all the tests on amd64 and on arm64, each on a machine of that
architecture. `saml-glovebox jsonrpc self-test` is the known-answer check of the Fil-C build.

### 15.4 Checks on the sources, with no second build

| Check | Tool |
| --- | --- |
| Warnings as errors in the Fil-C build | `-Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -Werror` |
| Format | `clang-format --dry-run -Werror` |
| Static analysis | The static analyzer of the Fil-C compiler (`fil++ --analyze`), `clang-tidy` with the checks of `.clang-tidy` and the include directories of the Fil-C compiler, and `cppcheck`, on the sources with the headers of the libraries. They read the code and compile nothing that runs |
| Schema | `docs/check-schema.py` |
| Python of the tests | `black` and `isort`, by hand |

`make lint` runs the checks, in the `lint` stage of the Dockerfile.

### 15.5 CI jobs

The workflows are in `.github/workflows/`.

| Workflow, job | When | What |
| --- | --- | --- |
| `test`, `test` | A pull request, and a push to `main` | The Docker build to the `test` stage, on amd64 and on arm64 |
| `test`, `lint` | The same | The `lint` stage: 15.4. Four parts at the same time, each with a quarter of the files |
| `test`, `postgres` | The same | The PostgreSQL replay tests against 16, 17 and 18, with the SQL from `saml-glovebox sql migrations` |
| `test`, `schema` | The same | `docs/check-schema.py` |
| `test`, `python` | The same | The tests of the Python SDK (`python/`), with the executable of the job `test` |
| `fuzz` | Each week, or by hand | The test stage with 100000 request mutations and 20000 message mutations |
| `analyze` | Each night, or by hand | The `analyze` stage: the static analyzer on all the files, with the analysis of the code of the templates. The job `lint` runs the analyzer without it |
| `update` | Each day, or by hand | A pull request for each new release of OpenSSL, libxml2, xmlsec, zlib, yyjson and Fil-C, after the check of the signature (libxml2: the published SHA-256; yyjson and Fil-C publish none) |
| `tag` | After `test` passes on `main` | The tag of the next patch version and the start of `release`, if the version of one of these libraries is not the one of the last release |
| `release` | A `v*` tag, or the workflow `tag` | The executable for amd64 and arm64, each with its tests, and a SHA-256 file |

### 15.6 Decision: checks that need a second build

Fil-C stops a memory error only when a test or a real message goes through the code with
the error. The earlier project built all libraries a second time with normal clang for
three more checks. For this project:

| Check | What it adds to Fil-C | Recommendation |
| --- | --- | --- |
| AddressSanitizer | Almost nothing: Fil-C finds the same errors, and more | Do not add |
| UndefinedBehaviorSanitizer | Integer overflow and wrong shifts in our code, which Fil-C does not report. Fil-C cannot link it | Do not add as a build. Use `-ftrapv`-like checks only if a review finds arithmetic on hostile values; the code uses checked helper functions for such arithmetic |
| LeakSanitizer | Memory that is not released. With Fil-C the collector releases it, so a leak is not a defect in production | Do not add |
| Coverage with a minimum (80 % of lines) | The try: `-fprofile-instr-generate` and `--coverage` compile with Fil-C 0.687, and the link fails, because the Fil-C distribution has no profile runtime library (`libclang_rt.profile.a`). A normal-build coverage report measures the test inputs, not the Fil-C artifact. | Not added. `docs/traceability.md` maps each rule to its tests instead; this answers the question that coverage would answer, without pretending a different compiler speaks for this one. |
| libFuzzer (coverage-guided) | Finds source-level inputs that the black-box mutation does not, because it sees which code an input reaches. It needs the sanitizer runtime and a second build of all libraries; it does not run the Fil-C artifact. | Not added now. The job `fuzz` runs the black-box mutation against the actual Fil-C executable. A libFuzzer build remains a possible source-level check, not evidence for the production binary. |

The owner accepts this baseline for the artifact: the exclusions above are deliberate, and
the arm64 executable has the same tests as the amd64 executable.

## 16. Not in this project

- The change of pysaml2 and SATOSA to use the executable. It is a later step: a new
  pysaml2 crypto backend is not sufficient, because pysaml2 parses XML itself. The
  integration replaces the parts of pysaml2 that read and write messages (`response.py`,
  `request.py`, `entity.py`, `sigver.py`, `mdstore.py`) with calls to this interface, or
  SATOSA front ends and back ends call the interface directly.
- A sandbox for the process (seccomp, Landlock, no network, a read-only file system). The
  process needs no network and writes no file, so a strict sandbox is possible. It is a
  good addition, in the deployment.
- The code of the caller that gets metadata files and limits its requests (section 9.3).
- The replay reservation itself (section 6.6). The process reports the entries and the
  contract; the gate owns the PostgreSQL connection, the transaction that accepts the login
  and reserves the keys together, the migration run, and the fail-closed decision. There is
  no database client in the process.
- The Redis replay backend. The contract has a `dialect` field and the slots for a script
  version and checksum, but this version has no Redis code, no Lua artifact and no
  hiredis.

## 17. Implementation steps

The steps are the sequence of the work. Each step builds and has its tests. One merge
request has all the steps.

| Step | Content |
| --- | --- |
| 1 | This specification and `openrpc.json`. Review of the interface |
| 2 | The build: Dockerfile with the Fil-C toolchain, the libraries with checksums (and zlib), an executable with `--version`, the `test` stage, the CI job `test` |
| 3 | The request loop: lines, limits, JSON-RPC errors, the log, `rpc.discover`. Protocol tests, time limit tests and the mutation test for requests |
| 4 | The start: the descriptor, the pairing of keys and certificates, the settings as options and as a file, with the schema of the file, `--check`, `process.info` |
| 5 | The verification of a `Response`, first part: decoding, the XML rules, the signature rules and the policy, the issuer rules, with the certificates from the metadata directory and the `metadata` error with `path`. The method `response.verify` is not in the executable until step 7, because a result with no SAML checks must not be given to a caller: the C++ tests call the verification functions directly. Rule tests, worst messages, wrapping tests |
| 6 | Decryption with its rules and tests |
| 7 | The JSON shape of the content, the SAML checks, and the method `response.verify` |
| 8 | `authn_request.decode` and the logout `verify` methods: inflate and the query signature |
| 9 | The rest of the metadata rules: the maximum age, `validUntil`, endpoints and flags, the optional metadata signature |
| 10 | `authn_request.create` and the signature of outgoing messages |
| 11 | `response.create` with encryption, the logout methods |
| 12 | The CI job `lint`, the traceability and self-test, the arm64 tests, the fuzz job, the release job |
| 13 | The offline `sign-metadata` subcommand of section 13.4: the descriptor of section 13.1, the signature method of the key, `conforms_to`, stdout output and the tests |
| 14 (done) | The PostgreSQL replay contract of section 6.6: `replay` and `replay_contract` in `response.verify`, `replay` in `process.info`, the immutable embedded DDL with `saml-glovebox sql migrations` and `saml-glovebox sql schema-version`, and the contract tests. The DDL and function are tested against PostgreSQL 16, 17 and 18, including concurrent separate processes. The gate's login transaction and connection-failure integration remain acceptance gates of the deployment |
| 15 (done) | `saml-glovebox feed verify` and `saml-glovebox publish` of section 13.5: the request and its embedded schema, the two passes with the limits of the read callback, the verified directories, the locks for parallel runs, the selection, the changes, the signature and its reuse, the output directory, `manifest.json`, and the tests |
| Later | Redis replay (section 6.6), a Lua script and CLI with the same entries and a different contract |
| Later | Integration in pysaml2 and SATOSA (section 16) |

## 18. Rules of the earlier work that changed

Each rule of the hand-over notes is in this document. These are different, with the cause:

| Earlier | Here | Cause |
| --- | --- | --- |
| An assertion with a bad signature is removed, the rest is given | The message is refused | Section 6.4.3 |
| The result has the XML document and a document for each removed element | JSON data only. `removed` has names and reasons | The caller must not parse XML |
| `--metadata-role any` is the default | The role of the peer is always the role that the local entity does not have | Closes a known gap |
| Certificates are command options (`--cert`) | Certificates come only from the metadata directory | One source of trust. A request cannot give a certificate |
| One process can serve each entity | One process serves one local entity in one role | The methods need no entity, endpoint, audience or policy parameter |
| `--id-attr`, `--huge`, `--decrypt NAME` | Not present | Not necessary for SAML 2.0. Fewer options, fewer wrong settings |
| Limits are command options | Limits are settings, with ranges: command line options that a JSON file can also give | A request must not change a limit |
| The caller writes the metadata file for `missing`, `stale` and `expired` | The same, and the error has the absolute path of the file | The caller handles the file as bytes and does not parse it. The process uses no network |
| Environment variables for limits in the Python backend | Settings | One place. The process names the field for a bad value |
| The certificates of the local side are command options | The descriptor of the local entity is the configuration | The process and the published metadata cannot be different |
