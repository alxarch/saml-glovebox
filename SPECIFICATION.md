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
- Each message has one time limit. A process that goes over the limit stops.
- The process uses no network. It writes no file.
- The result is data that a signature covers, as JSON. The caller cannot read a value that
  no signature covers and think that it is verified. The result of `response.verify` has
  only signed data. The result of `authn_request.decode` has a signed or an unsigned shape,
  and only the signed shape has an identity field.

`projects/xmlsec1-filc` stays the `xmlsec1` command compiled with Fil-C. This project does
not use it and does not change it.

## 2. Terms

| Term | Meaning |
| --- | --- |
| Caller | The program that starts `saml-glovebox` and writes requests to its stdin. It is trusted |
| Message | One SAML protocol message: `Response`, `AuthnRequest`, `LogoutRequest` or `LogoutResponse` |
| Peer | The entity that sent a message, or that gets a message |
| Local entity | The one entity that a process serves, in one role (`sp` or `idp`). Its metadata document, the descriptor, tells the process its entity ID, endpoints and certificates |
| Descriptor | The `md:EntityDescriptor` of the local entity: the document that the operator publishes to peers and federations |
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
saml-glovebox --descriptor FILE --key FILE [--key FILE ...]
             [--role sp|idp] [--retired-key FILE ...]
             [--settings FILE] [--SETTING VALUE ...]
saml-glovebox --check --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox --self-test --descriptor FILE --key FILE --metadata-trust signed|source ...
saml-glovebox metadata sign --descriptor-json FILE --key FILE
                     --valid-until TIME --out FILE [--force]
saml-glovebox metadata schema
saml-glovebox --help
saml-glovebox --version
saml-glovebox --schema
saml-glovebox --settings-schema
```

**TODO:** The `metadata sign` command and its JSON schema are planned in section 13.4 and
are not implemented. The runtime still reads the XML descriptor (section 13.1); it does not
read JSON.

One process serves one local entity in one role. The descriptor of that entity is the
configuration of the process: the same file that the operator publishes as the metadata of
the entity. The process reads from it the entity ID, the role, the endpoints, the
certificates and the signature flags. Thus the process and the published metadata cannot
be different. Section 13 has the rules.

All that does not change between requests comes from the descriptor, the key files and the
settings (command line options, which a JSON file can also give). A request has only the data of one login. Thus a method has few parameters,
and a caller cannot give a wrong audience or a wrong endpoint.

`--schema` writes the OpenRPC document of the interface, the bytes of
[openrpc.json](openrpc.json), and stops. The build puts the file in the executable, so an
executable always has the schema of its own interface. The method `rpc.discover`, the
service discovery method of OpenRPC, gives the same document as its result.

The process reads the files at start. An error stops the process with status 2 and one
line on stderr that names the file and the cause. `--check` does the same checks and stops
with status 0 or 2. `--self-test` also verifies a fixed known-answer XML signature with the
libraries of the build, and signs and verifies a small message with the local key; it stops
with status 2 on a failure. After the start the process reads none of these files again. To change
the descriptor, a key or a setting, the caller starts new processes and stops the old
ones.

### 4.2 Transport

- JSON-RPC 2.0 on stdin and stdout. UTF-8.
- One request is one line: one JSON object and a line feed. One response is one line. The
  JSON text has no line feed in it.
- The process handles one request at a time, in the order of the lines. It writes the
  response before it reads the next request.
- A request line can have 4 MiB. A response line can have 8 MiB. For a longer request line
  the process reads to the next line feed, discards the line, and answers with the error
  `limit` and the ID `null`.
- A batch (a JSON array) is refused with `invalid_request`. A request with no `id` is
  refused with `invalid_request` and the ID `null`. This is different from JSON-RPC 2.0,
  which gives no answer to a notification: here each line gets one answer, so the caller
  cannot wait for an answer that does not come.
- `params` is an object. Parameters by position are refused.
- A parameter that the schema does not have is refused with `invalid_params`. A wrong name
  of a security parameter must not be ignored.
- stderr has log lines, one JSON object for each line (section 12.3). The caller must
  read stderr, or send it to a file. If stderr is a pipe that no one reads, the pipe
  becomes full. During a request the watchdog covers that log write (section 4.3); a
  start or stop log line has no request deadline, so the caller's timer is the
  protection.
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

A second thread, the watchdog, has the deadline. The deadline covers the request work,
the write of the response, and the request log line. If the work is not complete at the
deadline, the watchdog calls `_exit(70)`. A response that was already partly written can
be cut; the exit status tells the caller what happened. The measured probe shows that
this stops a loop with no end and a write to a pipe that no one reads.

The time waiting for the next request line is not in the deadline: an idle process is
not a slow request. Start and stop log lines are also outside it; the caller's timer is
their protection.

The process does not continue after a time limit, because its state after a hostile message
is not known. The caller starts a new process.

The process uses no network, so no request waits for a different service. The longest time
of a request is the time limit.

### 4.4 How the caller detects a dead or stuck process

- Dead: stdout gives end-of-file, or the process has an exit status. Status 70 is the time
  limit. Status 133 is a Fil-C safety error or an exception that no code catches. Status
  1 is an I/O failure: stdout is closed, or stdin could not be read. The caller reports
  an error for the request in progress and starts a new process. The caller does not
  send the same message again automatically.
- Stuck: the caller has its own timer for each request: `limits.request_ms` from
  `process.info`, plus a margin of 250 ms. After that time the caller sends SIGKILL. This
  timer is the second protection, for a watchdog that fails.
- A response with an ID that is not the ID of the request is a protocol error: the caller
  stops the process.

### 4.5 Processes of the caller

A process can do one request and stop, or do many requests. The process stops at the end
of stdin, after the response of the last line.

- The caller in this repository (satosa-serve) starts one process for each request: it
  writes one line, closes stdin, and reads the response. The start takes about 10 ms and
  25 MB, plus the time to read the keys. Thus no state of one message is in the process for
  the next message, and a hostile message stops only its own process.
- The caller limits the processes that run at the same time, for example with a number of
  `flock` slots that all its threads and workers share. A good value is the number of CPU
  cores that the service can use. The work is CPU work in one thread.
- A request that waits for a slot is not in the time limit of the process. The caller must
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
2. The time limit.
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
| `rpc.discover` | each | | The OpenRPC document of this interface, as `saml-glovebox --schema` writes it |
| `process.info` | each | | Version, the effective limits, the local entity with its certificates and endpoints |
| `response.verify` | `sp` | `message`* (only HTTP-POST), `require`* | Verify and decrypt a `Response`. Do the SAML checks. Give the verified content as JSON |
| `authn_request.decode` | `idp` | `message`* | Decode an `AuthnRequest` |
| `logout_request.verify` | each | `message`*, `issuer`* | Verify the `LogoutRequest` of a peer |
| `logout_response.verify` | each | `message`*, `request_id`*, `issuer`* | Verify the `LogoutResponse` of a peer to a logout request of the caller |
| `authn_request.create` | `sp` | `idp`*, `binding`, `relay_state`, `options` | Build an `AuthnRequest`, sign it if necessary, encode it |
| `response.create` | `idp` | `sp`*, `destination`, `in_response_to`, `status`, `assertions`, `extensions` | Build a `Response` with zero or more assertions, sign, encrypt if the configuration says so, encode |
| `logout_request.create` | each | `peer`*, `name_id`*, `session_indexes`, `reason`, `binding`, `relay_state` | Build, sign and encode a `LogoutRequest` |
| `logout_response.create` | each | `peer`*, `in_response_to`*, `status`, `binding`, `relay_state` | Build, sign and encode a `LogoutResponse` |
| `metadata.describe` | each | `entity`*, `role`, `extension_names` | The facts of the metadata file of a peer that the verification does not return, as JSON (section 9.8) |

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
| `XML_PARSE_NONET` is on, and no entity loader is installed | The parser must not open a file or a URL |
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
  an attribute value (a QName) uses, if the `PrefixList` of the transform does not have
  the prefix. This is so also for a declaration in the signed element: the canonical form
  has a declaration only where an element or attribute name uses the prefix. An attacker
  could change such a declaration and not break the signature. The process resolves one
  such prefix: the `xsi:type` of an attribute value. It gives the type only if a verified
  signature on the value or on an element around it has the prefix in the `PrefixList` of
  its reference (`#default` for a type with no prefix). Then the canonical form has the
  declaration that is in scope. If not, the value is given as text with no type.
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
| Not more than 2 transforms. Only enveloped-signature and exclusive canonicalization (with or without comments). A transform and `CanonicalizationMethod` can have only one `InclusiveNamespaces` child, with not more than 64 prefixes in its `PrefixList`. `SignatureMethod` and `DigestMethod` have no child element | 200 transforms in 50 KB: 1 s and 804 MB. XPath transforms that select a part of the element |
| The canonicalization of `SignedInfo` is exclusive | Inclusive canonicalization: 9.6 s. A `PrefixList` is examined for each element: 10000 prefixes and 9000 elements took more than 5 s |
| The signature algorithm and the digest algorithm are in the permitted lists (section 10) | Weak algorithms. HMAC, where the "key" would be public data |
| An RSA-PSS signature method has no child, or one `pss:RSAPSSParams` (RFC 9231 namespace) whose present parameters are the ones that its URI means: the same digest, MGF1 with that digest, the salt length of the digest, and the trailer field 1. Every parameter is optional and takes that default when absent. Another method has no child | A PSS parameter set that differs from the one that the algorithm URI describes, and a parameter that makes xmlsec do more work |
| An element with two signature children is not verified | Which signature counts is not clear |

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
- Not more than 4 levels of signed elements in signed elements. Not more than 64 signatures
  and encrypted elements in one message. (Signed elements in signed elements with many
  certificates: 14 s.)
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
  kept for interoperability with identity providers that sign only the response. Glovebox's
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

Not in the process: replay detection. It needs state that all processes and all pods share.
The result has the ID of each assertion and its times: `issuer`, `id`, the
`Conditions.NotOnOrAfter` when present, and the accepted
`SubjectConfirmationData.NotOnOrAfter`. The caller must keep the key
`(issuer, assertion ID)` until the earliest of those expirations, and refuse a key that it
has seen. The shared cache must use an atomic check-and-set, because a check followed by a
separate insert lets two concurrent replays both pass. The caller must refuse the login if
the cache is unavailable. The root maximum age bounds the message; it is not the replay
control for an assertion inside a fresh root.

### 6.7 Encrypted elements

The elements that can be decrypted are `EncryptedAssertion`, `EncryptedID`,
`NewEncryptedID` and `EncryptedAttribute`, in the SAML namespaces.

| Rule | Stops |
| --- | --- |
| The element has only the XML Encryption and XML Signature element names of an allow-list (`EncryptedData`, `EncryptedKey`, `EncryptionMethod`, `CipherData`, `CipherValue`, `KeyInfo` and the names in it, `ReferenceList`, `DataReference`, `KeyReference`, `RetrievalMethod`, `MGF`, `DigestMethod`, `OAEPparams`, `KeySize`, `CarriedKeyName`) | `xenc:CipherReference` with XPointer: 19 s. Transforms |
| `RetrievalMethod`, `DataReference` and `KeyReference` have a URI that is `#` and an ID of letters, digits, `_`, `-`, `.`, and no children. The ID must be the ID of an `EncryptedKey` (for `DataReference`: of the `EncryptedData`) in the same encrypted element. The process then puts each encrypted key in the `KeyInfo` of the encrypted data and removes the `RetrievalMethod`, so xmlsec follows no reference | References that make xmlsec look in other parts of the document or outside it |
| The `KeyInfo` of the `EncryptedData` has only `EncryptedKey` elements or one `RetrievalMethod` to one. The encrypted element has one `EncryptedData`, encrypted keys, and no other child. Encrypted data with no encrypted key is not decrypted. The content of the `KeyInfo` of an `EncryptedKey` is not used to select a key | This closes the gap "KeyInfo of encrypted data is not restricted to an encrypted key for our key" |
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
  decrypts only elements that a verified signature covers. Then an attacker cannot send a
  changed ciphertext. It is off by default because many identity providers sign the
  assertion in the encrypted data and not the response.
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
fingerprint of the certificate), `removed`, `not_decrypted`, and `metadata` (the path and
the age of the metadata file that was used).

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
| `DecodedAuthnRequest` | `signed_request`: the request has a verified signature in the XML or of the query string; it has every field, including the subject name ID | `unsigned_request`: the usual case; the facts only, with no identity field |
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
- Attributes of SAML core elements that the schema does not name. An attribute of an
  unknown namespace on a core element is dropped. A request cannot set one.
- `AuthzDecisionStatement`, `SubjectConfirmation` methods other than bearer with key data
  (holder-of-key `KeyInfo` is not given), `BaseID` and other abstract extension types. An
  assertion that has one is given without it, and `dropped` names the element. `dropped`
  tells the caller that the JSON is not the full assertion.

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
  again, and verifies the XML signatures with its own rules of section 6.4. A POST message
  that the process would refuse is not given to the caller.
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

**TODO:** The process does not build the metadata of the local entity. It reads it: the
descriptor is an input at start (section 13). A metadata document that is useful in a
federation has many extensions, and that content does not belong in the request loop. The
operator writes the descriptor, with each extension that a federation needs, and the
caller serves the same file as bytes. `process.info` gives the SHA-256 of the descriptor
file, so that the caller can check that it serves the file that the process uses.

Section 13.4 plans an offline `saml-glovebox metadata sign` command that builds that XML file
from a JSON source, signs it and checks it. The command is not in this version. When it
exists, the XML descriptor remains the input of the process: the JSON source is not read
at start, so the bytes that the process consumes are the bytes that were signed and
published.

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
- The caller must write a file under a temporary name in the same directory (a name that
  does not end in `.xml`) and rename it. Then a process never reads a part of a file.
- The process reads the file again for each request (a small file takes less than 1 ms to
  parse). It keeps no copy between requests, so a new file is used by the next request of
  each process, and no process must start again.
- The process does not read a metadata aggregate (`EntitiesDescriptor`): an aggregate of a
  federation is tens of megabytes, which is against each limit here. The source of the
  caller must give one document for one entity, as an MDQ service does
  (`projects/mdstore` is one).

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
- The root is `md:EntityDescriptor` and its `entityID` is equal to the entity ID that was
  asked for, byte for byte. Thus a source that gives the document of a different entity
  cannot put it in the place of this one.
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
  sufficient to add a peer.
- `metadata.trust: source` (necessary when the source does not sign, as `projects/mdstore`
  does): the certificates of a peer are trusted because the caller wrote the file, and the
  caller is trusted. The caller is responsible for the source: an HTTPS connection that it
  verifies, or a service in the same cluster. The process defends against metadata that is
  wrong in form (the XML rules, the entity ID check), and not against metadata that a false
  source gives. Thus the metadata source is in the trusted computing base in this mode.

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
| `invalid` | The file is not the metadata of the entity, or breaks an XML rule or a limit | Refuse. Tell the operator: the source gives a bad document |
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
- The paths of key files in a result. (The log at start has the paths.)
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
(the issuer) is limited to 256 bytes and is a JSON string, so it cannot make a new log
line.

| Event | Level | When | Fields |
| --- | --- | --- | --- |
| `start` | `info` | The process reads requests | `version`, `request_ms`, `metadata_trust`, `metadata_trust_certificates` |
| `request` | `info`, or `warning` for an error | One response is written | `id`, `method`, `code`, `ms` |
| `stop` | `info` | The end of stdin, a stdin read error, or stdout is closed | `cause`: `end of stdin`, `stdin error` or `stdout is closed` |
| `max_requests` | `info` | The process wrote the response of its last request (section 4.5) and stops with status 0 | `requests` |

## 13. Configuration: the descriptor, the keys and the settings

### 13.1 The descriptor

`--descriptor FILE` names the `md:EntityDescriptor` of the local entity. It is the file
that the operator publishes. The process reads from it what it reads from the metadata of
a peer (section 9.6), for the role of the local entity:

**TODO:** The descriptor is currently written by hand as XML. Section 13.4 plans a JSON
descriptor and the offline `metadata sign` command that validates the JSON, builds the
XML, signs it and writes it atomically. The process does not read the JSON. Until that
command exists, `--descriptor` remains the only configuration input.

| From the descriptor | Use |
| --- | --- |
| `entityID` | The issuer of outgoing messages. The audience that an assertion must have |
| The role descriptor | The role: `sp` for `SPSSODescriptor`, `idp` for `IDPSSODescriptor` |
| `AssertionConsumerService`, `SingleSignOnService`, `SingleLogoutService` | `Destination` and `Recipient` of an incoming message must be one of them. The assertion consumer service of an outgoing `AuthnRequest` |
| `KeyDescriptor` certificates | Paired with the private keys (13.2) |
| `AuthnRequestsSigned`, `WantAssertionsSigned`, `WantAuthnRequestsSigned` | What the process signs and what it needs signed (6.4.4, 8.3) |

- All other content is ignored: the organization, contacts, UI information, entity
  attributes and each other extension. The operator can have them in the file.
- The XML rules and limits of section 6.3 apply (1 MiB). The file is trusted in its
  content, but the same parser code reads it.
- If the descriptor has the two role descriptors, `--role` is necessary. If it has one,
  `--role` is not necessary, and a different value is an error.
- Only endpoints with the HTTP-POST and HTTP-Redirect bindings are used. Others are
  ignored. A role with no usable endpoint is an error.
- `validUntil`, `cacheDuration` and a signature of the descriptor are not examined: the
  file is configuration that the operator wrote. A federation can have signed it.

### 13.2 Keys and certificates must agree

| At start | Action |
| --- | --- |
| A `--key` whose public key is in no certificate of the role descriptor | Error. The process would use a key that the peers do not know |
| An encryption certificate (the use `encryption`, or no use) with no key | Error. A peer would encrypt for a key that the process does not have |
| A signing certificate with no key | Permitted, with a log line. It is the usual state for the new certificate at the start of a rotation, before the key is deployed. One signing certificate at least must have a key |
| `signature.rsa_padding=pss` and a signing key that is not RSA | Error. PSS describes an RSA signature; an ECDSA key cannot make one |
| A `--retired-key` whose public key is in a certificate of the descriptor | Error. A retired key is one that the descriptor does not have |

`--retired-key FILE` names a private key that is used only to decrypt, and that no
certificate of the descriptor has. It is for the time after an encryption certificate left
the descriptor: peers with old metadata encrypt for that certificate for some time. The
operator removes the option when that time is over.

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
- The descriptor, the keys and the role are settings too: `descriptor`, `key` (a list),
  `retired_key` (a list) and `role` in the file are the same as `--descriptor`, `--key`,
  `--retired-key` and `--role`. Thus one file can have the full configuration, and a
  process can start with no file.
- The trust decision is not implicit: `metadata.trust` is `signed` or `source`. A trust
  certificate without the setting means `signed`; no certificate and no setting is a start
  error. `source` with a trust certificate is a start error. The process refuses an option
  and a field that it does not know, a value of a wrong type, and a value out of its range.
  The error names the option or the field.
- One table in the code defines each setting: its name, type, default and range. The
  options, the file and `--help` come from that table, so they cannot be different.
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
`saml-glovebox --settings-schema` writes it from the table of the settings, and a test
checks that the file of the repository is the same. A setting is added to the table in the
step that first uses it: the table has no setting that does nothing.

A deployment that makes entities at run time (for example one virtual identity provider
for each community) writes one descriptor for each entity and starts a pool for it. No
method has a parameter that changes the entity.

### 13.4 Metadata generation and signing (TODO)

**TODO:** This section is a plan. The `metadata sign` command, the JSON descriptor, the
JSON Schema and the tests below do not exist yet. The runtime continues to read the XML
descriptor of section 13.1.

#### 13.4.1 The decision: JSON source, signed XML artifact

The XML descriptor remains the file that the process reads and the caller publishes. The
operator writes a JSON descriptor; the offline command

```
saml-glovebox metadata sign
```

validates the JSON, builds the `md:EntityDescriptor`, signs it, verifies the result, and
writes the XML atomically. The process then reads that XML with `--descriptor`, so
`process.info`'s SHA-256 identifies exactly the bytes that were signed and published.

The runtime will not read JSON directly. Building and signing in the daemon would put the
metadata signing key in the request loop, and would make the published bytes and the
consumed bytes two artifacts. The offline command keeps one signed artifact and one place
where the signing key is used. Two alternatives were considered and rejected:

- **JSON at start, XML built in memory.** The process would consume a document that is
  not the signed file the peers fetch. Either the process signs at start (a key in the
  request loop and a side effect at start), or the published metadata is unsigned or
  generated elsewhere. The first is a larger attack surface; the second breaks the
  identity between consumed and published bytes.
- **Hand-written XML plus `--check` forever.** This is the current state. It validates a
  file that already exists, but it cannot produce the signature, `validUntil`, the
  `alg:` extension or the eIDAS extensions, and a hand edit can add content that no rule
  checks.

This does not replace section 13.1: it replaces hand-editing the XML with a checked
generator. The operator still decides the entity ID, the endpoints, the certificates and
the extensions. The generator refuses content it cannot represent instead of dropping it.

#### 13.4.2 The command line

```
saml-glovebox metadata sign --descriptor-json FILE --key FILE
                     --valid-until TIME --out FILE [--force]
saml-glovebox metadata schema
saml-glovebox metadata sign --help
```

| Option | Meaning |
| --- | --- |
| `--descriptor-json FILE` | The JSON descriptor. One file, required |
| `--key FILE` | The private key that signs the metadata. One file, required |
| `--valid-until TIME` | The `validUntil` attribute, as an absolute UTC time. Required |
| `--out FILE` | The output XML file. Required. No stdout |
| `--force` | Replace an existing `--out` file, atomically. Without it, an existing file is an error |

`TIME` has the form `2030-01-01T00:00:00Z`. An offset other than `Z`, a date without a
time, a time in the past and a time more than 366 days after the start are errors. The
exact margin and the maximum are TODO. `validUntil` must not be after the `notAfter` of
any certificate that the descriptor embeds: metadata must not publish a key after its
certificate has expired.

The profile is a required `"profile"` member of the JSON descriptor, not a command line
option. It selects the metadata rules and the signature algorithm (13.4.6). Keeping it in
the JSON means there is one source, the embedded schema can state the profile-conditional
requirements (13.4.8), and a flag cannot disagree with the descriptor. The daemon's own
profile setting keeps its existing default and is not read by this command.

`--force` replaces an existing output file; it does not bypass any check. The command
still validates the JSON, the profile, the key and the certificate, and still writes and
verifies the full document before the rename.

`metadata sign` does no JSON-RPC work: it reads no stdin and writes no stdout. The
successful result is the output file and one log line on stderr. This keeps the command
usable in a build or release job and keeps XML and key material out of a pipe.

The exit status is 0 on success, 2 for a refused input (JSON, profile, key, certificate,
time, or an existing output without `--force`), 1 for an I/O failure, and 133 for an
unexpected error, as at start (section 4.1). stdout is empty in each case. The log line
names the output path, its SHA-256, the profile and `validUntil`; it never contains key
bytes or other private key material.

#### 13.4.3 What is JSON, what is a flag, what is a file

| Input | Form | Why |
| --- | --- | --- |
| Profile, entity ID, role, endpoints, flags, scopes, certificates (file references), eIDAS extensions, organization, contacts, UI information, entity attributes, algorithm support | JSON file | Structured, reviewed and version-controlled; one schema; no shell quoting; unknown fields can be refused; large content does not belong in `argv` |
| Signing private key | `--key FILE` | Secret material never in JSON, `argv`, an environment variable or a log. One file, read once |
| Certificate files | `"file"` paths inside the JSON | Certificates are public metadata content. Their order and `use` belong to the descriptor; one source of truth. No `--cert` flag and no inline PEM |
| `validUntil` | `--valid-until` | An issuance parameter: it changes at every reissue and must not be copied from an old descriptor. It is not entity identity |
| Output | `--out` | The atomic write target. A pipe cannot be atomic |
| Overwrite | `--force` | The only destructive action, explicit |

Rules for the JSON file:

- It is strict JSON, UTF-8, no comments, no duplicate members, no trailing data. The
  parser and the schema refuse unknown members, wrong types, out-of-range values and
  duplicate list entries.
- The file has `"version": 1`. A different version is an error. This is how a later
  shape is added without guessing.
- `"profile"` is required and is `web_sso`, `saml2int` or `eidas`. The schema's
  conditionals and the command follow this member, not a command line option.
- `entity_id` is an absolute `https://` URL for `eidas`; the other profiles follow their
  own metadata rules.
- A certificate entry names exactly one certificate file. The file may be PEM or DER; the
  command refuses a file that is not exactly one certificate. Inline PEM in JSON is not
  accepted, because it duplicates the file, bloats review diffs and hides rotation.
- A path in the JSON is relative to the directory of the JSON file, as with the settings
  file (section 13.3). An absolute path is accepted. The command opens the path once.
- The key file must be a regular file. The command warns if it is readable by group or
  other; a strict mode is TODO. The key is read once, used, and not written to a log. A
  passphrase, an HSM and key zeroization are TODO.
- Every text value has a maximum length and every list has a maximum count. The JSON file
  has the same 1 MiB limit as the descriptor (section 6.3). Limits are TODO.
- There is no arbitrary XML fragment member. An extension that the schema does not model
  is an error, not something that is quietly dropped. A reviewed opaque-extension escape
  hatch is TODO and is not part of the first version.

A draft shape for an eIDAS SP:

```json
{
  "version": 1,
  "profile": "eidas",
  "entity_id": "https://sp.example.org/metadata",
  "role": {
    "type": "sp",
    "authn_requests_signed": true,
    "want_assertions_signed": true,
    "endpoints": [
      {"type": "assertion_consumer_service", "binding": "post",
       "location": "https://sp.example.org/acs", "default": true},
      {"type": "single_logout_service", "binding": "redirect",
       "location": "https://sp.example.org/slo"}
    ],
    "certificates": [
      {"file": "certs/sp-signing-2026.pem", "use": "signing"},
      {"file": "certs/sp-encryption-2026.pem", "use": "encryption"}
    ],
    "eidas": {"sp_type": "public", "node_country": "SE"}
  },
  "organization": {
    "names": [{"lang": "en", "value": "Example SP"}],
    "display_names": [{"lang": "en", "value": "Example SP"}],
    "urls": [{"lang": "en", "value": "https://sp.example.org/"}]
  },
  "contacts": [
    {"type": "technical", "email": ["ops@example.org"]}
  ],
  "algorithms": {
    "digest": ["sha256"],
    "signing": [{"method": "rsa-pss-sha256", "min_key_size": 3072}],
    "encryption": [{"method": "aes256-gcm"}],
    "key_transport": [{"method": "rsa-oaep-sha256"}]
  }
}
```

The exact member names, the IdP shape and the attribute/`AttributeConsumingService`
model are TODO. The example is a draft, not a stable interface.

#### 13.4.4 Checks before any XML exists

The command refuses, with status 2, before it writes anything:

- a JSON member that the schema does not have, a duplicate member, a wrong type, a value
  out of range, or a list entry twice;
- a missing `"profile"`, a profile outside `web_sso`, `saml2int` and `eidas`, an `eidas`
  member with a non-eIDAS profile, or an eIDAS profile without the `eidas` member;
- an entity ID that the profile refuses, a role that does not match the profile, an
  endpoint without a supported binding, a role with no usable endpoint;
- a certificate file that is not one certificate, is not yet valid, is expired, or has a
  `notAfter` before `validUntil`;
- a private key that does not match exactly one signing certificate of the descriptor;
  zero matches and more than one match are both errors;
- a signing key that the profile refuses: for eIDAS, RSA-PSS/ECDSA, RSA at least 3072
  bits, or a local EC key of P-384/P-521, never P-256;
- eIDAS signing and encryption certificates whose public keys are the same key;
- for eIDAS, a missing `eidas:NodeCountry`, a missing `eidas:SPType` for an SP, a missing
  `algorithms` member, an entityID that is not HTTPS, a `KeyDescriptor` without `use`, or
  an `alg:` advertisement outside the allowed algorithm set;
- an `alg:` or `supported-encryption-algorithms` value that the profile refuses or the
  build cannot actually use. For eIDAS, this includes SHA-1, RSA PKCS #1 v1.5, AES-CBC
  and another algorithm that the eIDAS message rules refuse.

The profile metadata rules of sections 6 and 13.1 are reused, not reimplemented as a
second list. Where a check needs the local role and the settings, the metadata-only part is
factored out so that the start path and the sign path call the same function.

#### 13.4.5 Build, sign, verify, write

1. Read the JSON with the limits and the strict parser.
2. Check the JSON and the profile (13.4.4).
3. Read the key and the certificate files once.
4. Build the XML in memory. Namespace prefixes and attribute order are fixed. There is no
   generated ID and no timestamp other than `validUntil`. List order is the JSON order,
   except where SAML requires an order.
5. Parse the built XML with the same descriptor parser that the start uses, and run the
   metadata rules. This catches a builder that wrote XML the reader cannot read.
6. Sign the root with the algorithm that section 13.4.6 derives from the profile and the
   key. The signature is enveloped, with one reference to the root, exclusive
   canonicalization and a SHA-256 digest. `KeyInfo` has the signing certificate.
7. Verify the signature with that certificate before writing. A build that cannot verify
   its own output is a failure, not a warning.
8. Write to a temporary file in the directory of `--out`, with `O_CREAT|O_EXCL` and mode
   0644, `fsync` it, rename it over `--out` (or fail if it exists and `--force` is not
   given), and `fsync` the directory. On any failure, remove the temporary file and leave
   the old output unchanged.

The command does not call the start path of section 4.1: it reads no settings, builds no
request loop and does not pair keys with the local descriptor. It starts the crypto
libraries, validates, signs, verifies and exits.

The xmlsec signing code in `src/build.cpp` is factored into a function that takes the
document, the key, the certificate and the `SignatureMethod`. The message builder and
this command call that function; the metadata path does not get its own signature
implementation. The XML is built with the XML writer, not with string concatenation, so
escaping and canonicalization are the same code that the rest of the process uses.

`--out` must not resolve to the same file as the JSON descriptor, the key or a
certificate. The command refuses an output path whose parent directory does not exist, and
refuses to follow a symlink at `--out`. The temporary name is unique and does not replace
an existing file.

The XML Signature value can differ between two runs with the same input because RSA-PSS
uses a random salt. The document structure, the signed content and `validUntil` are
deterministic. A byte-for-byte reproducible signature is not a goal; verification is.

#### 13.4.6 How the profile affects signing

The profile is the `"profile"` member of the JSON descriptor (13.4.2). It does not change
the XML signature structure: the signature is always enveloped on the root
`md:EntityDescriptor`, with one empty-URI reference, exclusive canonicalization and a
SHA-256 digest. It changes which algorithm is used, which keys are eligible, and which
metadata content must exist before the signature is made.

| Profile | RSA signing key | EC signing key | Minimum key | Profile-specific signing content |
| --- | --- | --- | --- | --- |
| `web_sso` | RSA-SHA256 (PKCS #1 v1.5) | ECDSA-SHA256 | RSA 2048, EC 256 | The base metadata rules only |
| `saml2int` | RSA-SHA256 | ECDSA-SHA256 | RSA 2048, EC 256 | The saml2int metadata rules, including the role's signing and encryption certificates |
| `eidas` | RSA-PSS-SHA256 | ECDSA-SHA256 | RSA 3072; local EC P-384 or P-521 | HTTPS entityID, `NodeCountry`, `SPType` for an SP, `KeyDescriptor` `use`, distinct signing and encryption keys, `alg:`, and the eIDAS attribute/LoA publication |

- The key type is the type of the `--key` file. An RSA key is used with RSA-SHA256 for
  `web_sso` and `saml2int`, and with RSA-PSS-SHA256 for `eidas`. An EC key is used with
  ECDSA-SHA256 in every profile. A local eIDAS EC key must be P-384 or P-521; P-256 is
  refused even though eIDAS permits it inbound (section 13.2 and `eidas-KEY-04`).
- There is no option to select a weaker signature or digest. The profile and the key are
  the only inputs. A future digest choice (for example SHA-384 for eIDAS) is TODO; it
  must still be checked by `permits_signature_method` and `permits_digest`.
- The signature is always made, also for `web_sso` and `saml2int`, where metadata may be
  unsigned. A signed document is within those profiles; an unsigned mode is not part of
  this command.
- The profile does not select the certificate. `--key` must match exactly one signing
  certificate, and that certificate is used in `KeyInfo` (13.4.4). The profile only
  restricts which certificates and keys are eligible.
- The daemon's own `profile` setting is not read by `metadata sign`. The JSON profile
  decides the metadata contract. The operator must use the generated file with a daemon
  setting that is at least as strict; `--check` with the intended settings is the test.
- `eidas` content (the `eidas` member) is refused in a `web_sso` or `saml2int` descriptor,
  and is required in an `eidas` descriptor. The schema states the same conditionals
  (13.4.8), so an editor shows the error before the command runs.

The metadata signature algorithm is independent of the daemon's
`signature.rsa_padding` setting. That setting controls outgoing SAML messages; it is not
read by this offline command. A deployment that uses PSS for messages and RSA-SHA256 for
metadata in `web_sso` is valid; `eidas` uses PSS for both.

#### 13.4.7 The `alg:` extension and the encryption-algorithm list

The JSON `algorithms` member is the source for the metadata's algorithm support. It is
required for `eidas` and optional for the other profiles; when it is present, it is
validated and emitted for every profile.

- `alg:DigestMethod` for each digest;
- `alg:SigningMethod` with `Algorithm`, `MinKeySize` and optional `MaxKeySize` for each
  signature algorithm;
- `alg:EncryptionMethod` for each content-encryption and key-transport algorithm;
- for eIDAS, the `supported-encryption-algorithms` entity attribute for the eIDAS
  Dashboard.

The command checks each value against the profile's allowed set and against the key that
actually signs. It does not publish a capability that the message rules would refuse. The
eIDAS `SPType` and `NodeCountry` extensions are generated from the JSON `eidas` object.
`alg:` lists the entity's algorithm capabilities, not each signature instance; the
metadata signature is verified separately.

This closes, for the local metadata, the gap that `docs/conformance-eidas.md` records as
an operator duty. A peer's `alg:` is still informational and is not a trust decision.

#### 13.4.8 The embedded JSON Schema

`metadata.schema.json` is checked in at the project root, next to `openrpc.json` and
`settings.schema.json`. The executable embeds it with `#embed`, as `openrpc.json` is
embedded in `src/rpc/dispatch.cpp`:

```cpp
static const char schema_bytes[] = {
#embed "../metadata.schema.json"
};
```

`saml-glovebox metadata schema` writes exactly those bytes and stops. Like `--schema` and
`--settings-schema`, it is handled before the process start: it needs no descriptor, key,
settings or crypto library. The file is a dependency of the object that embeds it, and
the Dockerfile copies it into the build and test stages. The test invokes the executable
and compares the output with the repository file, as
`SettingsTest.test_settings_schema_is_the_file_of_the_repository` does for the settings.

Why this schema is embedded and not generated at run time:

- The descriptor schema has profile conditionals (`if`/`then`/`else`, `oneOf`,
  `additionalProperties: false`), and the shape is reviewed with the JSON that operators
  write. That review is part of the change.
- The strict parser remains the enforcement. The schema is for editors, CI and
  documentation; the daemon never loads it.
- The settings schema is generated from a flat table of settings, so generation is
  cheap and cannot drift. The metadata schema is nested and conditional; generating it
  from the parser would be a second model of the same rules. A checked-in embedded file
  plus agreement tests is simpler.

The schema has `$schema` draft-07, a required `version` with `const: 1`, a required
`profile` enum, and `additionalProperties: false` at every object. Its conditionals
state, at least:

- an `eidas` descriptor requires the `eidas` role extension, an HTTPS entity ID, and the
  `algorithms` member;
- a `web_sso` or `saml2int` descriptor refuses the `eidas` member;
- an SP has assertion-consumer and logout endpoints; an IdP has single-sign-on and logout
  endpoints;
- the `sp` and `idp` role shapes have their own required members.

The schema is not exposed over JSON-RPC and does not change `rpc.discover`. It is a
command-line artifact of the same executable, like `--schema` and `--settings-schema`.

#### 13.4.9 Tests

`test/test_metadata_sign.py` proves:

- `saml-glovebox metadata schema` returns the exact bytes of `metadata.schema.json`; the schema
  is valid JSON, has `additionalProperties: false`, and its profile conditionals accept
  the valid fixtures and reject the invalid ones. The test image has only the Python
  standard library, so `test/schema.py` gets the small additions that the descriptor
  schema uses, or the test asserts the conditional members directly.
- An SP and an IdP for each of `web_sso`, `saml2int` and `eidas` produce XML that
  `saml-glovebox --check --descriptor ...` accepts. The check uses a settings file with the
  matching `profile` default, because the profile has no command line option (section
  13.3).
- The profile table of 13.4.6 is exercised: an RSA `web_sso` build uses RSA-SHA256, an
  RSA `saml2int` build uses RSA-SHA256, an RSA `eidas` build uses RSA-PSS-SHA256, and an
  EC build uses ECDSA-SHA256. An eIDAS P-256 local key is refused. The `SignatureMethod`
  and `DigestMethod` are read from the generated XML, not assumed.
- The signature verifies with the signing certificate, and `process.info` gives the
  SHA-256 of the generated file.
- Unknown members, duplicate members, wrong types, unsupported extensions, a missing
  `profile`, an `eidas` member in another profile, a missing `NodeCountry`/`SPType`, a
  P-256 local key, a SHA-1 `alg:` value, a key/certificate mismatch, an expired
  certificate, a past or too distant `validUntil`, and an output that already exists
  without `--force` all fail with status 2 and no output.
- A failure after the temporary file is created leaves the old output unchanged and
  removes the temporary file.
- The key bytes never appear on stdout or stderr.
- Two builds produce the same XML except for `SignatureValue`, and both signatures
  verify.
- A JSON fuzz target does not crash and does not write an output file.

The golden fixtures are small: one SP and one IdP for each profile. The test reads them
back with the same parser, not with a string comparison of the whole XML.

#### 13.4.10 Not in the first version

- An encrypted private key, a passphrase, PKCS #11/HSM or a key held by an agent. The key
  is one unencrypted PEM file, as in section 10.1.
- Certificate chains in `KeyInfo`; one signing certificate is embedded.
- Arbitrary or unmodelled XML extensions. They are refused; a reviewed escape hatch is
  TODO.
- Both role descriptors in one entity, and multiple entities in one descriptor.
- `AttributeConsumingService`/`RequestedAttribute` generation for every federation shape.
  The IdP attribute publication and the eIDAS LoA entity attribute are in scope; the
  rest is TODO.
- A JSON descriptor at process start. The process reads the signed XML.
- `--valid-for` or a default `validUntil`. The time is absolute and explicit.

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
[docs/assumptions-of-use.md](docs/assumptions-of-use.md): stderr, memory, rate, replay,
the UI page, the typed result, the opaque message strings, and the metadata source.

### 14.2 Hostile

| Input | Who controls it | Time bound | Memory bound |
| --- | --- | --- | --- |
| The message (`message`) | Any person on the internet, before authentication | The time limit. Before it: the rules of 6.3, 6.4.1 and 6.7, which make the cost linear in a size that has a limit | 2 MiB of text, inflate stops at 2 MiB, element, attribute and depth limits before and after the parser, a memory limit from outside the process |
| The issuer in a message | The same | One file lookup. The process makes no request for it: the caller decides if it gets a file (section 9.3) | 1024 bytes |
| The form of a metadata file | The administrator of that entity, and the source of the caller | The same XML rules. 8 certificates for a role and use | 1 MiB |
| Certificates in metadata | The peer | Parsed by OpenSSL only. No chain is built, and no CRL, OCSP or AIA request is made | |

The process opens no socket. No input can make it use the network.

### 14.3 What an attacker can still do

- Stop one process with a message that causes a memory error in a library (status 133) or
  that takes more than the time limit (status 70). The cost for the service is one new
  process. The log has the event. Many such messages are a denial of service that the
  ingress must limit by rate.
- Make the caller ask its metadata source for invented issuers. The caller must limit
  this (section 9.3).
- Add a false identity provider, if the attacker controls the metadata source of the
  caller or can write to the metadata directory, and the process runs with
  `metadata.trust: source` (section 9.5). The start refuses an implicit trust decision.
- Send a replay of a valid message, if the caller does not keep the assertion IDs.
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

The `test` stage has only the executable, Python 3 (standard library only) and the Debian
`xmlsec1` package. The final image copies the executable from the test stage, so a failed
test fails the build. The stage has no network.

| Test set | Content |
| --- | --- |
| Unit tests | The functions with no library state (time values, base64 and query string decoding, the SHA-1 file name, the markup count) have tests through the methods that use them. A C++ test executable is added only if a function cannot be reached that way |
| Protocol tests | Python sends lines to the process: each JSON-RPC error, a line of 4 MiB and one byte more, a line at each buffer boundary (the earlier work had a defect there), a field that the schema does not have, deep JSON, text that is not UTF-8, end of stdin in a line, a closed stdout, a stdin read error, and a blocked stdout write that the watchdog must stop |
| Rule tests | One test at least for each row of the tables in sections 6, 8 and 9 and each limit in section 11: a message at the limit passes, a message one over the limit is refused with the correct `detail` |
| Worst messages | The 42 messages of `test/verify-message.sh` of the earlier work, as JSON-RPC requests, each with a limit for time (500 ms) and for resident memory. New ones for inflate, the redirect signature, metadata and the JSON result |
| Signature wrapping | The eight known wrapping forms (a copy of the signed assertion with a changed sibling, in the response, in an extension, in the advice, in an attribute value), duplicate IDs, a comment in a name ID, a signature moved to a different element |
| Advisories | `test/test_advisories.py`: the hostile message of each published security advisory for the SAML implementations of other languages that has a message (signature wrapping, parser, canonicalization, keys, transforms, encryption, redirect binding, SAML checks, metadata). [docs/advisories.md](docs/advisories.md) has the table with the links |
| Independence | Messages that the Debian `xmlsec1` signs and encrypts are verified and decrypted by the process. Messages that the process makes are verified and decrypted by the Debian `xmlsec1`. Thus the process and a different build must agree |
| Round trip | The JSON of a verified assertion, given to `response.create`, and verified again, gives the same JSON |
| Metadata | Files in a test directory: no file, an old file, an expired document, a document for a different entity, a file of more than 1 MiB, a file that breaks each XML rule, a file with no certificate for the role, more than 8 certificates, a name that is not the SHA-1. Each `metadata` error has the correct `cause` and `path`. A file that the test writes after a `missing` answer is used by the same request, sent again. With `metadata.trust: signed` and a trust certificate: a good and a bad signature. The start refuses no trust decision, signed with no certificate, and source with a certificate; certificates without the setting mean signed; `process.info` and the start log give the effective mode and count. With no `metadata.dir`: two processes give the same directory in `process.info`, and the process refuses a default directory that is a symbolic link, that a different user owns, or that other users can write. The directory is the same after the tests: the process wrote nothing |
| Start | A descriptor with one role and with two roles, with and without `--role`. A key with no certificate, an encryption certificate with no key, a signing certificate with no key, a retired key that the descriptor has, a key that is too small: each one gives the action of section 13.2. A descriptor that breaks an XML rule. Each setting as an option and in the file, the option over the file, an unknown option, an unknown field, a value out of range. `process.info` gives the entity ID, the endpoints, the certificates and the SHA-256 of the descriptor |
| Time limit | Test-only methods (`test.spin`, `test.repeat`) that are only in a second executable, `saml-glovebox-test`, which the image does not have: a request that does not end stops the process with status 70 near the limit |
| Schema | Each example of `openrpc.json` is a real request in the tests. Each result of the tests is checked against the result schema |
| Mutation | A Python program changes test messages and requests at random with a fixed seed (bit changes, repeated parts, removed parts, swapped elements) and sends them for a fixed time. A process that stops with status 133 or 70, a response that is not JSON, or a result that breaks an invariant is a failure. An invariant: each assertion in a result has `covered_by` |

### 15.3 Traceability, mutation and the self-test

`docs/traceability.md` maps each rule and limit to the tests that exercise it. This is the
answer to "which rule has no test?"; a normal-build coverage report is not, because it
does not speak for the Fil-C artifact.

`test/test_mutation.py` is the black-box mutation test of the actual executable. The
`fuzz:saml-glovebox` CI job runs it with many more rounds on a schedule or by hand.
`test:saml-glovebox:arm64` runs the protocol and start/self-test modules under QEMU on the arm64
executable. `saml-glovebox --self-test` is the known-answer check of the Fil-C build.

### 15.4 Checks on the sources, with no second build

| Check | Tool |
| --- | --- |
| Warnings as errors in the Fil-C build | `-Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -Werror` |
| Format | `clang-format --dry-run -Werror` |
| Static analysis | The static analyzer of the Fil-C compiler (`fil++ --analyze`), `clang-tidy` with the checks of `.clang-tidy` and the include directories of the Fil-C compiler, and `cppcheck`, on the sources with the headers of the libraries. They read the code and compile nothing that runs |
| Schema | `docs/check-schema.py` |
| Python of the tests | The linters that the repository has (the commit hooks) |

`make lint` runs the checks, in the `lint` stage of the Dockerfile.

### 15.5 CI jobs

| Job | When | What |
| --- | --- | --- |
| `test:saml-glovebox` | Merge request that changes `projects/saml-glovebox` | The Docker build to the `test` stage, amd64 |
| `check:saml-glovebox` | The same | The `lint` stage: 15.4 |
| `test:saml-glovebox:arm64` | The same | The arm64 smoke stage under QEMU: protocol, start and self-test |
| `fuzz:saml-glovebox` | A schedule, or by hand | The test stage with 100000 request mutations and 20000 message mutations |
| `check:saml-glovebox:schema` | Merge request that changes `openrpc.json` | `docs/check-schema.py` |
| `release:binaries:saml-glovebox` | A protected `saml-glovebox-v*` tag | The executable for amd64 (tested) and arm64 (cross-compiled, not run), as for `xmlsec1-filc` |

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
| libFuzzer (coverage-guided) | Finds source-level inputs that the black-box mutation does not, because it sees which code an input reaches. It needs the sanitizer runtime and a second build of all libraries; it does not run the Fil-C artifact. | Not added now. `fuzz:saml-glovebox` runs the black-box mutation against the actual Fil-C executable. A libFuzzer build remains a possible source-level check, not evidence for the production binary. |

The owner accepts this baseline for the artifact: the exclusions above are deliberate, and
the arm64 evidence is the protocol/start smoke stage, not a full test run under QEMU.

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
- Replay detection (section 6.6).

## 17. Implementation steps

The steps are the sequence of the work. Each step builds and has its tests. One merge
request has all the steps.

| Step | Content |
| --- | --- |
| 1 | This specification and `openrpc.json`. Review of the interface |
| 2 | The build: Dockerfile with the Fil-C toolchain, the libraries with checksums (and zlib), an executable with `--version`, the `test` stage, `test:saml-glovebox` |
| 3 | The request loop: lines, limits, JSON-RPC errors, the watchdog, the log, `rpc.discover`. Protocol tests, time limit tests and the mutation test for requests |
| 4 | The start: the descriptor, the pairing of keys and certificates, the settings as options and as a file, with the schema of the file, `--check`, `process.info` |
| 5 | The verification of a `Response`, first part: decoding, the XML rules, the signature rules and the policy, the issuer rules, with the certificates from the metadata directory and the `metadata` error with `path`. The method `response.verify` is not in the executable until step 7, because a result with no SAML checks must not be given to a caller: a test method gives what the verification found. Rule tests, worst messages, wrapping tests |
| 6 | Decryption with its rules and tests |
| 7 | The JSON shape of the content, the SAML checks, and the method `response.verify` |
| 8 | `authn_request.decode` and the logout `verify` methods: inflate and the query signature |
| 9 | The rest of the metadata rules: the maximum age, `validUntil`, endpoints and flags, the optional metadata signature |
| 10 | `authn_request.create` and the signature of outgoing messages |
| 11 | `response.create` with encryption, the logout methods |
| 12 | `check:saml-glovebox`, the traceability and self-test, the arm64 smoke, the fuzz job, the release job |
| 13 (TODO) | The offline `metadata sign` command of section 13.4: the JSON descriptor, its embedded schema, the builder, the profile-selected signature, the atomic output and the tests |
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
