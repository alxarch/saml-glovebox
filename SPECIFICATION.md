# saml-glovebox: specification

This document specifies what the executable does behind the interface in
[openrpc.json](openrpc.json), and why.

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
  `xmlsec1` command. The libraries are the released sources. The only changes are the
  patches in `patches/`: each one is a change of the library that is not in a release yet.
- The executable gives a library only the work that the rules of this document permit.
- Each JSON-RPC request has one time limit. The caller stops a process that goes over the
  limit.
- No mode uses the network.
- Each mode reads and writes only the folders and files of its context (section 4.1.1):
  - `sp` and `idp` read their descriptor, their keys and the peer metadata folder. They
    write no file and make no folder (section 9.1).
  - `peers` reads the peer metadata folder, writes no file and makes no folder.
  - `feed` reads the certificates of its feed sources and the feed input folder, and
    writes only fixed content-addressed paths in the store.
  - `publish` reads the publisher key and certificate and the store, and writes only fixed
    content-addressed paths in the store.
  - `feed` and `publish` make no metadata folder and read no peer metadata.
- The result is data that a signature covers, as JSON. The caller cannot read a value that
  no signature covers and think that it is verified. The result of `response.verify` has
  only signed data. The result of `authn_request.decode` has a signed or an unsigned shape,
  and only the signed shape has an identity field.

### 1.1 The boundary between the process and the host

The process answers one question: is this message authentic and correct SAML for the local
entity? The host is the application that calls the process. It answers the next question: is
this verified message sufficient for a login here? The process gives facts, and the host
decides what they permit.

| The process | The host |
| --- | --- |
| The form of the XML, the signatures, the trust in the metadata, the encryption | The login decision, the account, the session, the replay reservation |
| The algorithms that a signature or an encrypted element can have, also for each peer (section 10.5) | The peers that can log in, and what each peer must send in addition to a correct message |
| The checks of SAML and of the profile of the peer (sections 6.6 and 10.3) | The strength of the authentication that a login needs |
| The requirement that the host gives with a request (`require`) | The domains and the attributes that the host accepts from a peer |

A check belongs in the process if one of these is true:

- It needs what the host does not have: the bytes of the message, a private key, or the
  certificates of the metadata.
- It must come before a private key operation, or its answer could tell the result of a
  decryption (section 6.7).
- It decides if a signature counts as verified. The host must not decide this from
  `signatures` (section 6.9).
- SAML or a profile that the process implements makes it necessary.

Each other check is policy of the host. If the host can make the decision safely from the
result of the process, the process has no setting for it. That a host can forget a check is
not a reason to put it in the process: that reason is true for each policy.

A setting of the process for all peers, for example `verification.signature_policy` or
`checks.allow_unsolicited`, is the minimum of the deployment. The host can be stricter for one
peer. It cannot be less strict. These rules for one peer are thus checks of the host:

| Rule of the host for a peer | The fact to examine |
| --- | --- |
| The response must be signed | `signed_response` is present |
| Each assertion must have a signature of its own | `covered_by` of each item of `assertions` is `own_signature` |
| Each assertion must be encrypted | `encrypted` of each item of `assertions` is true |
| No login that the peer starts | The host gives `require` with the mode `unsolicited` only for a permitted peer: the `issuer` of `require`, or the `issuer` of each assertion of the result |
| An `AuthnRequest` must be signed | The result has `signed_request`, and not `unsigned_request` |
| The strength of the authentication | `require.authn_context`, or `authn_statements` of each assertion |
| The peer can give only values of its own domains | The scope of each scoped attribute is in `scopes` of `metadata.describe` for the issuer (section 9.8) |

A refusal of the host shows the same page as a refusal of the process (section 12.2).

## 2. Terms

| Term | Meaning |
| --- | --- |
| Caller | The program that starts `saml-glovebox` and writes requests to its stdin. It is trusted |
| Message | One SAML protocol message: `Response`, `AuthnRequest`, `LogoutRequest` or `LogoutResponse` |
| Peer | The entity that sent a message, or that gets a message |
| Local entity | The one entity that an `sp` or `idp` process serves, in one role. Its metadata document, the descriptor, tells the process its entity ID, endpoints and certificates |
| Role mode | One of `sp`, `idp`, `peers`, `feed` or `publish`. The mode fixes the process context, its one secret, its one source of trust anchors, its slice of the settings and the method allowlist (section 4.1.1) |
| Process context | What the process fixes at start and a request cannot change: the policy, the trust anchors, the identity and the folders that the process may touch |
| Folder | A directory that the process opens at start and holds open. A request names an entry inside a folder by a relative name, never by an absolute path, and the process opens it beneath the folder (`openat2` with `RESOLVE_BENEATH`) |
| Store | The content-addressed folder of the `feed` and `publish` modes: the feed bundles and the signature bundles (section 13.5) |
| Online mode | `sp`, `idp` and `peers`: the process reads the system clock |
| Batch mode | `feed` and `publish`: the process reads no clock, and a request gives the time where a method needs one |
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
| Go with pure Go libraries (`crewjam/saml`, `russellhaering/gosaml2` with `goxmldsig`) | Memory safe. Static executable. Fast | The libraries have their own XML Signature and canonicalization code, which fewer people examine. Known defects: `encoding/xml` did not keep namespace prefixes and attributes stable when a document was parsed and written again, which permitted signature bypass in all Go SAML libraries (CVE-2020-29509, CVE-2020-29510, CVE-2020-29511). `goxmldsig` had a signature validation bypass (CVE-2020-15216) and a process stop on a bad signature (CVE-2020-7711). `crewjam/saml` had authentication bypasses (CVE-2020-27846, CVE-2022-41912) and a decompression problem in the redirect binding (CVE-2023-28119). `goxmldsig` has no XML Encryption. Examine the current advisories before a decision |
| Rust (`samael`) | Memory safe Rust code | For signatures, `samael` calls libxml2 and xmlsec through unsafe bindings. The C code stays unsafe, in the same process. Pure Rust XML Signature libraries are new and little used |
| Zig, Rust or Go that binds to xmlsec | Good language for the new code | The libraries stay normal C. The memory risk is in the libraries, so this does not remove it |
| Java with OpenSAML and Apache Santuario | The reference implementation of SAML. Memory safe. The most complete | A Java virtual machine for each pod: more than 200 MB and a slow start. Not one static file. It has its own history of XML defects (external entities, signature wrapping). A different language to maintain |
| Python with pysaml2 and the `xmlsec1` command | It exists today in many deployments | XML is parsed in the service process. One process for each operation. The checks are in many places |
| A sandbox for normal C code (seccomp, a separate container) | Limits what a memory error can do | Does not stop the error. It is an addition to this project, not a replacement: see sections 4.7 and 16 |

Conclusion: C++ with Fil-C is the only option that keeps the proven libraries and makes
all the code memory safe. Its cost is performance, size and a dependency on a young
compiler. The Java option is the serious alternative if Fil-C stops development.
The risk that Fil-C does not decrease is logic errors. This document decreases it with a
small JSON interface, rules before each library call, and a test for each rule.

C++ is used for readability: handles of the C libraries are objects that release themselves,
text is `std::string`, and a refusal is one exception type that the request loop changes
into a JSON-RPC error. The code uses C++23 with exceptions. The code must be plain for a reader who knows
Go, Python and JavaScript and does not write C++: [docs/design/code-style.md](docs/design/code-style.md)
has the rules.

## 4. Process model

### 4.1 Start

```
saml-glovebox sp jsonrpc --descriptor FILE --active-keys DIR [--retired-keys DIR]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox sp check --descriptor FILE --active-keys DIR --metadata-trust signed|source ...
saml-glovebox sp self-test --descriptor FILE --active-keys DIR --metadata-trust signed|source ...
saml-glovebox sp sign-metadata --descriptor FILE --signing-key FILE
                     --valid-until TIME [--now TIME]
saml-glovebox idp jsonrpc --descriptor FILE --active-keys DIR [--retired-keys DIR]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox idp check --descriptor FILE --active-keys DIR --metadata-trust signed|source ...
saml-glovebox idp self-test --descriptor FILE --active-keys DIR --metadata-trust signed|source ...
saml-glovebox idp sign-metadata --descriptor FILE --signing-key FILE
                     --valid-until TIME [--now TIME]
saml-glovebox peers jsonrpc --metadata-trust signed|source [--settings FILE] [--SETTING VALUE ...]
saml-glovebox peers check --metadata-trust signed|source [--settings FILE] [--SETTING VALUE ...]
saml-glovebox feed jsonrpc --settings FILE [--SETTING VALUE ...]
saml-glovebox feed check --settings FILE [--SETTING VALUE ...]
saml-glovebox publish jsonrpc --publisher-key FILE --publisher-certificate FILE --store-dir DIR
                     --publish-max-validity-seconds NUMBER [--SETTING VALUE ...]
saml-glovebox publish check --publisher-key FILE --publisher-certificate FILE ...
saml-glovebox publish self-test --publisher-key FILE --publisher-certificate FILE ...
saml-glovebox schema openrpc|settings|descriptor|entity|feed-methods|publish-methods
saml-glovebox sql migrations [--format sql|json]
saml-glovebox sql schema-version
saml-glovebox version
saml-glovebox help [COMMAND]
saml-glovebox COMMAND --help
```

The command line is a list of commands, and each command has its own words and options:

- **One command, one form.** Each command is one form of a union of typed structs in the
  code (`src/command.hpp`). A command has exactly one name: there is no alias, and no flag
  that changes a command into a different command. Subcommands are words of the command, so
  the process cannot get two actions in one invocation. Each mode has required subcommands:
  `jsonrpc` for the request loop, and offline operations such as `check`, `self-test` and
  `sign-metadata`.
- **Role modes and subcommands.** The mode word selects the capability context. The
  required subcommand selects the operation. `jsonrpc` starts the request loop. The other
  subcommands are offline operations and read no stdin. The mode method allowlist is fixed.
  A method outside the mode allowlist is `method_not_found` before parameter decoding.
- **Key-bearing modes.** `sp` and `idp` select one fixed role and load the local descriptor
  and keys. The descriptor role must agree with the mode. `check` validates the context and
  stops. `self-test` also runs the known-answer signature check. `sign-metadata` signs the
  local descriptor and writes XML to stdout.
- **Keyless and publisher modes.** `peers` and `feed` have no private key. `peers` has
  the peer metadata folder, its trust and the profiles. `feed` has the feed sources with
  their pinned certificates (the setting `feed.sources`, only in the settings file), the
  feed input folder and the store. `publish` has the publisher key and certificate, the
  store and the publisher policy. `check` validates the context of the mode and stops;
  `publish self-test` also signs and verifies a fixed document.
- **Each mode has its own settings.** Each setting of the table of the settings (section
  13.3) has a column: the modes that use it. A setting of another mode, from an option or
  from the settings file, is a start error ("the setting X is not for the Y mode"). The
  help of a mode lists only the settings of its column; `saml-glovebox help` gives the
  modes of each setting. The settings file names its mode, `settings.schema.json` has one
  branch for each mode with the settings of its column, and `process.describe` gives only
  the context of the mode.
- **One table.** One table in the code has the words, the argument and the options of each
  command. The parser and the help use that table, so the help cannot be different from what
  the parser accepts. The options of the commands that use settings come from the table of
  the settings (section 13.3).
- **The values are typed at the edge.** The parser converts each value to its type (a word
  of a list of choices becomes an enum) before a command runs. A command does not read
  `argv`.
- **No default action.** A command line with no command, a command or an option that is not
  known, an option with no value or with an empty value, a value that is not one of the
  choices, and an option that is given too many times are start errors (exit status 2).
  `--help` is the only option of a command that is not in the table, and only when it is the
  one option.
- Each command starts only what it uses: `schema` and `help` start no library.

Each `jsonrpc` process has one fixed context:

| Mode | Context | Allowed methods |
| --- | --- | --- |
| `sp` | Local SP descriptor, SP keys, settings, metadata directory | `rpc.discover`, `process.describe`, `response.verify`, `authn_request.create`, all four logout methods, `metadata.describe`, `metadata.sign` when configured |
| `idp` | Local IdP descriptor, IdP keys, settings, metadata directory | `rpc.discover`, `process.describe`, `authn_request.decode`, `response.create`, all four logout methods, `metadata.describe`, `metadata.sign` when configured |
| `peers` | Peer metadata folder, its trust, the profiles and the limits. No key | `rpc.discover`, `process.describe`, `metadata.describe` |
| `feed` | The feed sources by URL with their pinned certificates and `require_valid_until`, the feed input folder (read only), the store (write) and the limits. No key, no clock | `rpc.discover`, `process.describe`, `feed.verify` |
| `publish` | Publisher key and certificate, the store (read and write), the publisher policy (`mdrpi.publisher`, `assets_base_url`, `publish.max_validity_seconds`) and the limits. No clock | `rpc.discover`, `process.describe`, `descriptor.sign` |

In `peers` mode, `metadata.describe` requires the explicit `role` argument because the
mode has no local entity role. `process.describe` has one shape for each mode, tagged by
`mode`, with only the context of the mode and no member that the mode does not use:

| Mode | Members besides `name`, `version`, `interface`, `libraries`, `settings_sha256`, `limits`, `sandbox` and `methods` |
| --- | --- |
| `sp` | `entity`, the peer metadata (`metadata_dir`, `metadata_max_age_seconds`, `metadata_trust`, `metadata_trust_certificates`, and `metadata_signature_algorithms` and `metadata_digest_algorithms` when set), `policy` with `verification`, `decryption` and the `checks` of `response.verify` and of the other incoming messages, `replay`, `profile`, `restrictions` |
| `idp` | `entity`, the peer metadata, `policy` with `response`, `decryption` and the `checks` of the incoming requests (`enforce_destination_when_signed`, `clock_skew_seconds`, `max_message_age_seconds`), `replay`, `profile`, `restrictions` |
| `peers` | The peer metadata, `profile` |
| `feed` | `sources`, `input_dir`, `store_dir` |
| `publish` | `publisher`, `store_dir`, `mdrpi_publisher` and `assets_base_url` when set, `max_validity_seconds` |

`limits` has `request_bytes`, `response_bytes`, the limits of the documents
that the methods of the mode read (`message_bytes` and `metadata_bytes` for `sp` and `idp`,
`metadata_bytes` for `peers` and `publish`, `feed_bytes` for `feed`), and the limits
settings of the column of the mode. `settings_sha256` is the SHA-256 of the bytes of the
settings file, and is absent without `--settings`. It does not cover the options, which
override the file: the other members give the effective values. `methods` comes from the mode
table. The OpenRPC
result schema has one shape for each mode, and the Python `ProcessInfo` is the same tagged
union.

#### 4.1.1 The three rules of the role modes

1. **A request carries one item of work.** The policy, the trust anchors, the identity and
   the folders that the process may touch are the process context, fixed at start. A
   request cannot name a trust anchor, a key, a policy value or a folder. `feed.verify`
   names a feed source by its URL, and the settings give its trust; `descriptor.sign` gives
   the time of the run and the values of one release, and the settings give the policy.
2. **Every file access goes through a folder opened at start.** The process opens each
   folder of its mode at start (the metadata folder, the feed input folder, the store) and
   holds it open. A request names an entry inside a folder by a relative name with no
   empty, `.` or `..` component; the process opens it with `openat2` and
   `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, so a symbolic link that leaves the folder is
   refused. A request never gives an absolute path. The store refuses a folder that the
   group or other users can write, and one whose owner is not the user of the process or
   root.
3. **Each mode has one secret, at most one source of trust anchors, and its own slice of
   the settings.** `sp` and `idp` have the keys of the local entity and the peer metadata
   trust; `peers` has no secret and the peer metadata trust; `feed` has no secret and the
   pinned certificates of the feed sources; `publish` has the publisher key and no trust
   anchor. The column of the table of the settings gives the slice.

**Time.** The online modes (`sp`, `idp`, `peers`) read the system clock. The batch modes
(`feed`, `publish`) read no clock: `descriptor.sign` takes `now` as input, and
`feed.verify` needs no time (it checks that a `validUntil` is a time, not that it is in the
future). Thus a batch run gives the same output for the same input.

An `sp` or `idp` process serves one local entity in one role. The descriptor of that entity
is the configuration of the process. The metadata that the operator publishes is the XML of the
same descriptor: `metadata.sign` (section 13.1.6) or `saml-glovebox sp|idp sign-metadata` (section 13.4)
writes it. The process reads from the descriptor the entity ID, the role, the endpoints, the
certificates and the signature flags. Thus the process and the published metadata cannot
be different. Section 13 has the rules.

For `sp` and `idp`, all that does not change between requests comes from the descriptor,
the key directories and the settings (command line options, which a JSON file can also
give).
A request has only the data of one operation. The `peers`, `feed` and `publish` modes get
their fixed context from the settings of their column. A request cannot change a mode
context.

`saml-glovebox schema openrpc` writes the OpenRPC document of the interface, the bytes of
[openrpc.json](openrpc.json), and stops. The build puts the file in the executable, so an
executable always has the schema of its own interface. The method `rpc.discover`, the
service discovery method of OpenRPC, gives the document with only the methods of the current
role mode.

A `jsonrpc` process reads its files at start. An error stops the process with status 2 and
one line on stderr that names the file and the cause. The `check` subcommand does the same
checks and stops with status 0 or 2. The `self-test` subcommand also verifies a fixed
known-answer XML signature with the libraries of the build. For `sp` and `idp`, it signs
and verifies a small message with the local key. For `publish`, it signs and verifies a
fixed document with the publisher key and certificate. It stops with status 2 on a failure.
After the start the process reads none of these files again. To change the descriptor, a
key or a setting, the caller starts new processes and stops the old ones. `sign-metadata`
reads no settings and starts no request loop.

The process reads no configuration file and no certificate file of OpenSSL. It does not
read `openssl.cnf` or the default file and folder of trusted certificates, and the
variables `OPENSSL_CONF`, `SSL_CERT_FILE` and `SSL_CERT_DIR` of the environment do not
change this. The process trusts only the certificates of the descriptor, of the metadata
and of the settings.

### 4.2 Transport

This section applies to the `jsonrpc` subcommand of every mode. Offline subcommands read no
stdin.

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
  the cause `stdin error` and exits with status 1. The end of stdin after a line feed, or
  with no byte, gives status 0.
- If stdout is closed, the write returns an error and the process writes the `stop` log
  with the cause `stdout is closed` and exits with status 1. SIGPIPE is ignored, so the
  process is not killed by a signal before it can report that.
- An ID is text or a number. The response has it with no change.
- A line that the end of stdin cuts (no line feed) is not done, and it gets no response:
  the bytes can be a request that was cut. The process writes the `stop` log with the
  cause `incomplete request` and exits with status 1, so the caller does not read a clean
  end.
- The process stops with status 0 when stdin ends after a line feed.

### 4.3 Time limit

Each request has one time limit. The recommended value is 500 ms. It does not depend on the size of
the message. The time starts when the process has read the request line, not when the
caller put the request in a queue.

The caller enforces the time limit. It has a timer for each request and, when the timer is
over before a complete response, it sends SIGKILL to the process group and reports the
request as failed. The process does not check or enforce its own time limit and starts no
thread for it: a check of the clock does not run while the process waits in a blocking
write or in a loop of a library, and the caller must stop it in those cases too.

The time limit is a setting of the caller only: saml-glovebox has no setting for it and does
not report one. The time waiting for the next request line is not in the timer: an idle process is not a slow request, and the caller
starts the timer of a request when it sends the request line.

The process does not continue after a time limit, because its state after a hostile message
is not known. The caller starts a new process.

No mode uses the network, so no request waits for a different service. The longest time
of an `sp` or `idp` request is the time limit. `feed.verify` and `descriptor.sign` take
their time values in the request and keep no hidden clock.

### 4.4 How the caller detects a dead or stuck process

- Dead: stdout gives end-of-file, or the process has an exit status, or a signal stopped
  it. A Fil-C safety error stops the process with the signal SIGTRAP (signal 5). The
  process then has no exit status: a shell shows 133 (128 + 5), and a caller that starts
  the process itself gets the signal (`WTERMSIG` of `waitpid`; return code -5 in Python).
  The process cannot catch a safety error. A system call that the filter of section 4.7
  refuses stops the process with the signal SIGSYS (signal 31): a shell shows 159, and
  Python gives the return code -31. Status 133 is an exception that no code
  catches: the log has a `stop` line with the cause `exception` before it (section 12.3). Status 1 is an I/O failure: stdout is closed, or stdin could not be read. The
  caller reports an error for the request in progress and starts a new process. The caller
  does not send the same message again automatically.
- Stuck: the caller has a timer for each request, from its own setting
  (section 4.3). When the timer is over, the caller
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
   message uses 11 MB.

A program in front of the process must give stdin, stdout and stderr to it with no change,
stop with its exit status (section 4.4), and stop it when the caller stops the program.

The process does not read `/proc`.

### 4.7 Restriction of files and system calls

A process of a mode puts four restrictions on itself, in this sequence:

1. A Landlock restriction of the files of the start. It
   goes on before the process opens a file: the settings file, the descriptor and the key
   files are read after it. Its rules come from the command line alone. The process can
   then open only the files and the folders that the options name.
2. A seccomp filter of the start, directly after the file restriction. It goes on before
   the process reads the settings file, starts the libraries, and reads the descriptor
   and the key files. The code that reads key material runs with this filter.
3. A Landlock restriction of the files of the requests. It goes on after the start and
   before the process reads the first request. The start is over at that point: the
   process has read the descriptor and the keys, and it has opened its folders.
4. A seccomp filter of the requests, directly after the file restriction. It has a
   smaller list of system calls.

The restrictions stay to the end of the process, and no code can remove them. The two
filters apply together, and the two file restrictions apply together: the second one can
only remove access.

The option `--sandbox` gives the restrictions. It has three values:

| Value | Restrictions |
| --- | --- |
| `full` (the default) | The two seccomp filters and the two Landlock restrictions |
| `syscalls` | The two seccomp filters only. The process makes no Landlock call |
| `off` | No restriction |

- The option fails closed. A process does not start if the kernel does not give a
  restriction of the value: the start fails with status 2, and the message names the
  values that start the process. It never goes on with less than the value says.
- `full` needs Landlock. A kernel with no Landlock, or with Landlock turned off, refuses
  the start. The operator of such a kernel gives `--sandbox syscalls`, and restricts the
  files of the process with the deployment (section 16).
- An executable under a translator (the x86_64 executable under Rosetta) can install no
  seccomp filter and has no Landlock. Only `--sandbox off` starts there. Use it for
  development only.
- The option is only on the command line: the process restricts itself before it reads
  the settings file, so the file cannot turn the restrictions off. A settings file with
  `sandbox` refuses the start.

The process knows each file that it reads from its command line alone. The settings file
names no path, and a certificate file of the descriptor is beneath the directory of the
descriptor (section 13.3). Thus a settings file or a descriptor cannot make the process
read a file that the operator did not name on the command line.

With the file restriction of the start (Landlock):

- Each mode can read the file of `--settings`, and no other file of its directory.
- The modes `sp` and `idp` can read the directory of the descriptor, the active key
  directory, the retired key directory, the metadata directory and the files of
  `--metadata-trust-certificate`.
- The mode `peers` can read the metadata directory and the files of
  `--metadata-trust-certificate`.
- The mode `feed` can read its input folder and the folder of
  `--feed-certificates-dir`, and can read and write its store.
- The mode `publish` can read the publisher key and the publisher certificate, and can
  read and write its store.
- A path that does not exist gets no rule. The start then fails at that path with the
  error of the path, as with no restriction.
- The commands `check` and `self-test` of a mode run with this restriction only.

With the file restriction of the requests (Landlock):

- The modes `sp`, `idp` and `peers` can open only files beneath the metadata directory,
  and only for reading.
- The mode `feed` can read files beneath its input folder, and can read, make, write,
  rename and remove files beneath its store.
- The mode `publish` can read, make, write, rename and remove files beneath its store.
- An open of a different file gives the error `EACCES`. This is also true for the
  descriptor and the keys: the process has them in memory and cannot read the files again.
- The kernel decides it: the process asks the kernel for the version of Landlock with
  the system call itself, and does not read the version of the kernel. A kernel with no
  Landlock, or with Landlock turned off, refuses the start with `--sandbox full`. The mode
  `feed` and the mode `publish` need version 2 of Landlock (Linux 5.19), which can permit
  a rename between two directories of the store; version 1 refuses their start.
- The restriction is on the thread that runs the requests and on each thread that it
  starts.

With the filter of the start (seccomp):

- No call makes a socket or uses one, starts a process or a program, or maps memory that
  can run as code. `openat` opens only for reading. In the modes `sp`, `idp` and `peers`,
  `write` and `writev` go only to stdout and stderr, and no call renames or removes a
  file.
- The filter has the calls of the filter of the requests, and the calls that only the
  start needs: the calls that read a directory and the state of a file by its path,
  `mkdirat` for the metadata directory, one `ioctl` that asks if stdout is a terminal,
  and the calls that put the two later restrictions on the process.
- The commands `check` and `self-test` of a mode run with this filter only.

With the filter of the requests (seccomp):

- The process has only the system calls of a list: reads, memory, threads of the Fil-C
  runtime, signals, the clock, random bytes and the end of the process. The kernel stops
  the process with the signal SIGSYS (signal 31) at a different system call. The filter
  refuses a call of a different architecture.
- No call makes a socket or uses one.
- No call starts a process or a program. `clone` makes only a thread.
- No call maps memory that can run as code.
- In the modes `sp`, `idp` and `peers`, `write` and `writev` go only to stdout and stderr,
  `openat` opens only for reading, and no call makes, renames or removes a file.
- The modes `feed` and `publish` also have the calls that write their store: a write to a
  file, `fsync`, `mkdirat`, `renameat`, `unlinkat` and the calls that read a directory.

The limits of the filter:

- It does not restrict the files that the process can read. A filter cannot read the path
  of an open. With `--sandbox syscalls`, a restriction by path is for the deployment:
  a mount namespace or the access rights of the user of the process (section 16).
- The process opens most files with `openat2`. Its flags are in memory, where a filter
  cannot read them, so the filter permits each `openat2`. With `--sandbox syscalls`,
  in the modes `sp`, `idp` and `peers`, such an open can make an empty file where the
  user of the process can write. It cannot write data to it.
- The Fil-C runtime keeps the first thread of the process, and the code of the project
  runs on other threads. The filter is on each thread that runs code of a request and on
  each thread that starts later. It is not on the first thread. Fil-C does not give the
  system call `seccomp`, which can put a filter on each thread.
- The filter is an addition to the memory safety of Fil-C, not a replacement. It is a
  boundary for the compiled code: a function of a library that opens a socket or starts
  a program by design stops the process. It is not a full boundary against a defect of
  the Fil-C runtime or compiler. A defect that gives an attacker the memory of the
  process can also reach the first thread, which has no filter and no file restriction.
  A sandbox of the deployment is the boundary for that case (section 16).

`process.describe` reports the state in `sandbox.system_calls` and `sandbox.files`.
`sandbox.files` is `true` only if the two file restrictions are on the process. The two
values follow from the option: `true` and `true` for `full`, `true` and `false` for
`syscalls`, `false` and `false` for `off`. A caller that needs the file restriction
reads `sandbox.files` and stops a process that reports `false`.

The commands `check` and `self-test` of a mode have the restrictions of the start, and
not the restrictions of the requests. The commands that start no mode (`sign-metadata`,
`help`, `schema`, `sql`, `version` and the `metadata` commands) have no restriction.
They read no request.

## 5. Methods

[openrpc.json](openrpc.json) has each method with its parameters, result, errors and
examples. This section is the summary. Each mode has one fixed method allowlist. A method
outside the allowlist is refused with `method_not_found` before parameter decoding.

| Method | Modes | Parameters (`*` is necessary) | Purpose |
| --- | --- | --- | --- |
| `rpc.discover` | all | | The OpenRPC document of this interface, with only the methods of the current mode |
| `process.describe` | all | | Version, the mode, the limits that the methods of the mode apply and the context of the mode: one shape for each mode, tagged by `mode` (section 4.1). For `sp` and `idp`, the local entity, the policy of the settings of the side and the `replay` mode and contract (section 6.6) |
| `response.verify` | `sp` | `message`* (only HTTP-POST), `require`* | Verify and decrypt a `Response`. Do the SAML checks. Give the verified content as JSON |
| `authn_request.decode` | `idp` | `message`* | Decode an `AuthnRequest` |
| `logout_request.verify` | `sp`, `idp` | `message`* | Verify the `LogoutRequest` of a peer. The result gives the verified issuer |
| `logout_response.verify` | `sp`, `idp` | `message`*, `request_id`*, `issuer`* | Verify the `LogoutResponse` of a peer to a logout request of the caller |
| `authn_request.create` | `sp` | `idp`*, `binding`, `relay_state`, `options` | Build an `AuthnRequest`, sign it if necessary, encode it |
| `response.create` | `idp` | `sp`*, `destination`, `in_response_to`, `status`, `assertions`, `extensions` | Build a `Response` with zero or more assertions, sign, encrypt if the configuration says so, encode |
| `logout_request.create` | `sp`, `idp` | `peer`*, `name_id`*, `session_indexes`, `reason`, `binding`, `relay_state` | Build, sign and encode a `LogoutRequest` |
| `logout_response.create` | `sp`, `idp` | `peer`*, `in_response_to`*, `status`, `binding`, `relay_state` | Build, sign and encode a `LogoutResponse` |
| `metadata.describe` | `sp`, `idp`, `peers` | `entity`*, `role`, `extension_names` | The facts of the metadata file of a peer that the verification does not return, as JSON (section 9.8). `role` is necessary in `peers` mode |
| `metadata.sign` | `sp`, `idp` | | The signed `md:EntityDescriptor` of the local entity, made from its descriptor. Only with the setting `self_metadata.valid_for_seconds` (section 13.1.6) |
| `feed.verify` | `feed` | `version`*, `url`*, `input`* | Verify one feed body of the feed input folder with the trust of its source in the settings, and write its content-addressed bundle to the store (section 13.5.1) |
| `descriptor.sign` | `publish` | `version`*, `body_sha256`*, `verify_key`*, `descriptor_sha256`*, `now`*, `publication_id`, `creation_instant` | Change and sign one descriptor of the store, named by its content address, and write its content-addressed bundle to the store (section 13.5.2). `publication_id` and `creation_instant` are necessary exactly with the setting `mdrpi.publisher` |

Each method name has the form `<resource>.<action>`. The action is one of:

- `create`: build, sign and encode an outgoing SAML message.
- `verify`: process an incoming SAML message that needs a verified signature.
- `decode`: process an incoming SAML message that can be unsigned. The result gives the signature state.
- `describe`: return read-only facts.
- `sign`: return or write a signed artifact.
- `discover`: the OpenRPC standard method `rpc.discover`.

The binding is not in the method name: `message.binding` or the `binding` parameter gives it.
The mode is not in the method name: each method has mode tags (`sp`, `idp`, `peers`,
`feed`, `publish`), and `rpc.discover` gives only the methods of the current mode. The tags state the
one mode table of the code (`src/mode.cpp`) exactly, and a unit test compares the two. The
request loop, `rpc.discover` and `process.describe` use that table, so a method that a mode
does not have, also `metadata.sign` with no `self_metadata.valid_for_seconds`, is
`method_not_found` before parameter decoding.
`process.describe` gives the effective method list of the running process.

Target entity parameters use a role when the method belongs to that role: `idp` in
`authn_request.create` and `sp` in `response.create`. They use `peer` when either role is
valid, as in the logout create methods, and `entity` for metadata lookup.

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
  after it. The process checks it under each profile: the rule is `saml2int-SDP-IDP07` or
  `eidas-IDP-07` with the check `profile` under a strict profile, and the check
  `authn_statement` with no rule ID outside one. The caller takes the value from the
  `issue_instant` member of the **JSON result of its `authn_request.create`** call. The
  caller does not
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
later without a change to the two modes. `response.verify` has a tagged relationship because it
has two modes. Each logout method has one fixed mode, so its necessary expectation fields are
direct parameters. For a local `idp`, a logout request from an `sp` has at least one
`session_index`; for a local `sp`, a logout request from an `idp` can omit it.

`logout_request.verify` has no `issuer` parameter. The process answers one question: did a
peer of the trusted metadata sign this request? The rule of the Single Logout profile for
the sender is that it has a part in the session, and only the caller has the sessions. The
caller thus answers the second question: it ends a session only if the verified `issuer`,
each field of `name_id` and, if present, one of `session_indexes` match it. If no session
matches, the caller has the verified ID and issuer of the request, and it can answer with a
`LogoutResponse` that has a status of failure. A process that refused the request for its
issuer would give the caller nothing to answer. A request that has the parameter `issuer`
is `invalid_params`, so that no caller relies on a check that the process does not make.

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
stops a small message that inflates to a very large one. The process ignores data after the
end of the DEFLATE data. A sender that makes the data with zlib and removes only its header
leaves the checksum there. The signature of the query string is for the parameter as it was
sent, so it also covers those bytes.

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
7. For the redirect binding: if the query string has a signature, verify it (section 6.8).
   It covers the whole message, so it comes before the first decryption (section 6.7).
8. Go through the elements in document order. For each signed element: examine the
   signature, then verify it (section 6.4). For each encrypted element: examine it, then
   decrypt it, then apply steps 4 and 8 to the decrypted content (section 6.7). The
   signature of an element is verified before the decryption of the elements in it.
9. Apply the signature policy (section 6.4.4).
10. Remove comments and processing instructions.
11. Do the SAML checks (section 6.6).
12. Change the verified tree to JSON (section 7).

A failure in steps 1 to 7 and 9 to 11 refuses the message.

### 6.3 Rules for the XML

Each rule has the measured attack that it stops. The measurements use the same
libraries.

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
| The parser reports no error. A prefix with no namespace declaration is an error that the parser can continue after: such a document is refused, also if a warning comes after the error | Two readers can understand such a document in two ways |
| A limit of the parser is reported as `limit`, other parser errors as `malformed` | Clear cause for the operator |
| Comments and processing instructions are not in the result. Text around a comment is joined | Canonicalization does not cover comments. A comment in a name ID changed the value that some libraries read (2018) |
| An element that has a text value (an issuer, a name ID, an audience and so on) has no child element | A reader that joins the text around a child element gets a different value than a reader that takes the first text |

#### 6.3.1 Namespaces

- The process finds an element or an attribute by its namespace URI and its local name. It
  does not use a prefix or a local name alone. The text of a name in a result or in an error
  is in Clark notation: `{urn:oasis:names:tc:SAML:2.0:assertion}Assertion`. A name with no
  namespace is its local name. A SAML element with a default namespace and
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
  message. An encrypted element that no verified signature covers counts as two: the
  second one is the signature of its decrypted data (section 6.7). (Signed elements in signed elements with many certificates: 14 s.)
- The certificates are not checked against a certificate authority, and their validity
  dates are not checked. In SAML the metadata is the trust: a certificate is trusted
  because the verified metadata has it. This is the practice of SAML federations.

#### 6.4.3 What happens to an element whose signature is not valid

| Element | Action |
| --- | --- |
| The root | The message is refused with `signature` |
| An `Assertion` that is not in another assertion | The message is refused with `signature` |
| Other elements with a signature (for example in an extension or in advice) | The element is removed. `removed` gets a record with the name (in Clark notation, section 6.3.1), the ID and the reason: `not_verified`, `wrong_reference`, `no_id`, `two_signatures`, `not_permitted` |

A bad signature on an assertion is tampering or a wrong certificate. In the two cases
the caller must not continue with the other content.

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
- An assertion with no signature in a signed response is acceptable under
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

The issuer of each assertion must be the entity whose certificates verified it.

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
  the role that is not the role of the local entity. There is no "any" role.
- The issuer of an assertion in the advice of another assertion can be a different entity.
  Such an assertion is covered by the signature of the assertion around it. If it has its
  own signature, that signature cannot be verified with the certificates of the message
  issuer, and the assertion is removed.

### 6.6 SAML checks

The checks move from Python into the process. The inputs are in the settings, with one
exception that is data of one login: `require` (section 5).

| Check | Rule | Input |
| --- | --- | --- |
| Message type | The root is the type of the method. A different root is refused with `unsupported` and the detail `message_type` | The method |
| Version | `Version` is `2.0` on the root and on each assertion. A different root is refused with `unsupported` and the detail `version`, a different assertion with `condition` and the check `version` | |
| Destination | If the root has `Destination`, it must be equal to the location of an endpoint of the local entity of the correct kind (assertion consumer, single sign-on, single logout). A `LogoutResponse` can also have the `ResponseLocation` of a single logout endpoint; each other message must have the `Location`. If the root has a signature, or the query string has one, `Destination` must be present | The endpoints of the descriptor |
| InResponseTo | With the mode `solicited`: the `InResponseTo` of a `Response` or `LogoutResponse` must be equal to `request_id`, and a `LogoutRequest` is refused. With the mode `unsolicited`: a `LogoutResponse` is refused, and a `Response` must have no `InResponseTo` and needs `checks.allow_unsolicited` | `require` of the request |
| Status | The last check of a `Response`, after the checks of this table for the root. A status that is not `Success` is the error `status` (-32008), and not a result: a result is a login. The error has the status only if a verified signature covers the root | A caller cannot take a failed login for a login. An attacker can write the status of a root with no signature |
| Message age | The `IssueInstant` of the root of each incoming message (`Response`, `AuthnRequest`, `LogoutRequest`, `LogoutResponse`) is not older than `checks.max_message_age_seconds` plus the clock skew. A signed message in a URL, a log or the history of a browser cannot be sent again later | The setting, default 300 |
| Assertion version, ID, issue time | Present and correct. The issue time is not more than the clock skew in the future | |
| Conditions | `NotBefore` and `NotOnOrAfter` with the clock skew. Each `AudienceRestriction` must have the entity ID of the local entity. At least one `AudienceRestriction` must be present. A condition element that the process does not know refuses the message, as SAML tells | The entity ID of the descriptor |
| Subject confirmation | At least one confirmation with the bearer method whose data has: `Recipient` equal to `require.recipient`, the assertion consumer service that received the response, `NotOnOrAfter` in the future (with the clock skew), no `NotBefore`, and `InResponseTo` by the rule above | `recipient` of the request |
| Authentication statement | For a `Response` with status `Success`: at least one assertion has an `AuthnStatement`. `SessionNotOnOrAfter` is not in the past | |
| Logout request | `NotOnOrAfter`, if present, is in the future. A session participant (SP) has at least one `SessionIndex`; a session authority (IdP) may omit it | The local role and the profile of the peer |
| Assertion consumer service | For an `AuthnRequest`: the URL or the index of the request must select an assertion consumer service of the metadata of the requester. The result has that endpoint as `response_endpoint`. With no URL and no index it is the default endpoint. Only an endpoint with the HTTP-POST binding can be selected. A `ProtocolBinding` that is not HTTP-POST, and a request with a URL and an index, are refused with the check `assertion_consumer_service` | The metadata of the requester |
| Name ID policy | For an `AuthnRequest`: the `SPNameQualifier` of `NameIDPolicy`, if present, is the issuer of the request | The issuer |
| AuthnRequest subject | The `Subject` of an `AuthnRequest` has no `SubjectConfirmation`; one is refused as `malformed` with the detail `subject_confirmation` | |
| AuthnRequest subject identifier | The `Subject` of an `AuthnRequest` has at most one identifier; more refuses the request as `malformed` with the detail `subject`. A `BaseID` is refused as `malformed` with the detail `subject`, also in an unsigned request. A `Subject` with neither an identifier nor a `SubjectConfirmation` is refused as `malformed` with the detail `subject`. The result has the `NameID` of a signed request, also when it was the content of an `EncryptedID` that the process decrypted. A signed request refuses an encrypted identifier that no key decrypts, rather than return no subject. An unsigned request has no identity field | The identifier, and the keys |

- For a `LogoutRequest`, the caller matches the session to end by `issuer`, by each field of
  the name ID and, if present, by one of the session indexes. The value of a name ID alone
  is not sufficient: a transient value can be the same for two identity providers, and a
  persistent value is unique only for its issuer.
- A check that fails refuses the message with `condition` and the name of the check, if its
  row does not name a different error. The result has no content: a caller cannot use an assertion that failed a check.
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
- A response whose status is not `Success` is the error `status`: it has no result and no
  replay entry.
- `replay_contract` for PostgreSQL is
  `{"authority":"gate","dialect":"postgres","contract_version":1,"schema_version":1,"function_version":1}`.
  `process.describe.replay` has `mode: "report"` and the same contract. It is the startup
  interlock of the gate: the gate refuses to start with an unknown dialect or version.
- The gate maps `function_version` through a fixed allowlist to `saml_glovebox.lock_replay_v1`.
  The RPC carries no SQL text, no function name and no executable code.
- The gate calls `saml_glovebox.lock_replay_v1(namespace, entries)` in the same transaction that
  accepts the login, with the `replay` array as `jsonb`. The function validates the array,
  inserts each key with `ON CONFLICT DO NOTHING`, and raises SQLSTATE `P0001` if the number
  inserted is smaller than the array: an assertion was used. The gate refuses the login and
  rolls the transaction back. A partial set is never committed, also when two logins race,
  because the primary key and the transaction decide. If the database is unavailable the
  gate fails closed; it does not fall back to no replay control. A gate that cannot use one
  transaction for both commits the entries first and accepts the login only after that: a
  failure between the two costs a login and permits no replay.
- The gate deletes expired rows at regular times, with a margin of one hour after
  `expires_at`. The function examines the expiry before it inserts the key, so a row must
  stay longer than one call of the function can take.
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
  `process.describe.replay.schema_version` and refuse to start on a mismatch. The gate installs
  the DDL before it starts the process and grants the runtime role `USAGE` on the schema,
  `SELECT` on `saml_glovebox.schema_version`, `SELECT`, `INSERT` and `DELETE` on
  `saml_glovebox.replay`, and `EXECUTE` on the function.
- The process has no PostgreSQL client, no libpq, no child process and no network. The SQL
  is inert embedded data.
- A Redis backend is not in this version. The replay contract has a `dialect` field and
  slots for `script_version` and `script_sha256` for a future Redis backend. The
  executable has no Redis code, no Lua artifact and no hiredis.

### 6.7 Encrypted elements

The elements that can be decrypted are `EncryptedAssertion`, `EncryptedID`,
`NewEncryptedID` and `EncryptedAttribute`, in the SAML namespaces.

| Rule | Stops |
| --- | --- |
| The element has only the XML Encryption and XML Signature element names of an allow-list (`EncryptedData`, `EncryptedKey`, `EncryptionMethod`, `CipherData`, `CipherValue`, `ReferenceList`, `DataReference`, `KeyReference`, `MGF`, `DigestMethod`, `OAEPparams`, `KeySize`, `CarriedKeyName`; `KeyInfo` with `KeyName`, `RetrievalMethod`, `X509Data`, `X509Certificate`, `X509SubjectName`, `X509IssuerSerial`, `X509IssuerName`, `X509SerialNumber`, `X509SKI`, `KeyValue`, `RSAKeyValue`, `Modulus` and `Exponent`; for ECDH-ES `AgreementMethod`, `KeyDerivationMethod`, `ConcatKDFParams`, `OriginatorKeyInfo`, `RecipientKeyInfo`, `ECKeyValue`, `NamedCurve` and `PublicKey`) | `xenc:CipherReference` with XPointer: 19 s. Transforms |
| `RetrievalMethod`, `DataReference` and `KeyReference` have a URI that is `#` and an ID of letters, digits, `_`, `-`, `.`, and no children. The ID must be the ID of an `EncryptedKey` (for `DataReference`: of the `EncryptedData`) in the same encrypted element. The process then puts each encrypted key in the `KeyInfo` of the encrypted data and removes the `RetrievalMethod`, so xmlsec follows no reference | References that make xmlsec look in other parts of the document or outside it |
| The `KeyInfo` of the `EncryptedData` has only `EncryptedKey` elements or one `RetrievalMethod` to one. The encrypted element has one `EncryptedData`, encrypted keys, and no other child: a direct `ds:Signature` is not part of the SAML shape. Encrypted data with no encrypted key is not decrypted. The content of the `KeyInfo` of an `EncryptedKey` is not used to select a key. An `EncryptedKey` is not in an `EncryptedKey` | This closes the gap "KeyInfo of encrypted data is not restricted to an encrypted key for our key", and content beside the encrypted data is not read |
| Not more than 8 `EncryptedKey` elements in one encrypted element | 56 encrypted elements with 8 encrypted keys each and 8 keys: 6.3 s |
| Not more than 64 private key operations for one message. Each key that is tried counts one operation for each encrypted key of the element. The count is for each try, not for each element. For an encrypted element that no verified signature covers, each key counts before the first try | 56 encrypted elements with 8 encrypted keys each and 8 keys: 6.3 s. One operation takes 2 to 3 ms with Fil-C, so 64 operations take 0.2 s |
| The algorithms of the data and of the key transport are in the permitted lists | Weak algorithms |
| Not more than 4 levels of encrypted elements in encrypted elements. Not more than 8 encrypted elements in one child of the root | Many decryptions |
| The decrypted data goes to a buffer. The `<` and `=` counts apply to it. Then the parser reads it in the context of the encrypted element, and the process examines the result before it is in the tree. Only data that obeys each rule of this table replaces the encrypted data | Decrypted data that is larger than the limits. A decryption that fails does not change the document |
| The decrypted data must be the one element that the encrypted element is for (`Assertion` in `EncryptedAssertion`, `NameID` in `EncryptedID`, `Attribute` in `EncryptedAttribute`). All structure rules apply again, with the levels and namespaces of the elements around it. An ID in it must not be in the document | A depth limit that starts again in decrypted data |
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
- Encrypted data that no verified signature covers can be changed by an attacker. Its
  decrypted data is in the document only if it is an assertion with a verified signature
  of its own. Each other case is "not decrypted": an assertion with no signature, with a
  signature that is not valid, or with two signatures. The message is not refused for
  that signature, and the element is not in `removed`. Changed data that is still an
  assertion thus has the answer of data that is not XML. An `EncryptedID` or an
  `EncryptedAttribute` that no verified signature covers is not decrypted: it cannot
  have a signature of its own. The limits do not tell the cases apart: the signature
  and the private key operations of each key count before the decryption.
- Data of AES-CBC or 3DES-CBC that no verified signature covers is not decrypted, and
  it uses no private key operation. These algorithms do not protect the integrity of
  the data. A signature of the decrypted assertion does not cover all of it: the
  process removes the `ds:KeyInfo` of a signature and does not read it, and the
  canonical form has no comments. Changed data that changes only such a part would
  still have a verified signature, and its answer would be different from the answer
  for data that is not XML. Data of AES-GCM cannot be changed with no key, so it is
  decrypted with no signature around it. An identity provider that signs only the
  assertion must thus encrypt with AES-GCM, or sign the response too. No setting
  permits the CBC case.
- Not closed: time. Data that is XML takes more time to examine than data that is not,
  and a signature takes more time again. The time limit of a request and the small size
  of the data make this difference hard to measure from outside.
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
- AES-GCM has authentication and no padding oracle. The setting `restrictions` (section 10.5)
  can remove AES-CBC and RSA PKCS #1 v1.5 for each peer. The process examines its lists
  before the first private key operation, and the answer is that of each other failure.
- An `xmlenc#rsa-oaep-mgf1p` key transport can have one `xenc:OAEPparams` and one
  `ds:DigestMethod`, in each order, with a digest of the permitted list. No digest means
  SHA-1. OpenSAML always names the digest. The mask is always MGF1 with SHA-1: an
  `xenc11:MGF` is refused, as XML Encryption 1.1 (section 5.5.2) requires. Other children
  are refused.
- An `xmlenc11#rsa-oaep` key transport has one digest and one MGF, both SHA-256 or a longer
  SHA-2 hash, and the two have the same hash. Other children are refused. It is an eIDAS
  transport: the content is AES-GCM with 128 or 256 bits, and the local RSA key has 3072
  bits at least.
- An ECDH-ES key agreement has one ConcatKDF with a SHA-2 digest of 256 bits or longer, one
  originator EC public key on NIST P-256, P-384 or P-521, and one recipient key
  information. A `KA-Nonce` is refused: this version does not add it to the derived key.
  This is a **reduced profile** of eIDAS, whose receivers must support the nonce: a peer
  that uses ECDH-ES with a nonce is refused, and one with no nonce is not. The content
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
- A result agrees with the bounds of the shapes that it shares with the parameters. In a
  message of a peer, an optional text attribute of a `NameID`, a `NameIDPolicy`, an
  `Attribute` or an `IDPEntry` that is empty (`Format=""`) is absent in the result. A text
  of more than 2048 bytes in these elements or in a status code, and an authentication
  context URI that is empty or longer, refuse the message as `malformed`. A
  `StatusMessage` is cut to 2048 bytes: a caller must see why a login failed.
- `maxLength` of a schema is the limit of the process in bytes, and a validator counts
  characters. A list of a shape that is also a result can have 100000 items in its schema,
  the maximum of `limits.elements`; as a parameter it has 256 at most.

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
| `RequestedAuthnContext` | `{comparison, class_refs, decl_refs}`. A request that the process read can have each `Comparison` of SAML. In `authn_request.create`, `comparison` is `exact` or `minimum`: the process has no check of a response for `maximum` and `better`, so it does not ask for them |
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
  `authn_statement`.
- Each assertion is for the service provider `sp`, under each profile. Each list of
  `audiences` has `sp`, and can have more entities. The default is one list with `sp`. A
  list without it is refused with `invalid_params` and the detail `audiences`. The
  `recipient` of the subject confirmation is the location of an HTTP-POST assertion
  consumer service in the metadata of the service provider. The default is the destination.
  A different value is refused with `invalid_params` and the detail `recipient`.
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
  settings selects AES with 128 or 256 bits, GCM or CBC. With CBC, use
  `response.signing=both`: a service provider with the rule of section 6.7 does not
  decrypt CBC data that no signature covers. `response.key_transport` selects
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
The method `metadata.sign` gives it as a signed `md:EntityDescriptor` (section 13.1.6).
The caller serves those bytes. The operator writes no XML.

## 9. Metadata of peers

### 9.1 The metadata directory

The process reads the metadata of a peer from one directory. It only reads: it makes no
network request, and it writes, changes and deletes no file in the directory. The caller
fills the directory.

- All processes of a user share one directory, also processes of different pools. The
  metadata of a peer does not depend on the local entity, so one file serves each pool.
- The option `--metadata-dir` names the directory. It must exist, be a directory, and
  not be writable by group or other users; the process refuses with status 2 otherwise.
  The caller must be able to write it.
- The option is necessary in the modes `sp`, `idp` and `peers`. With no `--metadata-dir`
  the process refuses with status 2. There is no default directory: a name that each user
  of the machine knows, in a directory that the environment variable `TMPDIR` gives, must
  not decide which peers are trusted. The process reads no environment variable, and it
  makes no directory.
- `process.describe` gives the absolute path of the directory.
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

### 9.3 Missing, stale and expired files: the caller reconciles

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
- A publication host uses `feed.verify` in the `feed` mode and `descriptor.sign` in the
  `publish` mode (section 13.5). With its signed descriptors, `metadata.trust: signed` and
  the publisher certificate replace `source` mode.

A process with neither setting is refused at start, and `metadata.trust: source` with a
trust certificate is refused as contradictory. `process.describe` gives the effective
`metadata_trust` and `metadata_trust_certificates`, and the start log line has the same two
fields. The modes `feed` and `publish` read no peer metadata and do not have them. An
operator therefore sees whether the signature check is active.

The directory must be writable only by the caller. A process that can write a file there
can add an identity provider; in `source` mode that is enough, in `signed` mode it is not.

In `signed` mode the algorithms of the root signature have rules of their own. The signer can
be a federation and not the peer, so the lists of a message and the setting `restrictions`
do not apply:

- `metadata.signature_algorithms` and `metadata.digest_algorithms` are the permitted
  algorithms for the metadata of each peer. An absent list does not restrict.
- For a peer with the profile `saml2int` or `eidas`, SHA-1 and SHA-224 are refused, in the
  signature algorithm and in the digest, with no setting. The metadata has the keys that
  each other rule of the profile trusts.

A refused algorithm is a `metadata` error with the cause `signature`. Its `rule` is
`restrictions-ALG-01` for a list of the settings, and `saml2int-SDP-ALG01` or `eidas-ALG-01`
for a profile. The two lists do not apply to the feeds of `feed.verify`.

### 9.6 What the process reads from a file

Only what the process itself uses, from the role descriptor of the role that the local
entity does not have (`IDPSSODescriptor` for a local `sp`, `SPSSODescriptor` for a local
`idp`):

| Data | Use |
| --- | --- |
| `entityID`, `validUntil` | Lookup and validity |
| Signing certificates: `KeyDescriptor` with the use `signing` or with no use | Verification of messages |
| Encryption certificates: the use `encryption` or no use | Encryption of assertions |
| `SingleSignOnService`, `AssertionConsumerService`, `SingleLogoutService` | The destination of outgoing messages. The check of the assertion consumer URL of a request. The process ignores an endpoint with a binding that it does not use. For a binding that it uses, the `Location`, and the `ResponseLocation` if the endpoint has one, must be an http or https URL of 2048 characters at most: the caller sends the browser to the `destination` of a result. A different value makes the metadata invalid, also for `metadata.describe`: the process does not choose a different endpoint in its place |
| `WantAuthnRequestsSigned`, `AuthnRequestsSigned`, `WantAssertionsSigned` | Signature decisions |

- All other content is ignored by the verification and by the create methods: other role
  descriptors, UI information, the organization, contacts, entity attributes, scopes and
  other extensions. A caller that needs it (for a consent page, or for attribute release)
  gets it with `metadata.describe` (section 9.8).
- The process uses the first 8 different certificates for each use (`limits.certificates`).
  A certificate with the two uses counts for each of them. More are ignored for that use,
  and the log has the event `certificates_ignored`. (Many certificates multiply the cost of
  each signature that does not verify.)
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
| `signature` | `metadata.trust: signed` (or certificates with no setting, which mean signed) and the signature is not valid, or its algorithm is not permitted (section 9.5) | The same |
| `no_role` | The file has no role descriptor for the role of the method. A message can cause it, because the message names the entity and the method selects the role | Refuse. Do not remove the file and do not get a new one |
| `no_certificate` | The message has a signature, and the metadata has no signing certificate for the role. A message with no signature does not need a certificate: a service provider that does not sign its requests has none | Refuse |
| `no_endpoint` | The metadata has no endpoint that the method needs | Refuse |

Each `metadata` error has the `entity` and the `path`. A message that names no entity is not a
`metadata` error: it is refused with `issuer` and the detail `no_issuer` (section 6.5).

### 9.8 `metadata.describe`

The method gives the facts of a metadata file that the verification does not return, so that
the caller does not parse the XML of the metadata. It reads the file with the rules of
sections 9.2 to 9.5 and gives the same errors. A file that does not have the role gives
`no_role`.

- Parameters: `entity`, the entity ID of the peer. `role`, the role descriptor to read
  (`sp` or `idp`). In `sp` and `idp` modes the default is the role that the local entity
  does not have. In `peers` mode the parameter is necessary. `extension_names`, a list of
  element names (`{namespace, name}`), 64 at most.
- The result is a projection of the descriptor (section 13.1): the content of the file for
  one role, with the names and the forms of `descriptor.schema.json`. It has `role` and
  `entity_id`, the flags of the role, the endpoint lists (`assertion_consumer_services`,
  `single_sign_on_services`, `single_logout_services`), `name_id_formats`, `ui_info`,
  `attribute_consuming_services`, `discovery_responses`, `eidas`, `attributes`, `scopes`,
  `disco_hints`, `organization`, `contacts`, `registration`, `entity_attributes` and
  `algorithm_support`. It does not have `keys`. It has `conforms_to`, the canonical peer
  metadata conformance list of the selected role, computed by `check_peer_metadata` rules
  (13.5.2). It also has `metadata`, the facts of the file (`MetadataUse`), which the
  descriptor does not have: its path, its `validUntil`, its age, and `sha256`, the SHA-256 of
  the bytes that the process read. Each verified message has the same `metadata`.
- An endpoint list has the endpoints with the bindings of the descriptor, in document
  order. An endpoint with another binding is not in it, and an assertion consumer service
  is in it only with the binding HTTP-POST and an `index`. `default_index` of an indexed
  list is the index of the item that the rule of SAML Metadata 2.2.3 selects: the first item
  with `isDefault` true, else the first one with no `isDefault`, else the first one. The
  process uses the same function to select the default assertion consumer service.
- `scopes` has the domains that the metadata of an identity provider claims. The process does
  not compare them with the attributes of a response: the host does this (section 1.1). The
  list is as trustworthy as the metadata (section 9.5). A peer with no `scopes` has no scope,
  and not each scope.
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

- The certificates of the local entity are those of the descriptor. The private keys of
  `sp` and `idp` are the files (PEM) of two key directories (section 10.1.1): the active
  keys of `--active-keys DIR` and the retired keys of `--retired-keys DIR`. The process has
  no certificate files.
- At start the process pairs each private key with the certificates of the descriptor that
  have the same public key. It checks that the key size is sufficient (RSA 2048 bits or
  more, EC P-256 or more). Section 13.2 has the rules for a key or a certificate that has
  no pair.
- Keys are files that are named at start. A request cannot give a private key or a path.
  Reason: a path in a request would let a caller with a defect read any file, and a key in
  a request would put key bytes in the request line, in buffers and maybe in logs.
- Each command that reads a private key (`sp` and `idp` in the `jsonrpc`, `check`,
  `self-test` and `sign-metadata` subcommands, and `publish` in the `jsonrpc`, `check` and
  `self-test` subcommands) has the same rules for the key file. It is a regular file of
  64 KiB at most, with one PEM private key with no password. Only white space may come
  before or after the PEM block: a second key, a certificate or other text in the file
  refuses the start, so that a file never holds a key that the process ignores. A symbolic
  link to such a file is permitted: each file of a Kubernetes secret is a symbolic link. In
  a key directory the link must resolve inside the directory (section 10.1.1);
  `--signing-key` and `--publisher-key` name one file, and their link can resolve anywhere.
  The `peers` and `feed` modes open no private key.
- If the group or other users have a permission for the key file, the log has the warning
  `key_permissions`, and the command continues. It is not an error, because a Kubernetes
  secret has the mode 0644 by default, and a process that is not root reads a secret with
  the permission of its group (`fsGroup`).
- A request cannot give a certificate. The certificates of a peer come from its metadata.
- The key that signs is the key of the first signing certificate of the descriptor, in
  document order, that has a private key.
- Key rotation for signatures: add the new certificate to the descriptor as the second
  signing certificate and put its key file in the active key directory. Publish. Wait
  until the peers have the new metadata. Move the new certificate to the first place.
  Wait. Remove the old certificate and its key file.
- Each key that has an encryption certificate in the descriptor is tried for decryption,
  and each retired key (section 13.2).
- Key rotation for encryption: add the new encryption certificate to the descriptor and put
  its key file in the active key directory. Publish. When the peers have the new metadata,
  remove the old certificate from the descriptor and move its key file from the active to
  the retired key directory: the name of the file does not change. Publish. When no peer
  can have the old metadata, remove the file from the retired key directory.
- The process has no limit for the number of keys. The limits are for what a message or
  the metadata of a peer controls.

#### 10.1.1 Key directories

`--active-keys DIR` is necessary for `sp` and `idp`. `--retired-keys DIR` is optional; with
no option the process has no retired key. The settings `active_keys` and `retired_keys`
are the same (section 13.3). Each one is one directory, not a list. At start, for each
directory:

- The process opens the directory, and refuses the start if it cannot (it does not exist,
  it is not a directory, or the user of the process cannot read it). The path of the
  directory can be a symbolic link.
- It reads the names of the entries. It ignores `.` and each name that starts with `..`:
  a Kubernetes secret volume has the entries `..data` and `..<time>` of its present
  version, and no key of an operator has such a name. Each other entry must have the name
  of a key file, and the process refuses the start otherwise, also for a hidden file or a
  temporary file: a file that is in the directory by mistake is not silently left there.
- The name of a key file is `spki-sha256-`, 64 lowercase hexadecimal digits, and `.pem`:

  ```
  key-file-name = "spki-sha256-" 64HEXLC ".pem"
  HEXLC         = "0"-"9" / "a"-"f"
  ```

  The digits are the SHA-256 of the DER bytes of the SubjectPublicKeyInfo of the public
  key of the private key in the file: `openssl pkey -in KEY -pubout -outform DER | sha256sum`.
  The name has no other form: no uppercase digit, no prefix of the hash, no other suffix.
- The process opens each key file inside the directory. A symbolic link is followed only
  if it resolves inside the directory, as the files of a Kubernetes secret do (`NAME` is a
  link to `..data/NAME`, and `..data` is a link to `..<time>`). An absolute link, and a
  link that goes out of the directory, refuse the start.
- The file has the rules of a key file (section 10.1): a regular file of 64 KiB at most,
  one PEM private key with no password, RSA of 2048 bits or EC of 256 bits at least, and
  the warning `key_permissions` for a file that the group or other users can access. A
  file with a certificate or a public key is refused: it is not a private key.
- The process computes the SHA-256 of the SubjectPublicKeyInfo of the key and refuses the
  start if it is not the hash of the name. Thus the name says which key a file has, and an
  operator can find the file of a certificate of the descriptor from the hash of its
  public key.
- The keys are in the order of their names.

After that:

- The active key directory must have one key at least. An empty directory refuses the
  start. The retired key directory can be empty.
- The active keys are paired with the certificates of the descriptor (section 13.2), and
  the retired keys are checked against them (`descriptor-PAIR-04`).
- A key that is in both directories refuses the start. The name of a key file comes from
  its key, so the same key has the same name in both directories. Key rotation moves the
  file from one directory to the other; it never copies it.
- Two files of one directory cannot have the same key, because they would have the same
  name.

Reason: one directory for each role makes rotation a move of a file, and a Kubernetes
secret can be mounted as a directory with no list of files in the command line. The name
of a file is checked against its key, so a wrong file or a wrong name is an error at
start and not a key that the process uses by mistake.

### 10.2 What is never in a result or a log

- Private keys, and bytes of them.
- Decrypted session keys.
- The paths of key files and key directories in a result. An error at start and the
  warning `key_permissions` have the path, on stderr. The log line `start` does not have
  it.
- The content of a message in a log.

`process.describe` gives the names of the keys and their certificates. For `sp` and `idp`
it also reports `conforms_to`, the profile list of the local descriptor.

### 10.3 Permitted algorithms

The lists for incoming messages. They keep SHA-1, Triple DES and RSA PKCS #1 v1.5, because
pysaml2 makes them and identity providers use them. The lists are constants of the code
(`src/algorithms.cpp`): no setting makes them longer. A strict profile and the settings of
section 10.5 make them shorter.

| Type | Permitted |
| --- | --- |
| Signature | RSA with PKCS #1 v1.5, RSA-PSS with SHA-256, SHA-384 or SHA-512, and ECDSA, with SHA-1, SHA-224, SHA-256, SHA-384, SHA-512. HMAC is never permitted. The key of the certificate is RSA of 2048 bits or EC of 256 bits at least, under each profile. An RSA-PSS key has 3072 bits at least |
| Digest | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 |
| Data encryption | AES-CBC and AES-GCM with 128, 192, 256 bits. Triple DES CBC |
| Key transport | RSA-OAEP (two identifiers), RSA PKCS #1 v1.5. The `xmlenc#rsa-oaep-mgf1p` form can have one `ds:DigestMethod` with a digest of this table, and no `xenc11:MGF`. The `xmlenc11#rsa-oaep` form must have one `ds:DigestMethod` and one `xenc11:MGF`, both SHA-256 or a longer SHA-2 hash, with the same hash |
| Key agreement | ECDH-ES with ConcatKDF (SHA-256 or a longer SHA-2 hash) and KW-AES-128 or KW-AES-256. Inbound peer curves: NIST P-256, P-384, P-521. Local eIDAS EC keys: P-384 or P-521 only. No `KA-Nonce` (reduced profile, section 6.7) |
| Canonicalization | Exclusive, with or without comments. Fixed |
| Transforms | Enveloped signature, exclusive canonicalization. Fixed |

For messages that the process makes: RSA or ECDSA with SHA-256 and the SHA-256 digest,
with the RSA padding of `signature.rsa_padding`; AES-GCM or AES-CBC with 128 or 256 bits
(`response.encryption_algorithm`); the key transport of `response.key_transport`: RSA-OAEP
or ECDH-ES. The eIDAS transports use AES-GCM.

An algorithm that is not permitted in a signature makes the signature not valid for the
rules of 6.4.3. An encrypted element with an algorithm that is not permitted stays
encrypted.

A signature with a smaller key is not valid (`not_verified`), and no setting permits it. The
log then has the warning `certificate_key_too_small` (section 12.3). A trust certificate
of the metadata and a pinned certificate of a feed with such a key refuse the start.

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

### 10.5 Restrictions of the settings

The setting `restrictions` makes the lists of section 10.3 shorter for the incoming messages
of each peer, in the modes `sp` and `idp`. It is for a deployment that must refuse SHA-1 or
AES-CBC and that does not use a strict profile, or that needs more than its profile.

```json
{"restrictions": {
  "default": {
    "signature_algorithms": ["rsa-sha256", "ecdsa-sha256"],
    "digest_algorithms": ["sha256"],
    "encryption_algorithms": ["aes128-gcm", "aes256-gcm"],
    "key_transport_algorithms": ["rsa-oaep-mgf1p", "rsa-oaep"]
  },
  "peers": {
    "https://old-idp.example.org/metadata": {
      "signature_algorithms": ["rsa-sha1", "rsa-sha256"],
      "digest_algorithms": ["sha1", "sha256"]
    }
  }
}}
```

- A message must obey the lists of section 10.3, the rules of the profile of the peer and the
  restrictions of the peer. A list never permits an algorithm that one of the others refuses.
- Each list is optional, and an absent list does not restrict. The words are those of
  `settings.schema.json`. `ecdh-es` is the key agreement of section 6.7.
- `peers` has exact entity IDs. An entry replaces all of `default`: in the example, the old
  peer can use each encryption algorithm. The issuer of the message selects the entry, as it
  selects the profile (section 6.5).
- `signature_algorithms` is also for the `SigAlg` of a query string (section 6.8).
- The setting has lists and not a switch "no legacy algorithms": the meaning of a list does not change
  with a new version.
- The caller cannot select, relax or omit a restriction: a request has no parameter for it
  (section 4.1.1). A caller that forgets a parameter would otherwise get the weaker rule, and
  the issuer of a logout request is not known before the verification.
- A contradiction refuses the start: an empty list, a word that is not known or is there two
  times, and lists that permit nothing with the profile of the peer.
- A signature with a refused algorithm is not valid, with the detail `not_permitted` and the
  rule `restrictions-ALG-01`. An encrypted element with a refused algorithm stays encrypted,
  and the answer does not tell the cause (section 6.7).
- The setting has only algorithms. The host cannot make these checks: an algorithm must be
  refused before the private key operation, and `signatures` is not a signal to decide on
  (section 6.9). Each other rule for one peer, for example encrypted assertions, is a check of
  the host on the result (section 1.1).
- The restrictions do not change the messages and the metadata that the process makes.
  `algorithm_support` of the descriptor tells the peers what they can use.
- `process.describe` gives the lists in `restrictions`.

## 11. Limits

"Fixed" is a constant of the code. The other limits have the name of their setting (section 13.3) and the range that the process checks. No request can change a limit.

The defaults are for the time limit of 500 ms: the tests measure the worst messages with them, and each takes 0.2 s or less. A larger limit makes a hostile message cost more. The measured cost of a namespace URI is its size times the number of elements that use it: 9000 signed elements with a URI of 2048 bytes take 0.2 s. An operator who raises a limit must measure again, or raise the time limit of the caller with it. A limit from outside the process (section 4.6) stops a process that uses too much memory.

| Limit | Default | Kind |
| --- | --- | --- |
| Request line | 4 MiB | Fixed |
| Response line | 8 MiB | Fixed |
| Time for a request | 500 ms, recommended | The caller (section 4.3) |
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

There is no option to disable the parser limits. The ID attribute of SAML is `ID`.

## 12. Errors and logs

### 12.1 JSON-RPC errors

| Code | Name | Meaning |
| --- | --- | --- |
| -32700 | `parse_error` | The line is not JSON |
| -32600 | `invalid_request` | Not a JSON-RPC 2.0 request object |
| -32601 | `method_not_found` | The method does not exist, or the current mode allowlist does not have it. The check runs before parameter decoding |
| -32602 | `invalid_params` | A parameter is missing, has a wrong type, or is not in the schema. For a create method also: the message that the parameters make breaks a rule for incoming messages; `detail` names the rule |
| -32603 | `internal_error` | A library failed for a cause that is not the message |
| -32001 | `limit` | The request or the message is more than a limit. With `response_too_large` the result is: for a create method the parameters are the cause |
| -32002 | `malformed` | The message is not XML, or not the SAML shape |
| -32003 | `signature` | A necessary signature is missing or not valid |
| -32004 | `metadata` | The metadata directory has no usable file for the peer. `data.cause` is from 9.7, and `data.path` is where the caller writes the file |
| -32005 | `condition` | A SAML check failed. `data.check` names it |
| -32006 | `issuer` | The issuer rules of 6.5 |
| -32007 | `unsupported` | A message type, an encoding or a version that this version does not have |
| -32008 | `status` | `response.verify` only: the response passed the checks and its status is not `Success`. The identity provider reports a failed login. `data.signed` tells if a verified signature covers the root; `data.status` (`code`, `sub_codes`, `message`) is there only then. `data.not_decrypted` is the count of the result |

The code -32008 is no fault: the message is good, and the login failed at the identity
provider. The codes from -32001 to -32007 are faults of the message, except `internal_error`, the
`metadata` causes of 9.7 that are faults of the source, and `response_too_large` of a
create method. A fault of the deployment or of the caller has a JSON-RPC code.

`error.data` has `reason` (the name of the table), a `detail` code that is stable (for
example `too_many_elements`), and for some errors the members of this table. `message` is
English text for the operator and can change. The caller must use the code and `data`.

| Member | Errors | Meaning |
| --- | --- | --- |
| `rule` | Each error that a rule with an ID causes | The ID of the rule of a profile (`saml2int-SDP-IDP10`) of the descriptor (`descriptor-CERT-03`) or of the setting `restrictions` (`restrictions-ALG-01`). `process.describe` lists the rules of the profiles in use. With no such rule, the member is absent |
| `cause` | `metadata` | The cause of section 9.7 |
| `check` | `condition` | The name of the check |
| `entity` | `metadata`, `issuer` | The entity ID of the peer. An `issuer` error for a message with no issuer does not have it |
| `path` | `metadata` | Where the caller writes the file |
| `signed`, `status`, `not_decrypted` | `status` | The row of -32008 |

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
| `start` | `info` | The process reads requests | `version`, and `settings_sha256` with `--settings`: the SHA-256 of the settings file. In the modes `sp`, `idp` and `peers` also `metadata_trust` and `metadata_trust_certificates` |
| `request` | `info`, or `warning` for an error | One response is written | `id`, `method`, `code`, `ms` |
| `key_permissions` | `warning` | The group or other users have a permission for a private key file (section 10.1). It is before `start` | `path`, `message` |
| `certificate_without_key` | `info` | A signing certificate of the descriptor has no key (section 13.2). It is before `start`, one line for each certificate | `certificate`: its SHA-256, `message` |
| `certificate_key_too_small` | `warning` | The metadata of a peer has a signing certificate whose key is smaller than RSA 2048 bits or EC 256 bits (section 10.3). It is before the `request` line of the request that read the file | `entity`: the entity ID of the peer, `certificates`: the number of these certificates |
| `certificates_ignored` | `warning` | The metadata of a peer has more certificates for a use than `limits.certificates` (section 9.6). It is before the `request` line of the request that read the file | `entity`: the entity ID of the peer, `certificates`: the number of certificates that are ignored for one use at least |
| `weak_setting` | `warning` | A setting makes a check weaker than its default: `metadata.max_age_seconds` is 0 (no limit) or larger than the default, or `checks.clock_skew_seconds` or `checks.max_message_age_seconds` is larger than the default. It is after `start`, one line for each setting, in the modes that use the setting | `setting`: its path, `value`, `default` |
| `stop` | `info`, `warning` for a request that was cut, or `error` for an exception | The end of stdin, a stdin read error, stdin that ends in a line (the cause `incomplete request`, status 1), or stdout is closed. Also an exception that no code catches in a request, before the process stops with status 133 (section 4.4) | `cause`: `end of stdin`, `stdin error`, `incomplete request`, `stdout is closed` or `exception`. With `exception` also `id` and `method` of the request (`""` if they were not read) and `message`, the text of the exception with 256 bytes at most |
| `max_requests` | `info` | The process wrote the response of its last request (section 4.5) and stops with status 0 | `requests` |
| `metadata_sign` | `info` | `sp|idp sign-metadata` wrote signed XML to stdout | `sha256`, `conforms_to`, `valid_until`; no output path and no key material |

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
| `role` | The role of the entity: `sp` or `idp`. The mode must agree with it |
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
- A certificate file (`"source": "file"`) is beneath the directory of the descriptor
  file. A relative path is relative to that directory. An absolute path, a path with `..`
  and a symbolic link are accepted only if the file that they give is beneath that
  directory; a different path refuses the start (`descriptor-CERT-01`).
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
| `assertion_consumer_services` (sp) | role | `md:AssertionConsumerService` | `default_index` and `endpoints`. The binding is `post`. The indexes are different (`descriptor-INDEX-01`) and the default is one of them (`descriptor-INDEX-02`) |
| `single_sign_on_services` (idp) | role | `md:SingleSignOnService` | `binding` is `post` or `redirect` |
| `single_logout_services` | role | `md:SingleLogoutService` | `response_location` is optional. In each list of endpoints, a binding with a location is there one time (`descriptor-ENDPOINT-01`) |
| `name_id_formats` | role | `md:NameIDFormat` | |
| `attribute_consuming_services` (sp) | role | `md:AttributeConsumingService` | `default_index` and `services`, with the same two rules for the indexes |
| `attributes` (idp) | role | `saml:Attribute` of the role | |
| `scopes` (idp) | role | `shibmd:Scope` | `{"match": "literal", "value"}` or `{"match": "regexp", "pattern"}` |
| `ui_info` | role | `mdui:UIInfo` | One item at most for a language in a list (`descriptor-LANG-01`) |
| `disco_hints` (idp) | role | `mdui:DiscoHints` | |
| `discovery_responses` (sp) | role | `idpdisc:DiscoveryResponse` | |
| `eidas` | role and entity | `eidas:NodeCountry` in the role, `eidas:SPType` (sp) in the entity | Necessary with `eidas` in `conforms_to`, and not permitted without it |
| `role_extensions` | role | Other elements of `md:Extensions` of the role | Section 13.1.4 |
| `organization`, `contacts` | entity | `md:Organization`, `md:ContactPerson` | An e-mail address is a `mailto:` URI |
| `registration` | entity | `mdrpi:RegistrationInfo` | A registrar writes it |
| `entity_attributes` | entity | `mdattr:EntityAttributes` | A value is `{"type": "text", "text"}` or `{"type": "typed_text", "xsi_type", "text"}`. A name with its name format is there one time (`descriptor-ATTR-01`) |
| `algorithm_support` | entity | `alg:DigestMethod`, `alg:SigningMethod` | `max_key_bits` is not less than `min_key_bits` (`descriptor-ALG-02`) |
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
  list leaves no member out, adds none and gives no default, and it is not in the local
  descriptor XML. A published descriptor has the separate peer conformance claim of section
  13.5.2.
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
  two.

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
   `metadata.sign`. If the result is different, the executable has a defect: the start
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
   (`descriptor-XML-01`). The other causes have the codes `descriptor-XML-02` to `-16`.

The reader of the metadata of a peer (sections 9.4 and 9.6) is a different reader. It
reads what the process uses and ignores the remainder.

#### 13.1.6 `metadata.sign`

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
  the method, and `process.describe` does not list it. `validUntil` is not after the end of a
  certificate of the descriptor: the earlier time is used. If a certificate is not valid
  at the time of the call, the method refuses (`descriptor-CERT-03`): metadata must not
  publish a key whose certificate is not valid. If the time is not after the present time,
  for example in the last second of a certificate, the method refuses
  (`descriptor-ISSUE-01`).
- **The signature** is enveloped, the first child of the root, with one reference with an
  empty URI, exclusive canonicalization, SHA-256, and the signing certificate in
  `ds:KeyInfo`. The `PrefixList` has `xs`, the prefix that the type of an attribute value
  uses (6.3.1). The key is the signing key of the entity: the first key of `keys` that
  signs and has a private key. `saml-glovebox sp|idp sign-metadata` makes the same signature (section
  13.4.3).
- **The signature method** is that of the table of section 13.4.3, the one table of the
  three descriptor signers (`sign-metadata`, `metadata.sign` and `descriptor.sign`):
  ECDSA-SHA256 for an EC key; for an RSA key, RSA-PSS-SHA256 when `conforms_to` has
  `eidas` and RSA-SHA256 otherwise. The setting `signature.rsa_padding` is for messages
  and is not read. The start checks that the algorithm support of the descriptor permits
  the method of the table. So the metadata has the method that each profile in use needs,
  and one process gives one document.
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

`process.describe` gives `descriptor_sha256`, the SHA-256 of the bytes of the descriptor
file, and the certificates. It does not identify the XML, which is different for each
call.

### 13.2 Keys and certificates must agree

| At start | Action |
| --- | --- |
| An active key whose public key is in no certificate of the descriptor | Error. The process would use a key that the peers do not know |
| An encryption certificate (the use `encryption`, or no use) with no key | Error. A peer would encrypt for a key that the process does not have |
| A signing certificate with no key | Permitted, with the log line `certificate_without_key`. It is the usual state for the new certificate at the start of a rotation, before the key is deployed. One signing certificate at least must have a key |
| `signature.rsa_padding=pss` and a signing key that is not RSA, or an RSA key of less than 3072 bits | Error. PSS describes an RSA signature; an ECDSA key cannot make one. An RSA-PSS key has 3072 bits at least (section 10.3) |
| A retired key whose public key is in a certificate of the descriptor | Error. A retired key is one that the descriptor does not have |
| A retired key that is also an active key | Error. A key has one role: rotation moves its file from one directory to the other |

An active key is a key file of `--active-keys DIR`, and a retired key is a key file of
`--retired-keys DIR` (section 10.1.1). A retired key is used only to decrypt, and no
certificate of the descriptor has it. It is for the time after an encryption certificate
left the descriptor: peers with old metadata encrypt for that certificate for some time.
The operator removes the file when that time is over.

A certificate of the descriptor is the certificate of a key of `keys` (section 13.1). The
rows have these codes:

| At start | Code |
| --- | --- |
| An active key whose public key is in no certificate of the descriptor | `descriptor-PAIR-01` |
| A certificate of a key that encrypts, with no private key | `descriptor-PAIR-02` |
| No certificate of a key that signs has a private key | `descriptor-PAIR-03` |
| A retired key whose public key is in a certificate of the descriptor | `descriptor-PAIR-04` |
| A certificate two times in keys that have a use in common | `descriptor-CERT-02` |

`saml-glovebox sp|idp sign-metadata` (section 13.4) has one more code: `descriptor-PAIR-05`, a `--signing-key`
whose public key is in no certificate, or in more than one certificate, of the keys that
sign.

The private keys stay in the key directories of the settings (`active_keys`,
`retired_keys`). The descriptor has public content only.

### 13.3 Settings

Each setting is a command line option, except `profile`, `restrictions` and `feed.sources`. A setting has
a default, or is necessary, or turns off its function when it is absent. `settings.schema.json`
and the help of each mode state which. The necessary ones are:

| Mode | Necessary |
| --- | --- |
| `sp`, `idp` | `descriptor`, `active_keys`, and the metadata trust |
| `peers` | The metadata trust |
| `feed` | `feed.sources`, `feed.input_dir`, `store.dir`, and `feed.certificates_dir` if a source has the mode `signature` |
| `publish` | `publisher.key`, `publisher.certificate`, `store.dir` and `publish.max_validity_seconds` |

The metadata trust is `metadata.trust` or `metadata.trust_certificate` (section 9.5).

A JSON file can give the settings that are not a path: `--settings FILE`.
A command line option overrides the value of the file. A settings file is for one mode:
its `mode` field is the mode of the command (`{"mode": "sp", ...}`), and it has no
command line option.

Each path of a file or a folder is only a command line option, and so is `sandbox`:

| Option | Modes |
| --- | --- |
| `--descriptor FILE`, `--active-keys DIR`, `--retired-keys DIR` | `sp`, `idp` |
| `--metadata-dir DIR`, `--metadata-trust-certificate FILE` | `sp`, `idp`, `peers` |
| `--feed-input-dir DIR`, `--feed-certificates-dir DIR` | `feed` |
| `--store-dir DIR` | `feed`, `publish` |
| `--publisher-key FILE`, `--publisher-certificate FILE` | `publish` |
| `--sandbox full\|syscalls\|off` | all five |

A settings file with one of these settings refuses the start: "the field descriptor of
the settings file is only a command line option: --descriptor". Thus the command line
alone states each file that the process reads, and the process restricts itself to them
before it opens the settings file (section 4.7). The settings file has one kind of path:
the `path` of a pinned certificate of `feed.sources`, which is beneath the folder of
`--feed-certificates-dir`.

The name of an option is the path of the setting in the file, with `-` in the place of `.`
and `_`:

| In the file | On the command line |
| --- | --- |
| `{"limits": {"elements": 10000}}` | `--limits-elements 10000` |
| `{"checks": {"clock_skew_seconds": 60}}` | `--checks-clock-skew-seconds 60` |
| `{"checks": {"allow_unsolicited": true}}` | `--checks-allow-unsolicited true` |
| `{"metadata": {"trust": "source"}}` | `--metadata-trust source` |
| `{"process": {"max_requests": 10000}}` | `--process-max-requests 10000` |

- The file gives a setting as a field in the object of its group. The path with a dot is
  not a name of a field: `{"limits.elements": 10000}` is a start error, "the settings file
  has the field limits.elements: write it as elements in the object limits".
- A setting that is a list (`metadata.trust_certificate`) is an option that can be given
  more than one time.
- The descriptor and the key directories are settings too: `--descriptor`,
  `--active-keys` and `--retired-keys`. Each one is one path, not a list. A process can
  start with no file.
- Each setting has a column: the role modes that use it (section 4.1.1). A mode reads only
  the settings of its column, and refuses the others at start with "the setting X is not
  for the Y mode", from an option and from the file. The parser, the help of each mode,
  `settings.schema.json` and `process.describe` come from the column, so they cannot be
  different. `sign-metadata` reads no settings.
- The `mode` field of the file is necessary, and it must be the mode of the command. A
  file without it ("the settings file has no field mode"), of another mode ("the settings
  file is for the idp mode, not the sp mode") or with a word that is not a mode is a start
  error. Thus `settings.schema.json` is a union with one branch for each mode, picked by
  `mode`: `definitions/modes` has the schema of each mode, with only the settings of its
  column, and `definitions/settings` has the schema of each setting once. A JSON Schema
  validator refuses a setting of another mode, as the process does.

  | Settings | Modes |
  | --- | --- |
  | `descriptor`, `active_keys`, `retired_keys`, `checks.enforce_destination_when_signed`, `checks.clock_skew_seconds`, `checks.max_message_age_seconds`, `signature.*`, `self_metadata.*`, `decryption.*`, `limits.signatures`, `limits.nested_levels`, `limits.encrypted_in_child`, `restrictions` | `sp`, `idp` |
  | `checks.allow_unsolicited`, `checks.enforce_audience`, `checks.enforce_authn_statement`, `verification.signature_policy` (the settings of `response.verify` only) | `sp` |
  | `response.*` | `idp` |
  | `metadata.*`, `profile`, `limits.certificates` | `sp`, `idp`, `peers` |
  | `limits.elements`, `limits.attributes`, `limits.namespaces` | `sp`, `idp`, `peers`, `publish` |
  | `limits.namespace_uri_bytes`, `limits.namespace_prefix_bytes`, `limits.inclusive_prefixes`, `process.max_requests`, `sandbox` | all five |
  | `feed.sources`, `feed.input_dir`, `feed.certificates_dir` | `feed` |
  | `store.dir` | `feed`, `publish` |
  | `publisher.key`, `publisher.certificate`, `publish.max_validity_seconds`, `mdrpi.publisher`, `assets_base_url` | `publish` |

- The setting `feed.sources` is an object in the file and has no command line option. It
  maps each exact source URL (`http`, `https` or `file`) to its trust decision:
  `{"https://fed.example.org/feed.xml": {"mode": "signature", "certificates":
  [{"sha256": "3F:9A:...", "path": "federation.pem"}], "require_valid_until": true}}`
  pins 1 to 16 certificates, and `{"mode": "configured", "require_valid_until": false}`
  is the trust of the operator. `require_valid_until` is necessary.
- A pinned certificate has two members, and the two are necessary. The file states the
  certificate, and the folder only has it:
  - `sha256` is the SHA-256 fingerprint of the certificate, of its DER bytes. It has one
    of two forms, in upper or lower case: 64 hexadecimal digits, or 32 pairs of digits
    with a colon between them (the output of `openssl x509 -noout -fingerprint -sha256`).
    A different form, also a SHA-1 fingerprint, refuses the start, and the message names
    the two forms.
  - `path` is the PEM file with the certificate, one certificate in it. It is absolute,
    or relative to the folder of `--feed-certificates-dir`. After the symbolic links, the
    file must be beneath that folder; a different file refuses the start. The process
    opens the file beneath the folder (`openat2` with `RESOLVE_BENEATH`).
  - The certificate of the file must have the fingerprint. An absent file, a file that is
    not one PEM certificate and a file with a different certificate refuse the start.
    Thus a different file in the folder cannot change the trust.
  - The process reads only the files that the sources name. It does not list the folder.
  - The process does not check the validity dates of a pinned certificate: the operator
    pins it. `process.describe` gives the end date of each one (`sources[].certificates[]`
    with `sha256` and `not_after`), and a host can alert on it.
  - `--feed-certificates-dir` is necessary if a source has the mode `signature`.
- `--feed-input-dir`, `--feed-certificates-dir` and `--store-dir` are folders (section
  4.1.1). The process opens them at start, and refuses a store that the group or other
  users can write.
- `publish.max_validity_seconds` (3600 to 31622400, no default) is the longest validity of
  a signed descriptor after the `now` of a request. `mdrpi.publisher` (at most 1024 bytes)
  is the publisher of the `mdrpi:PublicationInfo` that `descriptor.sign` adds. With it, a
  request gives `publication_id` and `creation_instant`; with no value, a request has
  neither. `assets_base_url` is an `http` or `https` URL that ends with `/`; with it,
  `descriptor.sign` changes each logo with a path to this URL plus the logo path.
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
- A relative path of an option is relative to the working directory of the process.
- The setting `profile` is an object in the file and has no command line option. It gives
  the interoperability profile of each peer: `web_sso` (the default), `saml2int` or
  `eidas`. The shape is a tagged union, not flags:
  `{"profile": {"default": {"name": "saml2int"}, "peers":
  {"https://idp.example.org/metadata": {"name": "web_sso"}}}}`. The `default` and `peers`
  members are optional. A peer is an exact entity ID; there are no patterns. The caller
  never selects a profile. A profile that the process cannot enforce refuses the start with
  the profile name in the error. `process.describe` gives the default, the peer map and the
  rule IDs of each profile in use.
- The setting `restrictions` is an object in the file and has no command line option. Section
  10.5 has its form and its rules.

A full file of the `sp` mode:

```json
{
  "mode": "sp",
  "limits": {"elements": 10000},
  "checks": {"clock_skew_seconds": 60, "allow_unsolicited": false},
  "profile": {"default": {"name": "web_sso"}},
  "signature": {"rsa_padding": "pss"},
  "metadata": {
    "max_age_seconds": 3600,
    "trust": "source"
  }
}
```

The command gives the paths:

```sh
saml-glovebox sp jsonrpc --settings sp-settings.json --descriptor sp.json \
    --active-keys /etc/saml-glovebox/keys/active \
    --retired-keys /etc/saml-glovebox/keys/retired \
    --metadata-dir /var/lib/saml-glovebox/metadata
```

For the `idp` mode, the settings also have `response` (`signing`, `encryption`, the
encryption algorithm and the key transport):

```json
{
  "mode": "idp",
  "response": {
    "signing": "both",
    "encryption": "required",
    "encryption_algorithm": "aes256-gcm",
    "key_transport": "rsa-oaep-sha256"
  },
  "metadata": {"trust": "source"}
}
```

The `sp` mode refuses a `response` setting at start: "the setting response.signing is not
for the sp mode". A test starts each example of a settings file in this document, with the
paths of the test.

The baseline that every profile adds to, and the tests that prove it, is
[docs/assurance/conformance-web-sso.md](docs/assurance/conformance-web-sso.md).

[settings.schema.json](settings.schema.json) is the JSON Schema of the file.
The executable has the file as bytes, and `saml-glovebox schema settings` writes them. A test
checks that the schema states the table of the settings: each setting with its type, its
description, its limits, its default and its words. The table has no setting that does
nothing.

A deployment that makes entities at run time (for example one virtual identity provider
for each community) writes one descriptor for each entity and starts a pool for it. No
method has a parameter that changes the entity.

### 13.4 Metadata generation and signing

`saml-glovebox sp|idp sign-metadata` is an offline subcommand. It writes the signed metadata of the local
entity to stdout, from the descriptor of section 13.1: the file that the process reads. A
release job or an operator uses it where no process runs, or to publish a document with a
key that the process does not have. The mode word names the role; the descriptor role must
agree with it.

The command and `metadata.sign` (section 13.1.6) use the same write (13.1.5), the same
signature and the same check. They are different only in the source of the key, of
`validUntil` and of the signature method.

#### 13.4.1 The command line

```
saml-glovebox sp|idp sign-metadata --descriptor FILE --signing-key FILE
                     --valid-until TIME [--now TIME]
saml-glovebox sp|idp sign-metadata --help
```

| Option | Meaning |
| --- | --- |
| `--descriptor FILE` | The descriptor of section 13.1. One file, necessary |
| `--signing-key FILE` | The private key that signs the metadata. One file, necessary |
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
   of `conforms_to` (13.1.3). A certificate file is beneath the directory of the
   descriptor, and a relative path is relative to it (`descriptor-CERT-01`,
   `descriptor-CERT-02`).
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

The three descriptor signers, `sign-metadata`, `metadata.sign` (section 13.1.6) and
`descriptor.sign` (section 13.5.2), make the same signature with the same table. The
signature is enveloped, the first child of the root
`md:EntityDescriptor`, one reference with an empty URI, exclusive canonicalization with
`xs` in the `PrefixList`, a SHA-256 digest, and the signing certificate in `ds:KeyInfo`.
xmlsec makes it (`signature_template` and `sign_template` in `src/build.cpp`).

The key and the profiles give the signature method. For `sign-metadata` and
`metadata.sign` the profiles are the `conforms_to` of the descriptor; for
`descriptor.sign` they are the computed conformance claims of the signed descriptor (one
role with `eidas` is enough):

| Key | The profiles have `eidas` | The profiles do not have `eidas` |
| --- | --- | --- |
| RSA | RSA-PSS-SHA256 | RSA-SHA256 (PKCS #1 v1.5) |
| EC | ECDSA-SHA256 | ECDSA-SHA256 |

This is the method that each profile of the list needs (section 13.1.3): saml2int needs
RSA-SHA256 and eIDAS needs RSA-PSS for an RSA key, so a descriptor with an RSA signing key
does not name the two. The setting `signature.rsa_padding` of the process is not read.
There is no option and no request parameter for a different method or digest.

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
3. Check the result as `metadata.sign` does: the strict reader gives the descriptor, with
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
- `saml-glovebox schema descriptor` writes `descriptor.schema.json`;
- the log line has no key material.

#### 13.4.6 Not in this version

- An encrypted private key, a passphrase, PKCS #11, an HSM or a key that an agent holds.
  The key is one unencrypted PEM file, as in section 10.1.
- Certificate chains in `ds:KeyInfo`: the command puts one signing certificate.
- `--valid-for` or a default `validUntil`. The time is absolute and explicit.

### 13.5 Publication of a signed metadata directory

Publication has two JSON-RPC methods in two separate role modes. `feed.verify` runs in the
keyless `feed` mode and verifies one feed body. `descriptor.sign` runs in the `publish`
mode with the publisher key and certificate and signs one descriptor. The host does the
network, download cache, selection, channel, manifest, release, logo and image work.
saml-glovebox does all XML parsing, signature checks, XML changes, signed output checks and
descriptor fact extraction. A separate packager can package the artifact directories under
`out` into OCI artifacts; registry state and push stay outside saml-glovebox. This section
is the contract for the two methods.

Both modes are batch modes (section 4.1.1): they read no clock. The trust of each feed
source, the folders and the publisher policy are settings, fixed at start:

```sh
saml-glovebox feed jsonrpc --settings feed.json \
    --feed-input-dir /var/lib/mdx/downloads --store-dir /var/lib/mdx/cas \
    --feed-certificates-dir /etc/mdx/feed-certificates
saml-glovebox publish jsonrpc --publisher-key publisher.key \
    --publisher-certificate publisher.crt --store-dir /var/lib/mdx/cas \
    --publish-max-validity-seconds 345600 --mdrpi-publisher https://mdq.example.org/
```

```json
{
  "mode": "feed",
  "feed": {
    "sources": {
      "https://fed.example.org/feed.xml": {
        "mode": "signature",
        "certificates": [
          {
            "sha256": "3f9a1c0e5b7d2a4f6e8c0b1d3f5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f02",
            "path": "federation.pem"
          }
        ],
        "require_valid_until": true
      }
    }
  }
}
```

The limits settings of the mode apply: `feed.verify` checks the signature of the feed and
the namespaces of the feed with them, and `descriptor.sign` parses the stored descriptor
with them. `process.max_requests` stops either process after its last response.

#### 13.5.1 `feed.verify` in the `feed` mode

The method takes `version` 1, the `url` of a feed source of the setting `feed.sources`, and
`input`, the name of the feed body inside the feed input folder. It has no trust data: a
URL that the settings do not name is `invalid_params` with `not_permitted`, and a member
such as `source`, `trust` or `out_dir` is `unknown_parameter`. `input` is a relative name
with no empty, `.` or `..` component (`wrong_type` otherwise); the process opens it beneath
the input folder for each of its two passes, and a name that is not a regular file there,
also by a symbolic link that leaves the folder, is an internal error with `read`. The
trust of the source is either `signature` with its pinned certificates and
`require_valid_until`, or `configured` with `require_valid_until`. The method has no
clock. It writes no bundle and changes no existing output on a refusal.

It writes the bundle `feeds/<body_sha256>/<verify_key>/` in the store with:

- `verified.json`: the URL, trust record, `feed_valid_until`, root publication, skip
  counts and the hashes of `descriptors.jsonl` and `skipped.jsonl`.
- `descriptors.jsonl`: one line for each descriptor with `entity_id`, `sha256`,
  `valid_until`, `roles` and `logos`.
- `descriptors/<descriptor_sha256>.xml` and `.json`: the descriptor XML and its facts. The
  XML declares on its root each namespace that only the feed declares and that a name or the
  prefix of an `xsi:type` in the descriptor uses. A prefix in other text is not resolved
  (section 6.3.1). The facts have the form of [entity.schema.json](entity.schema.json), which `saml-glovebox schema
  entity` writes, as do the facts in the `result.json` of `descriptor.sign`.
- `logos.jsonl`: the logo path and source text of the body.
- `skipped.jsonl`: one line for each descriptor of the feed that is not in the bundle,
  with `entity_id`, `reason` and `message`.

No descriptor leaves the bundle with no line. One descriptor with a fault does not stop
the other descriptors of the feed, and the process does not decide what the fault means
for the publication: the host does. A line of `skipped.jsonl` has:

- `entity_id`: the `entityID` of the descriptor, or `null` if the descriptor has none or
  one of more than 1024 bytes.
- `reason`: a stable word. `no_entity_id`, `entity_id_too_long`, `prefix` (the copy of
  the descriptor does not have the same namespace and prefix for each name: a guard, because
  the copy keeps each declaration in its place) and `valid_until` (its own
  `validUntil` is not a time in UTC) are words of this method. `no_role` says that the
  descriptor has no SAML 2.0 IdP or SP role: the entity is not one for the publication,
  and this is no fault. Each other word is the `detail` of the refusal that the metadata
  reader of section 9 gives for the descriptor as peer metadata, for example `endpoint`
  or `certificate`.
- `message`: English text for the operator. It is not a contract.

Only a descriptor that the reader refuses as malformed is skipped. A refusal for a
different reason, for example a limit, refuses the feed, as does a fault of the feed
itself (its signature, its root or a `validUntil` of an `md:EntitiesDescriptor`).

A host must not use a bundle as the complete feed when `skipped.jsonl` has a line with a
fault. It cannot know from the bundle alone if the feed removed an entity or if the
process skipped it. It can publish its last good signed descriptor of the entity again,
or publish without the entity; it must make this choice, and record it.

A stored descriptor has the validity of the feed: its root `validUntil` is the earliest of
its own and those of each `md:EntitiesDescriptor` around it, so `descriptor.sign` needs
no time of the feed. `descriptor_sha256` is the hash of these bytes. The process writes the
bundle in a stage directory of the store and renames it to its content address.

`feed.verify` and `descriptor.sign` sync each file and each directory that has a new name
before they give a result, so a bundle of a result stays after a stop of the system, if the
file system can sync a directory. A write that fails leaves no partial file. A stop of the
process can leave a stage directory `.verify-*` or a temporary file `.*.tmp`, which no
method reads.

The logo source text is also stored one time at `logos/<logo_path>.source` in the store.
The result is the small summary with `body_sha256`, `verify_key`, `out` (the name of the
bundle in the store), `descriptor_count`, `descriptors_sha256`, `skipped_count` (the
number of lines of `skipped.jsonl`), `verified_sha256` and `feed_valid_until`. Each fact object in `descriptors/<descriptor_sha256>.json` has the
computed `conforms_to` list of its role (the same peer metadata rules, before publication
changes). The method checks the expiry, `max_validity_seconds` and `max_stale_seconds` of
the host not at all: the host does that with its clock.

`verify_key` is the SHA-256 of the canonical rules version, URL and trust record (the
mode, the sorted SHA-256 of the pinned certificates and `require_valid_until`). The rules
version is 3, and a bundle of an earlier version is not used again: one of version 1 has no
`skipped.jsonl`, and one of version 2 can miss descriptors with an inner default namespace and
values whose `xsi:type` has a prefix that only the feed declares. Two
sources with the same body have different bundles.

#### 13.5.2 `descriptor.sign` in the `publish` mode

The method takes `version` 1, the `body_sha256` and `verify_key` of a `feed.verify` result,
the `descriptor_sha256` of a descriptor of that bundle, and `now`, the UTC time of the
run. With the setting `mdrpi.publisher`, it also takes `publication_id` and
`creation_instant`, the values of this release; without it, a request with either is
`invalid_params` with `not_permitted`, and with it, a request without both is
`missing_parameter`. The publisher key and certificate, the store and the publisher policy
are settings and never request parameters: `signature_method`, `mdrpi`, `feed_publication`,
`assets_base_url`, `max_valid_until`, `input` and `out_dir` are `unknown_parameter`. Each
hash is 64 lowercase hexadecimal digits (`wrong_type` otherwise), so a request names
entries of the store and never a path.

The process reads `feeds/<body_sha256>/<verify_key>/verified.json` and the descriptor
`descriptors/<descriptor_sha256>.xml` of the bundle. A bundle or a descriptor that the
store does not have is `invalid_params` with `missing`; a stored descriptor whose SHA-256
is not its name is an internal error with `descriptor_hash`. The root publication of
`verified.json` is the old publication that the method removes.

The effective `validUntil` is the earliest of `now` plus `publish.max_validity_seconds`,
the end of the publisher certificate, and the `validUntil` of the stored descriptor (the
earliest of the feed, section 13.5.1). A certificate that is not valid at `now`, and an
effective `validUntil` that is not after `now`, are `condition`. The method adds or
updates the MDRPI publication with `mdrpi.publisher`, removes the old publication and
changes each logo with a path to `assets_base_url` plus the logo path.

The method then removes every existing saml-glovebox conformance claim from each SAML 2.0
role descriptor. It computes the claim for each role with the peer metadata rules: `web_sso`
alone, `saml2int`, `eidas`, or `saml2int` then `eidas`. The claim is a dedicated element in
the role `md:Extensions`:

- namespace `urn:saml-glovebox:metadata:1`, prefix `sg`;
- element `sg:ConformsTo` with the only attribute `version="1"`;
- one or two child elements `sg:Profile`, in canonical order: `web_sso` alone, or
  `saml2int`, `eidas`, or `saml2int` then `eidas`;
- no other attributes, elements, mixed text or duplicates.

The closed shape and the versioned namespace make the claim deterministic and independent
of caller input. The process removes an old or malformed claim before it adds the computed
claim, so a stale claim cannot survive re-signing.

It signs the root with the publisher key and the method of the table of section 13.4.3
(the key type, and the computed claims), checks the signed metadata before it writes, and
writes `signatures/<descriptor_sha256>/<sign_inputs_key>/` in the store with `signed.xml`
and `result.json`. The check has the rules that each metadata document must pass, with
signed trust. It does not have the rules of a peer profile, because the profile is a
setting of the process that reads the file (section 13.3): a process with a stricter
profile can refuse a file that this method signed. For example, a `KeyDescriptor` with no
`X509Certificate` is signed, and `saml2int` refuses it (`saml2int-SDP-MD05`). The claim
`sg:ConformsTo` states the profiles whose rules the signed descriptor passes. `result.json` has the signed hash, `validUntil`, certificate hash and
end, the removed publication, the facts and the logos. The facts have the same
`conforms_to` list in each role object (`idp` and `sp`). The result is the small summary
with the names and hashes. No request parameter and no process flag changes the claim; the
claim is a function of the final signed descriptor and the peer metadata rules.

`sign_inputs_key` is the SHA-256 of the canonical signing inputs: the rules version, the
descriptor hash, the publisher certificate hash, the signature method, the effective
`valid_until`, the MDRPI values, the feed publication and `assets_base_url`. A later
request at the same key reuses the existing bundle. Different signing inputs have a
different key.

#### 13.5.3 Boundaries and tests

The parameter and result schemas are in `openrpc.json`, and `saml-glovebox schema
feed-methods` and `saml-glovebox schema publish-methods` give the closed parameter
objects. A request has no file path: `feed.verify` names a file of the input folder and
`descriptor.sign` names entries of the store by their hashes. Unknown members, missing
members, a wrong version, a duplicate member and a name with `..` are refused before any
file is read or written. Private key bytes are never in a request, response or log.

`test/test_publication_methods.py` covers the three keyless and publisher modes, their
settings and help, the method allowlists and discovery, the per-mode `process.describe`,
the locked folders, the source map, the CAS layout, the refusal rules, the signature
method table, the signature and result checks, the validity bounds, the MDRPI and logo
changes, the signing input address, the reuse of a bundle and `process.max_requests`. The
common artifact contract is `python/saml_glovebox/publication.py`. The reference host is
split into `python/scripts/prepare.py`, `publish.py` and `images.py`. `prepare.py` writes
the sources of its channels to the settings file of a `feed` pool and runs fetch and
`feed.verify` without a publisher key. `publish.py` runs one `publish` pool for each
publisher policy (the assets base URL of a channel) and `descriptor.sign` without network
access. `images.py` downloads or decodes logo sources and normalizes them with a command or
a local-filesystem imgproxy without a publisher key. The scripts write releases,
`channels.json`, `logos/` and `logos.json` under `out`.

## 14. Threat model

### 14.1 Trusted

| What | Why |
| --- | --- |
| The caller, and each request field that is not the message (`message`) | It is our code, in the same pod. A caller with a defect is a risk that the strict schema decreases, but the process does not defend against a hostile caller |
| The descriptor, the key directories, the command line and the settings file | The operator writes them. Kubernetes secrets and config maps |
| The metadata directory, in `metadata.trust: source` mode | The caller writes it, with the bytes of a source that the caller selected. The process trusts that the content is true, and does not trust its form (section 9.5) |
| The clock | |
| `metadata.trust_certificate`, in `signed` mode | |
| The publisher key and certificate, in `publish` mode | The operator gives them as process arguments |
| The feed body and its signature, in `feed` mode | The trust decision of the source in the settings selects the pinned certificates or configured trust (section 13.5.1) |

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

No mode opens a socket. Two things make this true, and they are different in kind.

The first is a property of the executable. It is true for each command, each setting
and each kernel:

- libxml2 has no HTTP code, and OpenSSL has no socket code.
- The build checks the executable (`tools/check-symbols.sh`): it has no function of the
  C library that opens a socket, resolves a name or starts a process. The link removes
  each function with no user, so such a function in the executable has a user.
- The Fil-C runtime has an entry for each system call, with or without a user. So the
  check also reads the machine code: no function outside the runtime reaches an entry
  for a socket or a process, directly or through other functions. Compiled code has no
  other way to the kernel: Fil-C refuses a system call instruction in inline assembly,
  and its `syscall` function calls only the entries of its own list.
- Not checked: a call through a pointer to an entry, and the code of the runtime.

The second is the restriction that a process of a mode puts on itself (section 4.7). The
kernel enforces it while the process runs: a call for a socket, a new process or a new
program stops the process, also a call through a pointer. Its limits: the option
`--sandbox off` turns it off, the first thread of the Fil-C runtime does not
have it, and a command that starts no mode does not have it.

So for the compiled code, which has all the code that parses a message, no input can
make the process use the network. A defect of the Fil-C runtime itself is outside the two:
the deployment adds a sandbox for it (section 16).

### 14.3 What an attacker can still do

- Stop one process with a message that causes a memory error in a library (SIGTRAP) or
  that makes the caller kill it at the time limit. The cost for the service is one new
  process. For an exception that no code catches, the log has a `stop` line with the
  request. A safety error has no log line of the process: Fil-C writes its own text to
  stderr. Many such messages are a denial of service that the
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
- Side channels by time on the key operations, more than what the C code of OpenSSL does
  against them. The build has no assembly code (`no-asm`), because Fil-C does not check
  it. Thus AES and the GHASH of AES-GCM are the C code of OpenSSL with lookup tables, and
  not the AES instructions of the CPU. The time of a table lookup can depend on the key
  through the cache of the CPU. An attacker that runs code on the same machine can measure
  that better than one on the network: do not share the machine with code that is not
  trusted.
- The safety of the HTML form and of the redirect that the caller makes.

## 15. Tests and checks

### 15.1 The rule for a new check

Checks that work on the sources with no second build of the libraries by a different
compiler are the default. A check that needs such a build needs a decision before it is
added. Section 15.6 states the policy.

### 15.2 Tests, in the Docker build, with the Fil-C executable

The `test-runtime` stage has only the executable, Python 3 (standard library only) and the
Debian packages `xmlsec1`, `openssl` and `postgresql-client`. The stage has no network. The `test` target has the stages
`test-core`, `test-saml`, `test-metadata`, `test-mutation` and `test-limits`. The stages
without limits run at the same time; `test-limits` waits for the others because it measures
time. The `test-unit` stage builds the C++ tests from `src/testing/` against the objects of
the executable and runs them directly. The final image has the
license notices, and copies the executable from the `test` stage, so a build of the default
target runs the tests and fails if one fails. The `untested` target has the executable
without the tests. The CI job `test` and the release build the default target, and take the executable only after the tests pass.

| Test set | Content |
| --- | --- |
| Unit tests | The functions with no library state (time values, base64 and query string decoding, the SHA-1 file name, the markup count) have tests through the methods that use them and through the C++ tests of `src/testing/`, which call the functions directly. The C++ tests also cover the signature examination rules, the verification of the signed fixture messages, and the content parser rules for identifiers, attributes and child elements. Their message, metadata and key fixtures are files under `src/testing/fixtures/` embedded with `#embed`; table cases have a name |
| Protocol tests | Python sends lines to the process: each JSON-RPC error, a line of 4 MiB and one byte more, a line at each buffer boundary, a field that the schema does not have, deep JSON, text that is not UTF-8, end of stdin in a line, a closed stdout, and a stdin read error |
| Rule tests | One test at least for each row of the tables in sections 6, 8 and 9 and each limit in section 11: a message at the limit passes, a message one over the limit is refused with the correct `detail` |
| Worst messages | Hostile messages in `test/test_worst.py`, as JSON-RPC requests, each with a limit for time (500 ms) and for resident memory. The set includes inflate, the redirect signature, metadata and the JSON result |
| Signature wrapping | The eight known wrapping forms (a copy of the signed assertion with a changed sibling, in the response, in an extension, in the advice, in an attribute value), duplicate IDs, a comment in a name ID, a signature moved to a different element |
| Advisories | `test/test_advisories.py`: the hostile message of each published security advisory for the SAML implementations of other languages that has a message (signature wrapping, parser, canonicalization, keys, transforms, encryption, redirect binding, SAML checks, metadata). [docs/assurance/advisories.md](docs/assurance/advisories.md) has the table with the links |
| Independence | Messages that the Debian `xmlsec1` signs and encrypts are verified and decrypted by the process. Messages that the process makes are verified and decrypted by the Debian `xmlsec1`; an encrypted element is decrypted out of its message, as a service provider does, so it declares each namespace that is in scope at it. Thus the process and a different build must agree |
| Round trip | The JSON of a verified assertion, given to `response.create`, and verified again, gives the same JSON |
| Metadata | Files in a test directory: no file, an old file, an expired document, a document for a different entity, a file of more than 1 MiB, a file that breaks each XML rule, a file with no certificate for the role, more than 8 certificates, a name that is not the SHA-1. Each `metadata` error has the correct `cause` and `path`. A file that the test writes after a `missing` answer is used by the same request, sent again. With `metadata.trust: signed` and a trust certificate: a good and a bad signature. The start refuses no trust decision, signed with no certificate, and source with a certificate; certificates without the setting mean signed; `process.describe` and the start log give the effective mode and count. With no `metadata.dir`: two processes give the same directory in `process.describe`, and the process refuses a default directory that is a symbolic link, that a different user owns, or that other users can write. The directory is the same after the tests: the process wrote nothing |
| Start | Each code of the descriptor (section 13.1) at start: the form, the version, the protocol, the profiles of `conforms_to`, the certificates and law 1 of section 13.1.5. A key with no certificate, an encryption certificate with no key, a signing certificate with no key, a retired key that the descriptor has, a key that is too small: each one gives the action of section 13.2. Each setting as an option and in the file, the option over the file, an unknown option, an unknown field, a value out of range. `process.describe` gives the entity ID, the endpoints, the certificates and the SHA-256 of the descriptor |
| Key files and memory | `test/test_key_files.py`, for each command that reads a private key: the permissions that give the warning, the symbolic links of a Kubernetes secret, a pipe, a directory, a file that does not exist, the maximum size, and no bytes of a key in the output of a correct run or of an error. A different process of the same user cannot open the memory of the process |
| Key directories | `test/test_key_files.py`, `KeyDirectoryTest`, and `src/testing/key_tests.cpp` for the grammar of the name: a certificate or a public key under a key name, a name whose hash is not the hash of the key, each name that is not a key name, the names that start with `..`, a link that resolves outside the directory, an empty active directory, a path that is not a directory, an empty or absent retired directory, the rules of a retired directory, a retired key that is an active key, the removed `--key` and `--retired-key`, and the directories in the settings file. The active keys pair with the certificates of the descriptor (`KeyPairingTest`, `SigningKeyTest`, `test_decrypt.py`) |
| Time limit | The process does not stop itself at a time limit: `test/test_time_limit.py` uses the production executable for an idle process and for a blocked stdout write. `python/tests/test_saml_glovebox_transport.py` tests the caller timer that kills the process |
| Schema | Each example of `openrpc.json` is a real request in the tests. Each result of the tests is checked against the result schema |
| Mutation | A Python program changes test messages and requests at random with a fixed seed (bit changes, repeated parts, removed parts, swapped elements) and sends them for a fixed time. A process that stops (status 133, or SIGTRAP for a Fil-C safety error), a response that is not JSON, or a result that breaks an invariant is a failure. An invariant: each assertion in a result has `covered_by` |
| Garbage collector | `test/test_feed_load.py`: one process verifies large signed feeds with logos, refuses a feed with a changed entity and a feed that is cut, and then verifies small feeds. The same feed gives the same hashes each time, also in a new process, and the peak memory does not grow with each large feed. The job `gcverify` runs the tests with the runtime of Fil-C that checks the collector. This is evidence for these messages, and not a proof that the collector has no defect |
| Publication | `test/test_publication_methods.py` covers the mode allowlists, discovery, `feed.verify`, `descriptor.sign`, CAS layout, refusals, signing inputs and reuse. `python/tests/test_saml_glovebox_publication.py` covers the artifact module and the three host scripts: fetch, keyless verification, release reuse, pruning and image normalization |
| PostgreSQL replay | `test/postgres/test_replay_postgres.py`: the canonical DDL against a real PostgreSQL 16 or later, idempotent install, `SECURITY INVOKER`, public revokes, exact millisecond expiry, conflict `P0001` with no partial set, rollback, concurrent one-winner, bad entries, namespace isolation, entry limit. It is outside the sealed `test` stage; the job `postgres` of the workflows `test` and `release` runs it |

### 15.3 Traceability, mutation and the self-test

`docs/assurance/traceability.md` maps each rule and limit to the tests that exercise it. This is the
answer to "which rule has no test?"; a normal-build coverage report is not, because it
does not speak for the Fil-C artifact. `tools/check-assurance.py` (`make check`)
checks that each test and each symbol that `docs/assurance/` names is in the sources.

`test/test_mutation.py` is the black-box mutation test of the actual executable. The
`fuzz` CI job runs it with many more rounds on a schedule or by hand.
The job `test` of the workflow `test`, which a person starts, and the job `build` of each
release run all the tests on amd64 and on arm64, each on a machine of that architecture.
`saml-glovebox sp self-test`, `idp self-test` and `publish self-test` are the
known-answer checks of the Fil-C build and the key.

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
| `pull-request`, `checks` | Each pull request | `docs/check-schema.py`, `tools/check-dependencies.py`, `tools/check-notices.py` and `tools/check-assurance.py` |
| `pull-request`, `python` | Each pull request | The format of the Python SDK, its tests that do not start the executable, and its package (`tools/check-sdk-package.py`, `tools/test-sdk-wheel.sh`) |
| `pull-request`, `go` | Each pull request | The format and the tests of the Go SDK (`go/glovebox/`), with a released executable |
| `lint`, `lint` | Each pull request, and each push to `main` | `make lint`: section 15.4. It checks only the files that have no record of a pass in the cache of GitHub |
| `test`, `test` | By hand | The default target of the Dockerfile, which runs the `test` stage, on amd64 and on arm64 |
| `test`, `gcverify` | By hand | The `test-gcverify` stage, on amd64 and on arm64: the C++ unit tests and each group but `limits` with the GC-verifying runtime of Fil-C, and the same again with a collector that runs much more often |
| `test`, `postgres` | By hand | The PostgreSQL replay tests against 16, 17 and 18, with the SQL from `saml-glovebox sql migrations` |
| `test`, `python` | By hand | The format and the tests of the Python SDK (`python/`), with the executable of the job `test` |
| `test`, `go` | By hand | The format and the tests of the Go SDK (`go/glovebox/`), with the executable of the job `test` |
| `test`, `schema` | By hand | `docs/check-schema.py` |
| `test`, `dependencies` | By hand | `tools/check-dependencies.py`: the include boundaries of `src/` |
| `test`, `notices` | By hand | `tools/check-notices.py`: the third-party notices have the versions of `mk/filc.mk` and `mk/deps/` |
| `test`, `assurance` | By hand | `tools/check-assurance.py`: the tests and the symbols that `docs/assurance/` names are in the sources |
| `fuzz`, `fuzz` | Each week, or by hand | The `test` stage with 100000 request mutations, 20000 message mutations and feeds of 10000 entities |
| `fuzz`, `gcverify` | Each week, or by hand | The `test-gcverify` stage with the same numbers, on amd64 and on arm64 |
| `update`, `update` | Each day, or by hand | A pull request for each new release of OpenSSL, libxml2, xmlsec, zlib, yyjson and Fil-C, after the check of the signature (libxml2: the published SHA-256; yyjson and Fil-C publish none), and for each new digest of a base image of the `Dockerfile`. For a library it changes `mk/filc.mk` or the file of `mk/deps/`, and updates `THIRD_PARTY_NOTICES` and `licenses/` |
| `release-python` | By hand | The package of the Python SDK (`tools/check-sdk-package.py`), its tests with the built wheel and a released executable, the upload to PyPI with trusted publishing, and the tag `python-vX.Y.Z`. With the index `testpypi`, a rehearsal with a development version and no tag |
| `release`, `tag` | By hand | The version to release: the input of the run, or the one in `VERSION`. The job fails if the version is not newer than the last release, or if `VERSION`, the examples of `openrpc.json` and `CHANGELOG.md` do not have it. No push starts a release. With the index `testpypi`, the run is a rehearsal: only the jobs `tag`, `build`, `wheel` and `rehearse` run |
| `release`, `build`, `postgres`, `python`, `schema`, `dependencies`, `notices`, `assurance` | After the job `tag` | The checks of the workflow `test`, on the commit of the release. `build` is its job `test` |
| `release`, `lint` | After the job `tag` | The `lint` stage, on all the files and with no cache: section 15.4 |
| `release`, `wheel` | After the job `build` | The wheel of `saml-glovebox-bin` with each executable (`tools/make-executable-wheel.py`), and its installation with pip and uv |
| `release`, `release` | After all the checks and the job `wheel` pass | A CycloneDX bill of materials for each executable (`tools/make-sbom.py`), a signed attestation of the build provenance and of each bill of materials, then the tag, and the GitHub release with the executable for amd64 and arm64, the bills of materials, the attestations, the notices and a SHA-256 file. With no attestation there is no tag |
| `release`, `publish` | After the job `release`, and the approval of a person | The upload of the two wheels to PyPI with trusted publishing |
| `release`, `rehearse` | After the job `wheel`, in a rehearsal | The upload of the two wheels to TestPyPI with a development version |

No workflow builds the executable for a pull request or for a push to `main`. A
person runs `make test` and `make check`, or the workflow `test`, before a merge. The pull
requests of the workflow `update` get no checks: GitHub starts no workflow for a pull request
that a workflow opens with its own token.

### 15.6 Checks that need a second build

Fil-C stops a memory error only when a test or a real message goes through the code with
the error. The build compiles the libraries only with Fil-C. The checks below are not
part of the build:

| Check | What it adds to Fil-C | Policy |
| --- | --- | --- |
| AddressSanitizer | Almost nothing: Fil-C finds the same errors, and more | Not used |
| UndefinedBehaviorSanitizer | Integer overflow and wrong shifts in our code, which Fil-C does not report. Fil-C cannot link it | Not used. Use `-ftrapv`-like checks only if a review finds arithmetic on hostile values; the code uses checked helper functions for such arithmetic |
| LeakSanitizer | Memory that is not released. With Fil-C the collector releases it, so a leak is not a defect in production | Not used |
| Coverage with a minimum (80 % of lines) | `-fprofile-instr-generate` and `--coverage` compile with Fil-C 0.687, and the link fails because the Fil-C distribution has no profile runtime library (`libclang_rt.profile.a`). A normal-build coverage report measures the test inputs, not the Fil-C artifact | Not used. `docs/assurance/traceability.md` maps each rule to its tests instead; this answers the question that coverage would answer, without pretending a different compiler speaks for this one |
| libFuzzer (coverage-guided) | Finds source-level inputs that the black-box mutation does not, because it sees which code an input reaches. It needs the sanitizer runtime and a second build of all libraries; it does not run the Fil-C artifact | Not used. The job `fuzz` runs the black-box mutation against the Fil-C executable. A libFuzzer build is a possible source-level check, not evidence for the production binary |

The exclusions are deliberate, and the arm64 executable has the same tests as the amd64
executable.

## 16. Not in this project

- The change of pysaml2 and SATOSA to use the executable. The change is outside this
  project: a new pysaml2 crypto backend is not sufficient, because pysaml2 parses XML
  itself. The integration replaces the parts of pysaml2 that read and write messages
  (`response.py`, `request.py`, `entity.py`, `sigver.py`, `mdstore.py`) with calls to this
  interface, or SATOSA front ends and back ends call the interface directly.
- A sandbox for the process by namespace (no network namespace, a read-only file
  system). The process restricts its own system calls, and its files where the kernel
  has Landlock (section 4.7). No mode needs network access. `sp`,
  `idp` and `peers` write no file and make no directory, `feed` and `publish` write only their fixed CAS paths
  in the store, and `sign-metadata` writes only stdout, so a strict mode-specific sandbox
  is possible. It is a good addition, in the deployment.
- OCI packaging, registry state, tags and push. The host writes artifact directories under
  `out`; a separate packager owns them.
- The code of the caller that gets metadata files and limits its requests (section 9.3).
- The replay reservation itself (section 6.6). The process reports the entries and the
  contract; the gate owns the PostgreSQL connection, the transaction that accepts the login
  and reserves the keys together, the migration run, and the fail-closed decision. There is
  no database client in the process.
- The Redis replay backend. The contract has a `dialect` field and the slots for a script
  version and checksum. The executable has no Redis code, no Lua artifact and no
  hiredis.
