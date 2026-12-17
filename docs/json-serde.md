# JSON serde design

This note records the JSON serde design of `saml-glovebox`. The process reads and writes
all JSON with yyjson. yyjson is a C library with a strict JSON reader and a strict JSON
writer. The previous layer used a template reflection library over yyjson. That library
made the binary large and made the error order implicit.

## Options

Four approaches were compared.

1. **Typed yyjson readers and writers.**
   Each JSON document has one read function and one write function for each shape. Shared
   helpers in `src/json/yy.hpp`, `params.hpp`, `results.hpp` and
   `descriptor_parts.hpp` hold the common work. The functions are plain C++ with no
   project templates.
2. **Small serde helpers over yyjson.**
   A helper layer maps fields with callbacks or type traits. The helpers still need one
   declaration for each shape. The declarations add templates or repeat the same work as
   typed functions.
3. **Code generation from schemas.**
   A generator reads the schema files and writes C++ mirror structs. This adds a generator
   to the build and generated code to the tree. The error order and limit checks become
   generator policy.
4. **Hybrid with generated mirror structs.**
   Only the uniform descriptor structs are generated. This keeps a generator for one
   document and still needs hand-written code for the rest.

## Decision

The project uses typed yyjson readers and writers.

The direct style has these properties:

- The code states the member order, the required members and the error detail of each
  problem at the place where the code reads the member.
- The code has no template machinery and no large library dependency.
- The binary contains only the code for the shapes that the process needs.
- The writer follows the member order of `openrpc.json` and the schema files.
- The reader keeps the strict JSON behavior of yyjson: UTF-8 only, no comments, no data
  after the value and no NaN or Infinity.

Code generation was rejected because the generator and its output add more to review than
the direct functions. The hybrid option still needs a generator. Small generic helpers
were rejected because they need templates or callbacks and do not remove the per-shape
code.

## Layer

`src/json/yy.hpp` is the one header of the JSON layer that includes `<yyjson.h>`. It gives
the document handles (`Doc` and `MutDoc`), the common read functions (`member_of`,
`members_of`, `items_of`, `text_of`, `integer_of`) and the `put_` functions. It also gives
the response line with a result. Other files of `src/json/` can call a yyjson function when
the wrapper adds no value. `src/libraries.cpp` includes `<yyjson.h>` only for the version
word.

The public headers of `src/json/` take and return structs and text. They do not name
yyjson. The internal headers `yy.hpp`, `params.hpp`, `results.hpp` and
`descriptor_parts.hpp` name yyjson. Only files of `src/json/` include these headers.

## Read order and errors

The order of the checks is part of the interface.

- A request line gives `parse_error` for text that is not strict JSON. It gives `limit` for
  more than `MAX_JSON_DEPTH` levels. It gives `invalid_request` or `invalid_params` for the
  first envelope problem.
- A parameter object reads members in the order of the JSON text. An unknown member, a
  duplicate member, a wrong type, an out-of-range value and a missing necessary member give
  the same `data.detail`, message text and order as before.
- A descriptor reads strict JSON, then the root words, then rejects null values, then reads
  the form. Each form error keeps its JSON pointer. The pointer includes the index of a
  list item.
- A publication parameter with a nullable policy member (`mdrpi`, `feed_publication`,
  `assets_base_url`) accepts an explicit null. A missing member is `missing_parameter`.
- A descriptor has no null value. A parameter has no null value for an optional member,
  except the documented nullable policy objects of the publication methods. The CAS files
  `verified.json` and `result.json` keep null for "no value".

## Limits

- The reader enforces the limits of each parameter with the `expect_` functions.
- The descriptor reader enforces the JSON types from `descriptor.schema.json` and checks
  the number of items of each `Items` list.
- The writer writes strict UTF-8 only. A string that cannot be written gives the current
  internal error or the constant error response.

## Measurements

The measurements compare this layer with the build on `main` before the change. Both builds
use the same dev container image and the same aarch64 Fil-C toolchain. The profile target
uses `PROFILE_OPT=-Oz`.

| Measure | Previous build | Typed yyjson | Change |
| --- | --- | --- | --- |
| Release binary, unstripped | 99,420,832 B | 77,901,024 B | -21.6% |
| Release binary, stripped | 71,266,784 B | 56,893,952 B | -20.2% |
| Profile binary with `-Oz -g`, unstripped | 282,152,632 B | 139,040,544 B | -50.7% |
| Profile binary with `-Oz -g`, stripped | 124,942,576 B | 67,112,544 B | -46.3% |
| `.text` of the profile binary | 35,136,356 B (33.5 MiB) | 30,665,764 B (29.2 MiB) | -12.7% |
| `.rodata` of the profile binary | 47,024,460 B (44.8 MiB) | 6,670,332 B (6.4 MiB) | -85.8% |

The runtime measurement sends a batch of JSON-RPC lines to one process. The time is the
median of three runs and includes the process start. The test uses the local service
provider descriptor fixture.

| Workload | Requests | Previous build | Typed yyjson |
| --- | --- | --- | --- |
| `rpc.discover` responses of about 208 KiB | 200 | 0.528 s | 0.107 s |
| `process.describe` responses | 5,000 | 0.249 s | 0.209 s |
| `metadata.describe` with a role error and 8 extension names | 2,000 | 0.0826 s | 0.0904 s |
| `response.verify` with a post message and a requirement | 2,000 | 0.0811 s | 0.0800 s |

The large JSON result write is about 4.9 times faster. The `process.describe` write is about
16% faster. The two nested parameter workloads are within 10% of the previous build.

The profile binary measurements use inline debug information. The final build also uses a
separate debug file and removes the unused OpenSSL and xmlsec algorithms. The final sizes
are 70,184,720 B for the release binary unstripped and 50,217,088 B for the release binary
stripped. The profile executable with `-Oz -g` is 76,596,704 B. The file
`build/profile/saml-glovebox.debug` holds the full debug information and is 70,893,880 B.
The executable keeps its symbol table for `perf`. `gdb` reads the debug file through the
`.gnu_debuglink` section.
