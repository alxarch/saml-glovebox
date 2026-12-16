# Code style

The C++ of `src/` must be easy to read for a developer who knows Go, Python, JavaScript
and some Rust, and who does not write C++. A reviewer must be able to check each security
rule. Plain code is more important than short code.

## Use

| Use | Like |
| --- | --- |
| Free functions with a comment that tells what they return and when they throw | Go functions |
| Plain `struct` types with public fields | Go structs, Python dataclasses |
| Methods on a struct, and `static` functions on a struct (`NameId::from_element`) | Go methods, a Python `@staticmethod`, a Rust `impl` |
| `std::optional<T>` with `.transform(f)`, `.value_or(x)` and `has_value()` | `Option<T>` with `.map(f)` and `.unwrap_or(x)` in Rust |
| `optional == value` and `optional != value`: a comparison with a value, where an absent optional is equal to no value | `Some(x) == opt` in Rust |
| `optional.has_value() && optional.value() < x` for an order comparison. Do not write `optional < x`: an absent optional is less than each value | |
| `std::string`, `std::vector<T>`, `std::map<K, V>` | `string`, slices and lists, maps and dicts |
| `std::string_view` for text that a different object has: an attribute value of the document, a parameter that is only read | A Go `string`, a Rust `&str` |
| `enum class` for a list of fixed words (`Role::SP`, `Binding::POST`) in `src/words.hpp`, and for a list of permitted algorithms (`SignatureMethod::RSA_SHA256`) in `src/algorithms.hpp`. A word that is not in the list does not compile. An `enum class` has no methods: free functions with their own names convert it (`role_text(role)`, `signature_method_uri(method)`, `signature_method_from_uri(text)`). Two conversion functions do not have the same name. A function that selects by the value uses a `switch` with a `case` for each word and no `default`: the compiler stops if a word has no `case` | A Go `const` block with its own type, a Python `Enum`, a Rust `enum` |
| `for (const Item &item : items)` and `for (size_t i = 0; i < n; i++)` | `for item in items`, `for i := 0; i < n; i++` |
| One exception type for a refusal, caught in one place (the request loop) | Python exceptions |
| `if` and early `return` | |
| A written type for each variable | |
| `const Type &name` for a parameter that the function reads and does not copy | A Rust `&T` |
| `static` in front of a function that only its file uses | A Go function with a lower-case name |

## The standard library before a function of the project

If the C++ standard library can do the work, use it, and do not write a method or a helper
of the project for the same work. There are two reasons:

- A reader, or a language model, knows what a standard method does. A method of the project
  must be looked up each time.
- A function that only puts together two or three standard calls is code that a person
  must review and that adds nothing.

The rules that follow from this:

- Put standard calls together where they are used, in a chain if there is one:
  `std::optional` has `.transform(f)`, `.value_or(x)` and `has_value()`.
- Do not write a method or a helper that does two or more standard steps together to make
  a call shorter. An "attribute as a trimmed copy" method on `Node` is an example of what
  not to write.
- Where the standard library has no function for one step, write a small free function
  with one parameter, so that `.transform()` can call it: `trim`, `copy_text`,
  `expect_unix_seconds`. Its name tells what it does to its one value.
- A type of the project gets a method only for work that the standard methods cannot do,
  for example `Node::find_child`, which reads the tree of libxml2.

This rule is for all the code: the reading of XML, the parameters, the results.

## Do not use

- Classes with inheritance, virtual functions, and operator overloading. The allowed
  operator forms are the defaulted comparisons `bool operator==(const T &other) const =
  default;` and `auto operator<=>(const T &other) const = default;`, and the forms of
  "Allowed forms".
- Templates of this project. The templates of the standard library (`std::vector<T>`) are
  permitted.
- Macros, but for the version number that the build gives.
- `auto`, but where the type is on the same line, and the forms of "Allowed forms".
- Lambdas, `std::ranges` pipelines, `std::function`, and iterators written by hand, but
  for the forms of "Allowed forms".
- Pointer arithmetic, `new` and `delete`, C arrays, C strings as variables.
- The conditional operator `a ? b : c` in a `return` or in an argument, and a nested or
  chained conditional operator. "Allowed forms" tells where one conditional operator is
  permitted.
- More than one statement on a line, and an assignment in a condition.
- Namespaces, but as the section "Namespaces" tells: one for each directory, as a package
  of Go.

The exceptions to this list are the tag function of a union (see "Unions"), the forms of
"Allowed forms", and the type below:

- **`Items<Item, Min, Max>`** (`src/items.hpp`) is a list with a minimum and a maximum
  number of items: `std::vector<Item> items`, the constants `min_items` and `max_items`, and
  `operator==`. It is the only template of the project outside `src/json`. A list of the
  descriptor whose definition has minItems or maxItems has this type. The limits are part of
  the type, so the JSON layer refuses an array with a different number of items when it
  reads it. Each list is one alias in the model (`using DescriptorKeys = Items<DescriptorKey,
  1, 8>;`) and not one struct for each list, so its limits are written once; the member, the
  JSON layer and the XML code name the alias (`DescriptorKeys keys;`). Code reads the list
  in `items`.

## Unions

A choice between forms (a union) is a `std::variant` of structs, one struct for each form.
The descriptor (`src/descriptor_model.hpp`) has this form:

- **The tag is an `enum class`** with one value for each form (`KeyUse`, `Role`). A union
  with a different set of forms has its own enum (`ExtensionLeafContent`).
- **Each form has its tag as a constant**, with the name of the JSON member:
  `static constexpr KeyUse use = KeyUse::SIGNING;`. The struct has no variable for the
  tag: its type tells which form it is.
- **Each union has one tag function, directly below it**, with one statement:

  ```cpp
  using DescriptorKey = std::variant<SigningKey, EncryptionKey, SigningAndEncryptionKey>;
  inline KeyUse use_of(const DescriptorKey &key) {
      return std::visit([](const auto &form) { return form.use; }, key);
  }
  ```

- **All other code selects a form with a `switch` on the tag function**, with one `case`
  for each form, the label `Form::tag`, and no `default`. In the `case`, `std::get<Form>`
  gives the form. Nothing is after the `switch` if each `case` returns:

  ```cpp
  switch (use_of(key)) {
  case SigningKey::use:
      return std::get<SigningKey>(key).certificate;
  case EncryptionKey::use:
      return std::get<EncryptionKey>(key).certificate;
  case SigningAndEncryptionKey::use:
      return std::get<SigningAndEncryptionKey>(key).certificate;
  }
  ```

  The compiler stops if a form has no `case`, or if two forms have the same tag. The label
  `SigningKey::use`, not `KeyUse::SIGNING`, puts the name of the form on the line of the
  `case` and on the line of `std::get`. A union of this form is never read with
  `std::get_if` or `std::holds_alternative`. An untagged variant can use them inside a
  named helper ("Allowed forms").

## Allowed forms

The forms below break a general ban, but they keep one detail inside a named helper or on
one line. The reviewer reads the name of the action and not the C++ syntax.

### Lambdas and `std::visit`

- A lambda is permitted as a local helper in one function, or as the visitor in a named
  helper that uses `std::visit` (`alphanumeric` in `src/profiles/profile_rules.cpp`,
  `use_of` in `src/descriptor_model.hpp`).
- A local lambda in the SAML code has one action, at most five lines, and no other lambda
  inside it. It does not outlive the call that uses it.
- A parser callback in `src/json/` is a lambda in its parser function. The limits of the
  parser function set its length.
- `std::visit` with a generic lambda is permitted when each form has the same member:
  `std::visit([](const auto &form) { return &form.authn_context; }, requirement)`.
- When the forms have different shapes, use a named visitor struct with one `operator()`
  for each form (`AttributeValueElement` in `src/create.cpp`).

### Variants, ranges and callbacks

- A named helper hides `std::get_if` and `std::holds_alternative`. Do not use them at a
  call site in business logic. A union with a tag function keeps the rule of "Unions".
- A single standard range algorithm, for example `std::ranges::contains`, is permitted in
  the place of a loop. Do not use range pipelines or lazy views.
- `std::function` is permitted for a callback parameter at an API boundary when a
  template or an interface is a worse choice. `xml::replace_logos` is the example.

### `auto`

Use `auto` when the initializer makes the type clear: a lambda, a structured binding, an
iterator, or the result of a standard call. Write the type for domain values, numbers,
text and return types. `auto` is permitted for the variable of a lambda and for a
structured binding.

```cpp
const auto &[entity_id, peer] : selection.peers
auto peer = selection.peers.find(entity_id);
auto alphanumeric = [](char character) { ... };
```

### The conditional operator

A single `a ? b : c` is permitted in an initializer or an assignment. The condition and
both results fit on one line. No result has another conditional operator. It selects one
value, for example a rule ID. Use `if` and `else` for a chain of optional values, for more
than one condition, and in a `return` or an argument.

### Overloads

Enum conversion functions have different names (`role_text`, `role_from_text`). Another
function can overload one name when the overloads do the same operation with more context,
for example `signature_error(detail, message)` and `signature_error(detail, rule, message)`.
A `bool` parameter does not select a behaviour (see "Struct values").

### Operators and unusual C++

A struct can use `bool operator==(...) const = default;` and
`auto operator<=>(...) const = default;`. Do not write another comparison operator.

`src/handles.hpp`, `src/xml/children.hpp` and `src/xml/xml.hpp` have the operators that C++
requires for a resource handle and a `for` loop. A named visitor struct has one `operator()`
for each form. `src/json/` has the templates of reflect-cpp. These files and forms are the
"unusual C++" of the project.

## Tests

The tests in `src/testing/` use doctest. `src/testing/unit_tests.cpp` defines the test main
with `DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN`; the tests are `TEST_CASE` blocks in the test
translation units. The production build does not compile doctest or the tests. The build
defines `DOCTEST_CONFIG_NO_POSIX_SIGNALS`, because Fil-C does not support the `sigaltstack`
call of doctest's fatal-signal handler.

- A test is a `TEST_CASE("name") { ... }` block, or a
  `TEST_CASE_FIXTURE(SignatureFixture, "name") { ... }` block when it needs the common
  signature fixture files as members. A group of related tests uses
  `SUBCASE("name") { ... }`. A failure reports the test case and the subcase path.
- Data cases are rows of a plain struct with a `name` field inside the `TEST_CASE`. The loop
  makes one `SUBCASE(row.name)` per row, so a failure names the row. The content tests in
  `src/testing/content_tests.cpp` are the example. A test's data, row types and helpers are
  inside its `TEST_CASE` block; a helper that more than one test shares is in the test
  support files.
- An assertion is `CHECK(expression)`, or `CHECK_EQ(actual, expected)`. Each test that
  expects a refusal checks its `Refusal` code and detail, or calls a helper of the test
  support files that does.
- A test helper does not take a callback. Inline the code in the loop or the test instead.
- A test does not define a template of its own.
- An XML message, metadata file, certificate, descriptor or key is a file under
  `src/testing/fixtures/`; its file name says what it is. The test that uses it embeds the
  file with `#embed` in a local lowercase array inside its `TEST_CASE`:
  `static const char signed_response[] = { #embed "fixtures/..." suffix(, '\0') };`.
  The four files that the signature tests share as setup (`local_sp_descriptor.json`,
  `local_sp_key.pem`, `idp_metadata.xml` and `idp_entity_id.txt`) are embedded once in
  `src/testing/signature_support.cpp` and supplied by `SignatureFixture`. A test's own
  fixture data stays local to that test; the data is never a long string in the test and
  its embedded array has no global C++ name.

## Namespaces

A namespace of C++ puts a name in front of a group of names, as a package of Go does:
`xml::Node`, `xml::parse(...)`, `json::decode_...`. The code uses a namespace only where it
makes the code easier to read: for a group of code that is one layer, and whose names are
short and clear with the name of the layer in front of them.

| Namespace | Directory | What it has |
| --- | --- | --- |
| `xml` | `src/xml/` | The reading and the writing of XML: `xml::Node`, `xml::Name`, `xml::Element`, `xml::parse`, `xml::build_document`, and the name constants (`xml::SAML.Issuer`) |
| `json` | `src/json/` | All JSON with reflect-cpp: a request line to a parameter struct, a result struct to a response line, the descriptor, the settings file and the log lines |
| `rpc` | `src/rpc/` | JSON-RPC: the lines of stdin and stdout, the request loop, the methods by name |
| `profiles` | `src/profiles/` | The interoperability profiles and their rules: `profiles::Profile`, `profiles::check_response`, `profiles::check_authn_context` |
| (none) | `src/` | All the other code: the SAML shapes and logic, `Refusal`, the handles, the limits, the settings, the words |

The rules:

- **One directory for each namespace.** Each file of `src/xml/` declares the namespace
  `xml` and no other, and no file out of that directory declares it. This is the rule of
  Go for packages. The compiler of C++ does not examine it: it is a convention of this
  project, and a review must keep it.
- **A namespace is only a name.** It does not make a name private. A function that only
  its file uses has `static` in front of it, as before. All the other names are public.
- **No namespace with no name** (`namespace { ... }`), and no namespace in a namespace.
- **The prefix is always in the code, as in Go.** A name of a namespace has its prefix at
  each use out of its directory: `xml::Node`, `xml::SAML.Issuer`, `xml::parse(...)`,
  `json::verified_response(...)`. The reader sees at each place where a name comes from.
- **No `using` for a name of a namespace**, in no file: no `using namespace xml;`, and no
  `using xml::Node;`. The form `using Name = type;` is a different thing and is permitted:
  it gives a name to a type, as `type Name = T` in Go. `src/handles.hpp` uses it.
- **No reliance on the lookup by the type of an argument.** C++ can find some free
  functions without the prefix, by the namespace of the type of an argument. The code does
  not use that: a call to a free function of a different namespace always has the prefix.
- **A name has one `::` at most.** What the code out of the directory uses is at the top
  level of the namespace, and not in a struct of the namespace: the constant
  `xml::MISSING`, and not `xml::Node::MISSING`. A static function of a struct is permitted
  where a file of the namespace itself uses it (`Node::missing()` in `src/xml/`). An
  `enum class` of a namespace has a constant at the top level of the namespace for each
  value that other directories use: `rpc::LINE_STATUS_END` for `LineStatus::END`.
- In a file of a namespace, the names of that namespace have no prefix, as in a package of
  Go.
- **A header that only names a type of a namespace** includes the small header of that
  directory with the names (`src/xml/forward.hpp` has `xml::Node`). It does not write
  `namespace xml { struct Node; }` itself: that is a declaration of the namespace out of
  its directory.
- A file of `src/json/` can declare a specialization in `namespace rfl` for reflect-cpp.
  That is the only namespace declaration in `src/` that is not the namespace of its
  directory.
- The Makefile has the list of the namespace directories (`NAMESPACES`). A new namespace
  is a new directory and one word in that list.

`src/text.hpp` has `trim` and `copy_text` with no namespace: they are for text of each
kind, and the chains on an attribute value use them in each file. `src/testing/` has the
C++ unit tests with no namespace.

## Dependencies

The code has layers, and the `#include` lines show the direction. A file includes only the
files that it uses, from the layers below it. Two modules do not include each other. A
function that two modules use lives in the lower module.

`handles` and `xml` are at the bottom. The types and the limits come next. The descriptor,
the signature verification and the metadata come above them. The checks, the profiles and
the methods come above those. `main`, `command`, `json` and `rpc` are the edge.

A value that two layers use is one type below both of them. It is not a copy in each
layer. A function takes the values that it uses, not a reference to the process state that
lets it read all values.

`src/xml_shape.hpp` is the low common header of the shapes that XML and the SAML model both
use: `ElementAttribute`, `CallerText`, `CallerElement` and `CallerElementChild`. The XML
layer does not include `types.hpp`.

`make check-dependencies` (`tools/check-dependencies.py`) checks the boundaries that the
layers imply: the XML layer includes only the low headers and `src/xml/`; `process.hpp` and
`process_state()` are visible only to the edge files; JSON is an edge layer; and the lower
layers use the low profile policy (`profiles/profiles.hpp`) and not
`profiles/profile_rules.hpp`.

## The C libraries

libxml2, xmlsec and OpenSSL are C libraries: they give pointers that the caller must
release. One file, `src/handles.hpp`, has a small type for each kind of pointer, which
releases the pointer when the variable goes out of scope (as `defer` in Go, or `with` in
Python). The helpers of `src/xml/` use those types for the tree of a document. All other
files use the types and never call a release function.

A call to a C library is on its own line, with a check of its result on the next line. A
callback that a C library calls has the parameter signature of the C library.

## Integer types

The names of `<cstdint>`: `int64_t` for a number and a count, `int32_t` where a C library
gives or takes an `int`, `uint8_t` for a byte, `size_t` for the size of a text or a list
(the standard library gives it). Not `int`, `long` and `long long`: their sizes are not in
their names. `int main(int argc, char **argv)` is the one place with `int`, because the
language has this form.

## Struct values

A struct is made with the names of its fields, as a struct literal in Go:

```cpp
VerifiedSignature record = {
    .element = name,
    .id = element.attr("ID").value_or(""),
    .algorithm = result.algorithm,
};
```

The fields are in the order of the struct. A field that is not named gets its default.
Not this, which hides which fields are set:

```cpp
VerifiedSignature record;
record.element = name;
record.id = element.attr("ID").value_or("");
```

A field that needs a loop or a condition is set after the literal.

A function with more than four parameters, or with two parameters of the same type that a
reader can exchange, takes one struct. The call then names each value:

```cpp
return encode_message({
    .document = document.get(),
    .id = id,
    .binding = binding,
    .form_field = "SAMLRequest",
    .sign = true,
});
```

A function has no `bool` parameter that selects one of two behaviours: two functions, or the
code of the two cases at the call, tell more than `true`.

A parameter struct names one operation or one group of values that belong together. It does
not carry the whole process state or unrelated settings. A function takes only the values
that it reads or changes. A result with more than one value is a struct.

## XML elements

`src/xml/xml.hpp` has `xml::Node`: one element of a parsed document. The code out of
`src/xml/` writes the prefix on each name: `xml::Node`, `xml::SAML.Issuer`. The examples of
this section are short and do not have it. A `Node` is a pointer, so a copy
is cheap; the document owns the element. All the code that reads XML uses its methods.

Each element name is a constant of `src/xml/names.hpp`, with its namespace and its local
name together, as an enum in Python: `SAML.Issuer`, `SAMLP.Status`, `DSIG.Signature`. The
code matches an element by its name and never by its local name only. A name that
is written in its place, `{"Format"}`, is only for an attribute with no namespace.

An attribute value is a `std::string_view`: a view of the text that the document has, with
no copy of the characters. Go does the same with a `string`, but C++ has no garbage
collector: the view is only valid while the document is, and while the element is in it.

An attribute is read with `attr(name)` and then the standard methods of `std::optional`
(see "The standard library before a function of the project"), in this order:

1. `.transform(trim)`: no white space around the value.
2. `.transform(f)`: a conversion with a free function, for example `expect_unix_seconds`.
3. `.transform(copy_text)`: a `std::string` copy, for a value that goes into a result or
   that is necessary after a change of the document.
4. `.value_or(x)`: the value for an absent attribute. Always the last step.

```cpp
name_id.format = element.attr("Format").transform(trim).transform(copy_text);
endpoint.location = element.attr("Location").transform(trim).transform(copy_text).value_or("");
std::optional<int64_t> not_before =
    conditions.attr("NotBefore").transform(trim).transform(expect_unix_seconds);
if (element.attr("Version").value_or("") != "2.0") { ... }
```

The rules for a view:

- Use the view in the function that read it, for a comparison or a conversion.
- Do not use a view after code that removes or replaces elements. Decryption does this.
- Do not make a view of a text that a function returned: `trim(element.expect_text())` is
  a view of a text that is gone at the end of the statement. Make a copy in the same
  statement: `std::string(trim(element.expect_text()))`. The compiler gives a warning for
  a view that is kept.

```cpp
if (child.name() == SAML.Assertion) { ... }
for (Node audience : restriction.children(SAML.Audience)) { ... }
if (element.count(SAML.Issuer) > 1) { ... }
```

A child that can be absent comes as `std::optional<Node>`. The methods of `std::optional`
tell what the code does when it is not there:

```cpp
// read it if it is there: NameIdPolicy::from_element runs only for a child
request.name_id_policy = root.find_child(SAMLP.NameIDPolicy).transform(NameIdPolicy::from_element);

// stop if it is not there
std::optional<Node> issuer = element.find_child(SAML.Issuer);
if (!issuer.has_value()) {
    return "";
}
std::string text = trim(issuer.value().expect_text());

// an absent element is correct here: xml::MISSING has no children and no attributes
Node subject = assertion.find_child(SAML.Subject).value_or(xml::MISSING);
for (Node confirmation : subject.children(SAML.SubjectConfirmation)) { ... }
```

`xml::MISSING` is in the code only where an absent element is correct: a search for it
finds each such place. clang-tidy refuses a `.value()` that no `has_value()` comes before.

The method names tell what a method does:

| Name | Gives | Throws |
| --- | --- | --- |
| `find_child(X)` | the first child, or nothing | Never |
| `find_one_child(X)` | the child if there is exactly one, or nothing | Never |
| `expect_child(X, reason)` | the first child | If there is none |
| `expect_one_child(X, reason)` | the one child | If there is none, or more than one |
| `expect_at_most_one_child(X, reason)` | the child, or nothing | If there is more than one |
| `expect_text()`, `expect_texts(X)` | the text of an element that has only text | If it has an element in it |
| `attr("ID")`, `attr(NS_XSI, "type")` | the value of an attribute, or nothing | Never |

A method whose name starts with `expect_` throws a Refusal (`malformed`): a search for
`expect_` finds each place where the shape of the XML refuses a message. The value of an
attribute takes the methods of `std::optional`: `.value_or("")` for "" when it is absent,
`.transform(trim)` for no white space around it.

The content of an element becomes a struct with a `static` function of the struct:

```cpp
struct NameId {
    std::string value;
    std::optional<std::string> format;
    // The content of a verified saml:NameID element.
    static NameId from_element(Node element);
};
```

`types.hpp` only names `Node` (`struct Node;`). The body of each `from_element` is in
`content.cpp`, with the other code that reads XML.

The `for` loop over `children()` makes no list: it goes from one child to the next
(`src/xml/children.hpp`). Its body can remove or replace the child that it has. The code has
no XPath: an expression that searches all the document finds the element of an attacker as
easily as the correct one.

## XML that the process writes

`src/xml/writer.hpp` has `xml::Element`: one element of an outgoing message as data. The code of a
message says what the XML is, as a tree of elements in JSX, and does not do the steps to
make it. `xml::build_document` makes the document of libxml2 from the tree, and has all the
checks on the values.

```cpp
xml::Element name_id = {
    .name = SAML.NameID,
    .attributes = {
        {{"Format"}, value.format},
        {{"NameQualifier"}, value.name_qualifier},
    },
    .text = value.value,
};
```

- An attribute is `{name, value}`. The name is in braces: `{{"Format"}, value}` for an
  attribute with no namespace, `{XSI.nil, "true"}` for one with a namespace. The compiler
  stops on a name without its braces.
- The value of an attribute is a `std::optional<std::string>`, and an attribute with no
  value is not written. A conversion is a step of the chain:
  `{{"ForceAuthn"}, options.force_authn.transform(bool_text)}`.
- A function that makes an element returns an `xml::Element`, and its name ends in
  `_element`: `name_id_element(value)`. It goes directly in a list of children.
- A part that is not always there, or that is there more than one time, is added after the
  first value with `if`, `for` and `push_back`, in the order of the SAML schema.
- The namespace of each name must be declared in `namespaces`, on the element or on an
  element around it. The root of a message has `MESSAGE_NAMESPACES`.
- Content with names that the caller gave goes in `caller_content`, as `CallerElement`
  values. It has stricter rules, which `xml::add_element` has.

The signature and the encryption change the document of libxml2 after
`xml::build_document`.

## JSON stops at one layer

A method takes its parameters as a struct and gives its result as a struct. `src/types.hpp`
has all these structs, but for the result of `metadata.describe`: it has the structs of the
descriptor, so it is in `src/metadata_description.hpp`, and only the files that use it
compile again when the descriptor changes. They are the same data that `openrpc.json` describes, so a method
reads as a function of a Go or Python program that uses typed data.

All JSON of the process goes through reflect-cpp, with yyjson as its reader and writer. No
file of the project calls yyjson. Only the files of `src/json/` have JSON types: the other
files give and get plain structs and the JSON text of a line.

| File | What it does | Has JSON types |
| --- | --- | --- |
| `rpc/rpc.cpp` | Reads a request line and writes a response line, with the functions of `json/request.hpp` | No |
| `rpc/dispatch.cpp` | For each method: decode the parameters, call the method, encode the result | No |
| `json/reflect.hpp` | The reader, the writer and the processors of reflect-cpp, `StructPart`, `ReadPart`, the members of an object and the items of an array for the checks that a struct cannot state, and the parser of `std::optional` (a null is never "no value"). It includes no header of the project | Yes |
| `json/request.cpp`, `json/response.hpp` | The envelope of JSON-RPC 2.0: the checks of a request line, the ID, the response with a result, the error response and `rpc.discover` | Yes |
| `json/params_reflect.hpp`, `json/decode_shapes.cpp`, `json/decode_verify.cpp`, `json/decode_create.cpp`, `json/decode_response.cpp` | The JSON of a request to a parameter struct: the mirror struct of each method, the value types of its limits, the parsers of the shapes that a struct cannot state, and the refusal for an error of reflect-cpp | Yes |
| `json/shapes_reflect.hpp` | The parsers of an element and a value of an attribute, which a request and a result both have | Yes |
| `json/results_reflect.hpp`, `json/encode_shapes.cpp`, `json/encode_messages.cpp`, `json/encode_info.cpp` | A result struct to the JSON of a response: a mirror struct (suffix `Out`) for each shape | Yes |
| `json/encode_metadata.cpp` | The result of `metadata.describe`: the projection of the descriptor, written by the parts of the descriptor | Yes |
| `json/descriptor.cpp` | The strict JSON of a descriptor, and its structs to JSON text: the codes of the document, the version and the protocol, and the error of reflect-cpp with a place | Yes |
| `json/descriptor_reflect.hpp`, `json/descriptor_parts.hpp`, `json/descriptor_roots.hpp`, `json/descriptor_texts.hpp` and `.cpp`, `json/descriptor_endpoints.hpp` and `.cpp`, `json/descriptor_ui.hpp` and `.cpp`, `json/descriptor_keys.hpp` and `.cpp`, `json/descriptor_extensions.hpp` and `.cpp`, `json/descriptor_sp.cpp`, `json/descriptor_idp.cpp` | How reflect-cpp reads and writes the structs of `descriptor_model.hpp`: the words of the enums, the tag of each union, the two JSON names that C++ cannot write, and one header and one file for each group of parts of the model. `descriptor_reflect.hpp` includes all groups and the root objects | Yes |
| `json/descriptor_checks.cpp` | The rules of `descriptor.schema.json` that the type of one value cannot state: two equal items, `conforms_to`, one key that can sign, an object with no member, the rules with `not` and the names of the extension attributes. The rules on the bytes of a text (descriptor-ID-01, descriptor-TEXT-01, descriptor-TEXT-02) | No |
| `json/settings_file.cpp` | The settings file as generic JSON values, with the fields of the table of the settings | Yes |
| `json/log_lines.cpp` | The JSON text of a log line | Yes |
| `json/levels.cpp` | The levels of a JSON text, counted on its bytes | No |
| `descriptor_rules.cpp` | The rules of the descriptor with a code, and the rules of the profiles of `conforms_to`, on the structs | No |
| `descriptor_xml.cpp`, `descriptor_xml_role.cpp`, `descriptor_xml_extensions.cpp` | The XML of the descriptor: write and resolve | No |
| `descriptor_read.cpp`, `descriptor_read_parts.cpp`, `descriptor_read_role.cpp`, `descriptor_read_extensions.cpp` | The XML of the descriptor: the strict reader | No |
| `methods.cpp`, `methods_metadata.cpp`, `create.cpp`, `create_metadata.cpp` | The methods | No |
| `verify.cpp`, `signature.cpp`, `decrypt.cpp`, `redirect.cpp`, `checks.cpp` | The verification of a message | No |
| `content.cpp` | The verified XML to result structs | No |
| `content_metadata.cpp`, `content_extensions.cpp` | The metadata of a peer to the result of `metadata.describe` | No |
| `build.cpp` | Structs to the XML of a new message | No |

`settings.cpp` (the settings) and `log.cpp` (the log lines) give and get plain structs;
their JSON is in `src/json/`. The
descriptor of the local entity has its structs in `descriptor_model.hpp`, a header with no
JSON type; only the files `json/descriptor*.cpp` and `json/encode_metadata.cpp` include the
mapping of the descriptor.

**One mapping header for each document.** The parameters (`params_reflect.hpp`), the
results (`results_reflect.hpp`) and the descriptor (`descriptor_reflect.hpp`) each have their
own mapping header, and all three include `reflect.hpp`. The mapping of the descriptor is
one header for each group of parts (`descriptor_texts.hpp`, `descriptor_keys.hpp`, ...), and
`descriptor_reflect.hpp` includes all of them. A file that uses the parts of one group
includes the header of that group and not `descriptor_reflect.hpp`: a change of the mapping
of a different group does not compile it again. A group header includes the group headers
of the types of its members. No file of the parameters, of the
results, of the settings or of the log includes `descriptor_reflect.hpp` or
`descriptor_model.hpp`, but `json/encode_metadata.cpp`, whose result holds a descriptor: a
change of a struct of the descriptor compiles none of them again, and a change of a type of
the interface compiles no file of the descriptor again.

**The refusal of a parameter.** The refusal of each problem of a parameter is
`invalid_params` with a detail word: `params_refusal` gets it from the error text of
reflect-cpp. A member that the object does not have is `unknown_parameter`, a necessary
member that is not there is `missing_parameter`, and a value of a different type is
`wrong_type`. A value type and a parser of `src/json/` give the error text `<detail>:
<message>`, with the detail first. A rule on more than one value is in the conversion to
the struct of `types.hpp`, which throws the refusal itself. A request with two problems is
refused for the first one in the order of its JSON text.

**Defaults are set at the edge.** The JSON-RPC layer is the edge of the process. It decides
what a missing member means: the conversions of `json/decode*.cpp` set the default of each
parameter that `openrpc.json` gives, and `json/encode*.cpp` writes the default of a result
member that the message does not have. A method gets a value, not an `std::optional` with a default that it
must know. For example, `response.create` gets a `Status`, and with no `status` in the
request the decoder gives the status success. The method does not decide that a missing
status is success. A default that needs the descriptor, the metadata, the present time or
a new random value is the exception: the method sets it, and the comment of the member in
`types.hpp` tells what it sets. An `std::optional` in a parameter struct is for a value
that can be absent from the message too, for example an XML attribute that is not written.

To add a member to a result: add it to the struct in `types.hpp`, set it in `content.cpp`,
add it to the mirror struct and its conversion in `json/encode*.cpp`, and describe it in
`openrpc.json`. The tests examine each result against the schema of `openrpc.json`.

## The JSON of the descriptor: reflect-cpp

The structs of `src/descriptor_model.hpp` are the source of truth of the descriptor, and
reflect-cpp reads and writes them. A developer declares a struct, and the library does the
JSON. That work is the members and their names, the required members, the closed object,
the word of an enum and the tag of a union. The model has no type of reflect-cpp:
the group headers of `json/descriptor_reflect.hpp` state the three things that C++ cannot.

- **The word of each tag.** A form of a union has its tag as a `static constexpr` constant
  of an enum. The library needs the word as a type, so the header of the group of the union
  gives the word of each form (a specialization of `rfl::internal::make_tag`).
- **A JSON name that C++ cannot write.** `namespace` is a keyword, so a mirror struct in
  `json/descriptor_texts.hpp` or `json/descriptor_extensions.hpp` gives that member its
  JSON name. A `static_assert` on the number of fields stops the build when a field is added
  to the struct or removed from it.
- **The templates of this layer.** This layer is the one place with templates of the
  project, but for `Items` (see "Do not use"): `StructPart` and `ReadPart`
  (`json/reflect.hpp`), `WordParser`, `UnionPart`, `TextPart`, `NumberPart` and
  `ListPart` (`json/descriptor_parts.hpp`), `MirrorPart` (`json/descriptor_extensions.hpp`),
  `ParamText`, `ParamInteger`, `ParamWord`, `ParamList`, `ParamsLine` and `read_params` (`json/params_reflect.hpp`),
  `ResultResponseJson` and `write_result_response` (`json/response.hpp`), `LogLineJson`
  (`json/log_lines.cpp`), and the
  specializations of `rfl::parsing::Parser`. They are the only way to tell the library how to read a type that
  it does not know. The headers of reflect-cpp are system headers (`-isystem`). A warning
  in them does not stop the build.

**The parts.** reflect-cpp makes the read of a struct `always_inline`, so with no more
work the read of the root object is one function with the code of all structs. Each struct
and each union that is a member of a different struct is therefore a part: a full
specialization of `rfl::parsing::Parser` whose read and write are not inline. The `.cpp`
file of its group has the explicit instance (`template struct StructPart<UiInfo>;`), and
the header of the group declares it `extern template`. Each file compiles the members
of its own structs and calls the functions of the other parts. A new struct of the model
that is a member of a different struct gets one specialization and one explicit instance. All
reads and writes use the one set of processors `ReflectProcessors`: a different set makes
a second copy of each part.

**The values with a form.** A definition of the schema with a pattern, a length or a range is
a struct of the model with one field (`EntityId { std::string text; }`), and a list with
minItems or maxItems is an `Items` with its limits (`Items<DescriptorKey, 1, 8>`). These
types have no check and no type of reflect-cpp. One partial specialization of
`rfl::parsing::Parser` gives each `Items` its `ListPart`, and the `.cpp` file of its group
has the explicit instance (`template struct ListPart<DescriptorKeys>;`). Their
part (`TextPart`, `NumberPart`, `ListPart`) refuses a JSON value that does not agree, when
reflect-cpp reads it, and writes each value as it is. The error message has the first 32
bytes of a refused text at most.

Each single-field rule of the schema (pattern, minLength and maxLength, minimum and maximum,
minItems and maxItems) is a value type or an `Items`. The patterns are ctre patterns in
`json/descriptor_parts.hpp`, with ASCII classes only: ctre reads the bytes of UTF-8. A
pattern has no lookahead over the full text and no class that the next part of the pattern
also agrees with in front of a group: in such a form ctre goes one level deeper for each
byte, and a long text overflows the stack. A test of the pattern against the pattern of the
schema on short and long texts comes before the change. The rules on more than one value,
the rules with `not` and the byte rules stay in `json/descriptor_checks.cpp`.

## Checks

`clang-format` gives the layout (`.clang-format`). The build stops for a compiler warning.
