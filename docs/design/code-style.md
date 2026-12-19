# Code style

The C++ of `src/` must be easy to read for a developer who knows Go, Python, JavaScript
and some Rust, and who does not write C++. A reviewer must be able to check each security
rule. Plain code is more important than short code.

The rules of this document are for the production code. The tests follow them too, but for
the relaxed rules of the section "Tests".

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
- Pointer arithmetic, `new` and `delete`, C arrays, C strings as variables. A text constant
  is permitted: `static const char NS_XS[] = "...";`.
- The conditional operator `a ? b : c` as a part of a larger expression or in an argument,
  and a nested or chained conditional operator. "Allowed forms" tells where one conditional
  operator is permitted.
- More than one statement on a line, and an assignment in a condition. `++i` inside an
  expression is an assignment too. The declaration of "Variants, ranges and callbacks",
  `if (const Form *form = std::get_if<Form>(&value))`, is permitted.
- Namespaces, but as the section "Namespaces" tells: one for each directory, as a package
  of Go.

The exceptions to this list are the tag function of a union (see "Unions"), the forms of
"Allowed forms", and the type below:

- **`Items<Item, Min, Max>`** (`src/items.hpp`) is a list with a minimum and a maximum
  number of items: `std::vector<Item> items`, the constants `min_items` and `max_items`, and
  `operator==`. It is the only template of the project. A list of the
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
  `std::get_if` or `std::holds_alternative`. An untagged variant is read with them
  ("Allowed forms").

A `switch` on an enum of a C library (`xmlElementType`) can have a `default`: the library
can add a value.

## Allowed forms

The forms below break a general ban, but they keep one detail inside a named helper or on
one line. The reviewer reads the name of the action and not the C++ syntax.

### Lambdas and `std::visit`

- A lambda is permitted as a local helper in one function, or as the visitor in a named
  helper that uses `std::visit` (`alphanumeric` in `src/profiles/profile_rules.cpp`,
  `use_of` in `src/descriptor_model.hpp`).
- A local lambda in the SAML code has one action, at most five lines, and no other lambda
  inside it. It does not outlive the call that uses it.
- The reader of an object or of a parameter member in `src/json/publication.cpp` is a named
  helper or a local loop over `Members`. It reads the value of one member in the order of
  the JSON text.
- `std::visit` with a generic lambda is permitted when each form has the same member:
  `std::visit([](const auto &form) { return &form.authn_context; }, requirement)`.
- When the forms have different shapes, use a named visitor struct with one `operator()`
  for each form (`AttributeValueElement` in `src/create.cpp`).

### Variants, ranges and callbacks

- An untagged variant is read with `std::get_if` in the condition of an `if`, one `if` for
  each form. The pointer exists only where the value has that form, as with
  `if x, ok := v.(T); ok` in Go:

  ```cpp
  if (const Solicited *solicited = std::get_if<Solicited>(&requirement)) {
      return solicited->request_id;
  }
  ```

  When more than one function asks the same question, the question is a named helper
  (`requirement_is_solicited`). A union with a tag function keeps the rule of "Unions".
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

A single `a ? b : c` is permitted where it is the whole value: of an initializer, of an
assignment, of a field of a struct literal, or of a `return`. It selects one of two values
with one condition, for example a rule ID:

```cpp
return errno == ENOENT ? FolderOpen::MISSING : FolderOpen::UNREADABLE;
```

The condition and each result is short enough for one line of its own. No result has another
conditional operator. In an argument, or as a part of a larger expression, the reader must
find where the choice starts and ends: give the value a name first. Use `if` and `else` for a
chain of optional values and for more than one condition. `put_text_or_null` is the form for
a JSON member that can be null.

### Overloads

Enum conversion functions have different names (`role_text`, `role_from_text`). Another
function can overload one name when the overloads do the same operation with more context,
for example `signature_error(detail, message)` and `signature_error(detail, rule, message)`.
A `bool` parameter that a call gives as `true` or `false` does not select a behaviour (see
"Struct values").

### Operators and unusual C++

A struct can use `bool operator==(...) const = default;` and
`auto operator<=>(...) const = default;`. Do not write another comparison operator.

`src/handles.hpp`, `src/xml/children.hpp` and `src/xml/xml.hpp` have the operators that C++
requires for a resource handle and a `for` loop. A named visitor struct has one `operator()`
for each form. These files and forms are the "unusual C++" of the project.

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
- An XML message, metadata file, certificate, descriptor or key is a file under
  `src/testing/fixtures/`; its file name says what it is. The test that uses it embeds the
  file with `#embed` in a local lowercase array inside its `TEST_CASE`:
  `static const char signed_response[] = { #embed "fixtures/..." suffix(, '\0') };`.
  The four files that the signature tests share as setup (`local_sp_descriptor.json`,
  `local_sp_key.pem`, `idp_metadata.xml` and `idp_entity_id.txt`) are embedded once in
  `src/testing/signature_support.cpp` and supplied by `SignatureFixture`. A test's own
  fixture data stays local to that test; the data is never a long string in the test and
  its embedded array has no global C++ name.

### Relaxed rules for tests

A test is read as an example: what goes in, and what must come out. A form that production
code does not have is permitted in `src/testing/` when it removes code that hides the case
from the reader. These forms are permitted:

- **A fixture.** `TEST_CASE_FIXTURE(SignatureFixture, "name")` makes a class with
  inheritance. Prefer it to the same setup lines in each `TEST_CASE`. A fixture is a plain
  struct whose constructor does the setup and whose fields are the shared values. It has no
  virtual function, and no fixture has another one as its base.
- **The conditional operator** in an argument, a `CHECK` or a message, when it is shorter to
  read than a named value. It is not nested.
- **A `bool` argument** `true` or `false`, when the test is about the two cases.
- **`int`** for a short loop and for the result of a system call.
- **An unnamed namespace** in a test file, for helper types such as a deleter or a row:
  `static` cannot make a type private, and two test files can use the same name for one.
- **A lambda, a callback or a small template** in a helper, when three or more places would
  have the same loop without it (`for_each_fragment_node` in `xml_test_support.cpp`).
- **More than five parameters** for a helper that makes a message, when most have a default.

These rules stay for tests: no macro of the project, no logic that computes the expected
value with the code under test, and no helper that hides what the test checks. If a reader
must open a helper to know why a test fails, write the code in the test.

## Namespaces

A namespace of C++ puts a name in front of a group of names, as a package of Go does:
`xml::Node`, `xml::parse(...)`, `json::decode_...`. The code uses a namespace only where it
makes the code easier to read: for a group of code that is one layer, and whose names are
short and clear with the name of the layer in front of them.

| Namespace | Directory | What it has |
| --- | --- | --- |
| `xml` | `src/xml/` | The reading and the writing of XML: `xml::Node`, `xml::Name`, `xml::Element`, `xml::parse`, `xml::build_document`, and the name constants (`xml::SAML.Issuer`) |
| `json` | `src/json/` | All JSON, with yyjson: a request line to a parameter struct, a result struct to a response line, the descriptor, the settings file and the log lines |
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
- **No namespace with no name** (`namespace { ... }`), and no namespace in a namespace. A
  reader of one function sees `static` on its line, but not a namespace that opened 200
  lines before it.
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
- The Makefile has the list of the namespace directories (`NAMESPACES`). A new namespace
  is a new directory and one word in that list.

`src/text.hpp` has `trim`, `copy_text` and the other small functions for text with no
namespace: they are for text of each kind, and each layer uses them. `src/testing/` has the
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

The names of `<cstdint>`, with no `std::` in front of them: `int64_t` for a number and a count, `int32_t` where a C library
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

A function with more than five parameters, or with two parameters of the same type that a
reader can exchange, takes one struct. Five parameters with five different types are clear at
the call, and the compiler finds an exchange. A callback that a C library calls keeps the
parameters of the library. With a struct, the call names each value:

```cpp
return encode_message({
    .document = document.get(),
    .id = id,
    .binding = binding,
    .form_field = "SAMLRequest",
    .sign = true,
});
```

A function has no `bool` parameter that selects one of two behaviours: two functions
(`open_start_folder` and `open_start_store`), or the code of the two cases at the call, tell
more than `true`. The test is the call: if production code writes `true` or `false` there, the
parameter is a switch. A `bool` that is a fact is permitted, because the call gives a variable
with a name: `mode_has_method(mode, name, self_metadata)`. So is a `bool` that is the data
itself: `put_bool(doc, object, "encrypted", true)`.

A parameter struct names one operation or one group of values that belong together. It does
not carry the whole process state or unrelated settings. A function takes only the values
that it reads or changes. A result with more than one value is a struct.

## Refusals

`src/refusal.hpp` has a function for each common kind of `Refusal`. The function returns it,
and the caller throws it, so that the reader sees on one line that the code stops there:

```cpp
throw malformed_error(ErrorDetail::NUMBER, "an attribute is not a whole number");
throw condition_error(ConditionCheck::ID, "an element has no correct ID");
throw metadata_error({.cause = MetadataCause::NO_ENDPOINT, .entity = entity_id, .path = path},
                     "the metadata of the entity has no endpoint for the binding");
```

The name gives the reason of the error. A check or a cause that is in the detail and in the
data of the error is written once. `Refusal` is `[[nodiscard]]`: the compiler stops if a call
has no `throw`. A kind that only one or two places have is a struct literal, `Refusal{...}`. A
refusal that a file makes many times can have a `static` function of its own there.

## XML elements

`src/xml/xml.hpp` has `xml::Node`: one element of a parsed document. The code out of
`src/xml/` writes the prefix on each name: `xml::Node`, `xml::SAML.Issuer`. The examples of
this section are short and do not have it. A `Node` is a pointer, so a copy
is cheap; the document owns the element. All the code that reads XML uses its methods.

Each element name is a constant of `src/xml/names.hpp`, with its namespace and its local
name together, as an enum in Python: `SAML.Issuer`, `SAMLP.Status`, `DSIG.Signature`. The
code matches an element by its name and never by its local name only. A name that
is written in its place, `{"Format"}`, is only for an attribute with no namespace.

A variable, a parameter or a member for an element name is an `xml::Name`, never a
`std::string` with a local name or with a prefix. `clark_name(name)` makes the text for an
error, a log or a result: `{urn:oasis:names:tc:SAML:2.0:assertion}Issuer`. A name from a
document is a view of it, so a result that outlives the document has that text.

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
| `expect_one_child(X, reason)` | the one child | If there is none, or more than one |
| `expect_at_most_one_child(X, reason)` | the child, or nothing | If there is more than one |
| `expect_text()`, `expect_texts(X)` | the text of an element that has only text | If it has an element in it |
| `attr("ID")`, `attr(NS_XSI, "type")` | the value of an attribute, or nothing | Never |

A method whose name starts with `expect_` throws a Refusal (`malformed_error`): a search for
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

All JSON of the process is plain code on yyjson, a C library. The names of yyjson
(`yyjson_...`) and the header `<yyjson.h>` are only in the files of `src/json/`: no file of
a different directory has them, except `src/libraries.cpp`, which reads the version word of
yyjson. The other files give and get plain structs and JSON text.

| File | What it does | Names yyjson |
| --- | --- | --- |
| `rpc/rpc.cpp` | Reads a request line and writes a response line, with the functions of `json/request.hpp` | No |
| `rpc/dispatch.cpp` | For each method: decode the parameters, call the method, encode the result | No |
| `json/yy.hpp`, `json/yy.cpp` | The one wrapper over yyjson: the document handles (`Doc`, `MutDoc`), the functions that read a value (`member_of`, `members_of`, `items_of`, `text_of`, `integer_of`), the `put_` functions that add a member to an object, and the response line with a result (`result_response`) | Yes |
| `json/request.cpp` | The envelope of JSON-RPC 2.0: the checks of a request line, the ID, the error response and `rpc.discover` | Yes |
| `json/params.hpp`, `json/params.cpp`, `json/decode_shapes.cpp`, `json/decode_verify.cpp`, `json/decode_create.cpp`, `json/decode_response.cpp` | The JSON of a request to a parameter struct: the members of an object (`Members`), the `expect_` functions for a value and its limits, the refusals, and one read function for each object | Yes |
| `json/results.hpp`, `json/encode_shapes.cpp`, `json/encode_messages.cpp`, `json/encode_info.cpp` | A result struct to the JSON of a response: one function for each shape, which makes its JSON value | Yes |
| `json/encode_metadata.cpp` | The result of `metadata.describe`: the projection of the descriptor, written by the write functions of the descriptor | Yes |
| `json/encode_entity.cpp` | The JSON file of a published entity, written by the write functions of the descriptor | Yes |
| `json/descriptor.cpp` | The strict JSON of a descriptor, and its structs to JSON text: the codes of the document, the version and the protocol | Yes |
| `json/descriptor_parts.hpp`, `json/descriptor_values.cpp`, `json/descriptor_texts.cpp`, `json/descriptor_endpoints.cpp`, `json/descriptor_keys.cpp`, `json/descriptor_ui.cpp`, `json/descriptor_extensions.cpp`, `json/descriptor_sp.cpp`, `json/descriptor_idp.cpp` | The read function and the write function of each struct of `descriptor_model.hpp`: one header that declares all of them, one file for the values that each group uses, one file for each group of the model, and one file for the members of each role | Yes |
| `json/descriptor_checks.cpp` | The rules of `descriptor.schema.json` that the type of one value cannot state: two equal items, `conforms_to`, one key that can sign, an object with no member, the rules with `not` and the names of the extension attributes. The rules on the bytes of a text (descriptor-ID-01, descriptor-TEXT-01, descriptor-TEXT-02) | No |
| `json/settings_file.cpp` | The settings file as JSON values, with the fields of the table of the settings | Yes |
| `json/log_lines.cpp` | The JSON text of a log line | Yes |
| `json/migrations.cpp` | The JSON text of `saml-glovebox sql migrations --format json` | Yes |
| `json/publication.hpp`, `json/publication.cpp` | The parameters and results of `feed.verify` and `descriptor.sign`, the CAS JSON files, the descriptor and logo lines, and the canonical JSON of the content addresses | Yes |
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
their JSON is in `src/json/`. The descriptor of the local entity has its structs in
`descriptor_model.hpp`, a header that does not name yyjson.

**Public headers and internal headers.** A file of a different directory includes only the
public headers of `src/json/`: `decode.hpp`, `encode.hpp`, `descriptor.hpp`,
`descriptor_checks.hpp`, `entity_file.hpp`, `levels.hpp`, `log_lines.hpp`,
`migrations.hpp`, `publication.hpp`, `request.hpp` and `settings_file.hpp`. Their functions
take and give structs and text, and no public header names yyjson. Four headers are
internal: `yy.hpp`, `params.hpp`, `results.hpp` and `descriptor_parts.hpp`. They name
yyjson, and only the files of `src/json/` include them.

**One wrapper.** `yy.hpp` is the one header of the JSON layer that includes `<yyjson.h>`,
and the other internal headers include `yy.hpp`. A file of `src/json/` can call a function
of yyjson (`yyjson_is_obj`, `yyjson_mut_obj`), but the handle of a document, the read of a
member and the `put_` functions come from `yy.hpp`. A document that is read (`Doc`) cannot
be changed. A document that the program builds (`MutDoc`) owns each value that is made with
it.

**The name of a member is a text constant.** The `put_` functions take the name of the
member as a `const char *`, and yyjson does not copy it: the document uses the pointer when
it writes. Give a text constant (`put_text(doc, object, "id", message.id)`), and not the
`c_str()` of a `std::string`. yyjson copies the text of a value.

**Null is not "no value".** A `put_optional_` function adds nothing for no value. A
parameter that is null is `wrong_type`, but where the shape permits null (a value of an
attribute, or a nullable policy object of a publication method), and a descriptor has no
null. The CAS files `verified.json` and `result.json` are the exception: they have null
for "no value", so such a member is always there (`json/publication.cpp`).

**One internal header for each document.** The parameters (`params.hpp`), the results
(`results.hpp`) and the descriptor (`descriptor_parts.hpp`) each have their own internal
header. The publication JSON includes `params.hpp`, `results.hpp` and `yy.hpp`. No file of the
parameters, of the results, of the settings or of the log includes `descriptor_parts.hpp` or
`descriptor_model.hpp`, but `json/encode_metadata.cpp`, `json/encode_entity.cpp` and
`json/publication.cpp` for the facts of the sidecar: a change of a struct of the descriptor
compiles none of the others again, and a change of a type of the interface compiles no file
of the descriptor again.

**The refusal of a parameter.** The refusal of each problem of a parameter is
`invalid_params` with a detail word. A member that the object does not have, or has two
times, is `unknown_parameter`, a necessary member that is not there is `missing_parameter`,
a value of a different type is `wrong_type`, and a text or a number out of its limits is
`out_of_range`. The first problem is the refusal, so the order of the checks is part of the
interface (`json/params.hpp`): the value must be an object, then each member is read in the
order of the JSON text, and after the last member each necessary member must be there, in
the order of the `expect()` calls. The read function of each object has one loop of this
form:

```cpp
Members members = expect_members(value, name);
while (members.next()) {
    if (members.take("format")) {
        result.format = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
    } else {
        throw unknown_parameter();
    }
}
members.expect("value");
```

A rule on more than one value is examined after the read of all the parameters, and the
read function throws the refusal itself.

**Defaults are set at the edge.** The JSON-RPC layer is the edge of the process. It decides
what a missing member means: the read functions of `json/decode*.cpp` set the default of
each parameter that `openrpc.json` gives, and `json/encode*.cpp` writes the default of a
result member that the message does not have. A method gets a value, not an `std::optional`
with a default that it must know. For example, `response.create` gets a `Status`, and with
no `status` in the request the decoder gives the status success. The method does not decide
that a missing status is success. A default that needs the descriptor, the metadata, the
present time or a new random value is the exception: the method sets it, and the comment of
the member in `types.hpp` tells what it sets. An `std::optional` in a parameter struct is
for a value that can be absent from the message too, for example an XML attribute that is
not written.

To add a member to a result: add it to the struct in `types.hpp`, set it in `content.cpp`,
write it with a `put_` function in `json/encode*.cpp` at its place in the order of
`openrpc.json`, and describe it in `openrpc.json`. The tests examine each result against
the schema of `openrpc.json`.

## The JSON of the descriptor

The structs of `src/descriptor_model.hpp` are the source of truth of the descriptor. The
model does not name yyjson. Each struct of the model has one read function and one write
function, and `json/descriptor_parts.hpp` declares all of them (`read_ui_info` and
`ui_info_value` for `UiInfo`). A read function takes a JSON value and gives the struct. A
write function gives the JSON value of a struct.

The functions state by hand what `descriptor.schema.json` states: the members and their
names, the required members, the closed object, the word of an enum, the tag of a union,
and the form of each value. A developer who changes a struct of the model changes its two
functions and the schema too. The executable does not load the schema; a test compares the
executable and the schema for each example.

- **The first problem.** A read function throws `FormProblem` for the first value that does
  not have its form. In an object the first problem is the first one in the order of the
  text: a member that the object cannot have, or a member whose value does not have its
  form. A necessary member that is not there comes after these, in the order of the schema.
  A list is examined item by item, and its number of items after that.
- **The context.** Each read function takes `context`, the place of the value: the text in
  front of the message of a problem, which names each member from the root object to the
  value, and the JSON pointer. `member_context` and `item_context` add a level to both. A
  pointer is never read from a message, because a message can have text of the document.
- **A union.** A union is a JSON object with a tag member. `read_union_tag` gives the word
  of the tag, and the read function of the union selects the read of the form by that word.
  The write function writes the tag and the members of the form.
- **A JSON name that C++ cannot write.** The JSON has the member `namespace`. The model
  calls it `namespace_uri`, because `namespace` is a keyword of C++
  (`json/descriptor_texts.cpp`, `json/descriptor_extensions.cpp`).
- **A member with no value** is not written, and a list with no item is not written
  (`put_list`).

**The values with a form.** A definition of the schema with a pattern, a length or a range
is a struct of the model with one field (`EntityId { std::string text; }`), and a list with
minItems or maxItems is an `Items` with its limits (`Items<DescriptorKey, 1, 8>`). These
types have no check. The read function of each one (`read_entity_id`, `read_lang`,
`read_keys`) refuses a JSON value that does not agree, and the write function writes each
value as it is. The read function of a list gives the limits of its type to
`expect_item_count`. The message of a problem has the first 32 bytes of a refused text at
most.

Each single-field rule of the schema (pattern, minLength and maxLength, minimum and maximum,
minItems and maxItems) is in the read function of its value. A pattern of the schema is a
function of `src/descriptor_forms.hpp` (`is_uri`, `is_lang`), a loop on the bytes of the
text and not a regular expression. The schema counts the characters of a text and not its
bytes (`text_characters`). The rules on more than one value, the rules with `not` and the
byte rules stay in `json/descriptor_checks.cpp`.

## Checks

`clang-format` gives the layout (`.clang-format`). The build stops for a compiler warning.
