# Security advisories and their tests

`test/test_advisories.py` has one test for each attack of the published security advisories
for SAML implementations in Java, Python, C and C++, Go, PHP, .NET, Ruby and Node.js. This
file has the table: the advisory, the product, the cause, and the test.

Each identifier in the tables was read from its record (the GitHub advisory database or the
CVE list) on 2026-12-02, or on 2026-12-04 for a row that was added after that date. An
advisory that has the same message as an other advisory is in the same row.

The name of a test is `Class.test_name` in `test/test_advisories.py`. A test in another file
has the module first, for example `test_create.ResponseCreateTest.test_signed_and_encrypted_response`. For a C++
test, the file is first, and then the name of the test case or of the case in it.
`tools/check-assurance.py` checks that each named test is in the sources.

## Signature wrapping

A valid signature is in the message, and the reader takes the data from an element that
the signature is not for.

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2011-1411](https://nvd.nist.gov/vuln/detail/CVE-2011-1411), ["On Breaking SAML"](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky) | OpenSAML, Shibboleth (Java) | The signed element is moved, and an element of the attacker is in its place. The paper has the positions | `SignatureWrappingTest.test_wrapping_positions_of_a_signed_assertion`, `test_wrapping_positions_of_a_signed_response` |
| [CVE-2024-8698](https://nvd.nist.gov/vuln/detail/CVE-2024-8698) | Keycloak (Java) | The position of a signature decided what it covers | The same |
| [CVE-2020-5407](https://nvd.nist.gov/vuln/detail/CVE-2020-5407) | Spring Security (Java) | An assertion of the attacker beside the signed assertion | `SignatureWrappingTest.test_assertion_added_beside_the_signed_assertion` |
| [CVE-2022-41912](https://github.com/advisories/GHSA-j2jp-wvqg-wc2g) | crewjam/saml (Go) | Two assertions: one was verified, the other was read | The same |
| [CVE-2021-28091](https://nvd.nist.gov/vuln/detail/CVE-2021-28091) | Lasso (C) | A signature was verified, and an other assertion was read | The same |
| [CVE-2017-18122](https://github.com/advisories/GHSA-j4qf-3w33-8cgc) | SimpleSAMLphp (PHP) | The attributes of a signed and an unsigned assertion were joined | The same |
| [CVE-2026-63182](https://github.com/advisories/GHSA-w553-pwx6-3mg9) | LightSAML (PHP) | Two elements with one ID: the digest was made for the first, and the second was read | `SignatureWrappingTest.test_signed_assertion_without_its_signature_and_a_copy_with_the_same_id` |
| [CVE-2019-3465](https://github.com/advisories/GHSA-pqm6-cgwr-x6pf) | xmlseclibs (PHP) | The same lookup of the first element with an ID | The same |
| [CVE-2020-5390](https://github.com/advisories/GHSA-qf7v-8hj3-4xw7) | pysaml2 (Python) | A signature was accepted in a place outside the element that it signs | `SignatureWrappingTest.test_signature_that_is_not_in_the_element_that_it_signs` |
| [CVE-2026-123798](https://github.com/advisories/GHSA-gvx2-mwmj-wwvj) | SuperTokens | The cryptographic check ran without the SAML profile check, so the signature was not required to be a child of the element whose ID it names | The same, `test_wrapping_positions_of_a_signed_assertion` |
| [CVE-2026-142217](https://github.com/advisories/GHSA-h27r-wm82-6j7c) | pysaml2 (Python), `CryptoBackendXMLSecurity.validate_signature()` | `node_id` was ignored, and any valid `ds:Signature` in the document was accepted for the element | The same |
| [CVE-2026-18092](https://github.com/advisories/GHSA-657v-xpf8-79x2) | Net::SAML2 (Perl) | Identity fields were read with a document-wide XPath, so an unsigned assertion earlier in document order was read instead of the signed one | `SignatureWrappingTest.test_assertion_added_beside_the_signed_assertion` |
| [CVE-2024-45409](https://github.com/advisories/GHSA-jw9c-mfg7-9rx2) | ruby-saml (Ruby) | The digest value was read with an XPath expression for all the document | `SignatureWrappingTest.test_changed_assertion_with_its_digest_in_a_different_place` |
| [CVE-2025-29774](https://github.com/advisories/GHSA-9p8x-f768-wp2g) | xml-crypto (Node.js) | Two `ds:SignedInfo` elements in one signature | `SignatureWrappingTest.test_two_signed_info_elements` |
| [CVE-2025-29775](https://github.com/advisories/GHSA-x3m8-899r-f7c3) | xml-crypto (Node.js) | A comment in the digest value was read as the digest | `SignatureWrappingTest.test_comment_in_the_digest_value` |
| [CVE-2025-46573](https://github.com/advisories/GHSA-8gqj-226h-gm8r) | passport-wsfed-saml2 (Node.js) | Attributes that the signature does not cover were read | `SignatureWrappingTest.test_attribute_added_to_a_signed_assertion` |
| [CVE-2017-11427](https://nvd.nist.gov/vuln/detail/CVE-2017-11427), CVE-2017-11428, CVE-2017-11429, CVE-2017-11430, CVE-2018-0489, CVE-2018-7340 ([Duo](https://duo.com/blog/duo-finds-saml-vulnerabilities-affecting-multiple-implementations)) | python-saml, ruby-saml, saml2-js, omniauth-saml, Shibboleth XMLTooling (C++), Duo | Only the text before a comment was read | `SignatureWrappingTest.test_comment_in_a_signed_value`, `ConditionTest.test_comment_in_the_name_id` |

## Parser

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2022-39353](https://github.com/advisories/GHSA-crh6-fp67-6883), [CVE-2022-39299](https://github.com/advisories/GHSA-m974-647v-whv7) | xmldom, passport-saml (Node.js) | A document with two root elements was accepted | `ParserTest.test_two_root_elements` |
| [CVE-2025-25291](https://github.com/advisories/GHSA-4vc4-m8qh-g8jm) | ruby-saml (Ruby) | Two parsers read a document type declaration in two ways | `ParserTest.test_document_type_declaration` |
| [CVE-2025-25292](https://github.com/advisories/GHSA-754f-8gm6-c4r2) | ruby-saml (Ruby) | Two parsers read the namespace of an element differently, so one signature was verified and another was read. The process uses one parser | `SignatureWrappingTest.test_signature_that_is_not_in_the_element_that_it_signs`, `src/testing/signature_tests.cpp`, `prefixed wrong assertion namespace`, `default wrong assertion namespace`, `unqualified wrong assertion namespace` |
| GHSA-wcc6-7mjx-g6j5 ([Duende IdentityServer](https://github.com/advisories/GHSA-wcc6-7mjx-g6j5)) | IdentityServer (.NET) | An incorrectly formatted message made the parser recurse until the process ran out of stack | `ParserTest.test_deeply_nested_xml` |
| [CVE-2016-10127](https://github.com/advisories/GHSA-m269-wj6g-c459), [CVE-2017-1000061](https://nvd.nist.gov/vuln/detail/CVE-2017-1000061), [CVE-2013-6440](https://nvd.nist.gov/vuln/detail/CVE-2013-6440) | pysaml2 (Python), xmlsec (C), OpenSAML (Java) | External entities: the parser read a file or a URL | `ParserTest.test_document_type_declaration` |
| [CVE-2024-52596](https://nvd.nist.gov/vuln/detail/CVE-2024-52596) | SimpleSAMLphp xml-common (PHP) | The document type declaration of a document was loaded | `MetadataTest.test_metadata_file_with_a_document_type_declaration` |

## Canonicalization

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2013-2172](https://github.com/advisories/GHSA-r237-w2w6-jq3p) | Apache Santuario (Java) | Each algorithm name was accepted as the canonicalization method | `CanonicalizationTest.test_canonicalization_method_that_is_not_known` |
| [CVE-2025-66568](https://github.com/advisories/GHSA-x4h9-gwv3-r4m4), [CVE-2025-66578](https://github.com/advisories/GHSA-c4cc-x928-vjw9) | ruby-saml (Ruby), xmlseclibs (PHP) | An error of the canonicalization of libxml2 was used as empty text | `CanonicalizationTest.test_canonical_form_that_is_empty` |
| [CVE-2013-2156](https://nvd.nist.gov/vuln/detail/CVE-2013-2156) | Apache Santuario (C++) | Heap overflow in the `PrefixList` of exclusive canonicalization | `TransformTest.test_prefix_list_that_is_very_long` |

## Keys and algorithms

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2021-21239](https://github.com/advisories/GHSA-5p3x-r448-pc62), [CVE-2023-48703](https://github.com/advisories/GHSA-6h53-q94j-348w) | pysaml2 (Python), go-saml (Go), each with the `xmlsec1` command | The key of the message (`ds:KeyInfo`) was used | `KeyTest.test_key_of_the_attacker_in_the_message` |
| [CVE-2024-32962](https://github.com/advisories/GHSA-2xp3-57p7-qf4v) | xml-crypto (Node.js) | The certificate of the message was trusted | The same |
| [GHSA-c27r-x354-4m68](https://github.com/advisories/GHSA-c27r-x354-4m68) | xml-crypto (Node.js) | An HMAC signature was verified with the public key as the secret | `KeyTest.test_hmac_signature` |
| [CVE-2009-0217](https://github.com/advisories/GHSA-8hfm-837h-hjg5) | XML Signature (Apache Santuario and others) | `HMACOutputLength` made the comparison a few bits long | The same |
| [CVE-2023-36661](https://nvd.nist.gov/vuln/detail/CVE-2023-36661), [CVE-2021-40690](https://github.com/advisories/GHSA-j8wc-gxx9-82hx) | Shibboleth XMLTooling (C++), Apache Santuario (Java) | `ds:KeyInfo` named a URL or a file, and the library read it | `KeyTest.test_key_info_that_names_a_url` |
| [CVE-2021-21474](https://nvd.nist.gov/vuln/detail/CVE-2021-21474) | SAP HANA | A signature with an MD5 digest was accepted | `AlgorithmTest.test_md5` |

## Transforms and references

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2022-47966](https://nvd.nist.gov/vuln/detail/CVE-2022-47966), [CVE-2011-1425](https://nvd.nist.gov/vuln/detail/CVE-2011-1425) | Zoho ManageEngine with Apache Santuario (Java), xmlsec (C) | An XSLT transform of the message ran before the signature was verified | `TransformTest.test_xslt_transform` |
| [CVE-2026-49289](https://github.com/advisories/GHSA-5cjr-mxj5-wmrx), [CVE-2021-39171](https://github.com/advisories/GHSA-5379-r78w-42h2) | SimpleSAMLphp saml2 (PHP), passport-saml (Node.js) | An expensive XPath transform, and transforms with no limit | `TransformTest.test_xpath_transform_and_many_transforms` |
| [CVE-2013-2154](https://nvd.nist.gov/vuln/detail/CVE-2013-2154) | Apache Santuario (C++) | Stack overflow from an XPointer expression in a reference | `TransformTest.test_reference_with_an_xpointer_expression` |

## Encryption

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2024-9487](https://nvd.nist.gov/vuln/detail/CVE-2024-9487), CVE-2024-4985, [CVE-2026-2092](https://github.com/advisories/GHSA-794g-x443-36f7), [CVE-2026-41005](https://www.cloudfoundry.org/blog/cve-2026-41005-uaa-accepts-saml-encrypted-assertions-authentication-bypass/) | GitHub Enterprise Server, Keycloak (Java), Cloud Foundry UAA | Encryption to the service provider was used as proof of authenticity: an encrypted assertion with no valid signature was accepted. Any party can encrypt to the public key of the service provider | `EncryptionTest.test_encrypted_assertion_of_the_attacker_with_no_signature` |
| [CVE-2026-41694](https://github.com/advisories/GHSA-ww38-37g9-m3q3) | Spring Security (Java) | Data of a message with no signature was decrypted (an oracle) | `EncryptionTest.test_unsigned_message_is_not_decrypted_with_the_setting` |
| [CVE-2011-1096](https://nvd.nist.gov/vuln/detail/CVE-2011-1096), [CVE-2011-2487](https://github.com/advisories/GHSA-4qqf-hmv6-r6wh) | XML Encryption (JBoss and others), Apache WSS4J (Java) | Different answers for changed encrypted data gave the plain text or the key | `EncryptionTest.test_changed_encrypted_data_gives_one_answer` |
| [CVE-2026-32600](https://github.com/advisories/GHSA-r353-4845-pr5p), [CVE-2026-32313](https://github.com/advisories/GHSA-4v26-v6cg-g6f9) | SimpleSAMLphp xml-security, xmlseclibs (PHP) | The length of the AES-GCM tag was not examined | `EncryptionTest.test_short_data_for_aes_gcm` |
| [CVE-2026-128073](https://github.com/advisories/GHSA-5hj8-q7fv-qrj6) | gosaml2 (Go) | Encrypted data shorter than the nonce stopped the service | The same |
| [GHSA-hwqm-qvj9-4jr2](https://github.com/advisories/GHSA-hwqm-qvj9-4jr2) | gosaml2 (Go) | A padding length of 0 stopped the service | `EncryptionTest.test_padding_of_aes_cbc_that_is_not_correct` |

## Redirect binding and logout

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2025-27773](https://github.com/advisories/GHSA-46r4-f8gj-xg56) | SimpleSAMLphp saml2 (PHP) | `SAMLRequest` and `SAMLResponse` in one query: one was verified, the other was read | `RedirectTest.test_request_and_response_parameters_in_one_query` |
| [CVE-2026-117691](https://nvd.nist.gov/vuln/detail/CVE-2026-117691), [CVE-2025-31335](https://nvd.nist.gov/vuln/detail/CVE-2025-31335) | Keycloak (Java), OpenSAML (C++) | A parameter name with percent-encoding, and changed parameters | `RedirectTest.test_parameter_name_with_percent_encoding` |
| [CVE-2023-28119](https://github.com/advisories/GHSA-5mqj-xc49-246p), [CVE-2023-26483](https://github.com/advisories/GHSA-6gc3-crp7-25w5), [CVE-2025-25293](https://github.com/advisories/GHSA-92rq-c8cf-prrq), [CVE-2026-40988](https://github.com/advisories/GHSA-m69x-pw9p-7j3q), [CVE-2026-2575](https://github.com/advisories/GHSA-xv6h-r36f-3gp5), [CVE-2026-134830](https://www.cve.org/CVERecord?id=CVE-2026-134830), [CVE-2026-121820](https://github.com/advisories/GHSA-6hgp-j5h7-33m3), [GHSA-pcqx-8jx6-68x4](https://github.com/advisories/GHSA-pcqx-8jx6-68x4) | crewjam/saml, gosaml2 (Go), ruby-saml (Ruby), Spring Security (Java), Keycloak (Java), Casdoor (Go), armeria-saml (Java), authentik | DEFLATE data was inflated with no limit, until memory was exhausted | `RedirectTest.test_small_query_that_inflates_to_a_very_large_message` |
| [GHSA-pcgw-qcv5-h8ch](https://github.com/advisories/GHSA-pcgw-qcv5-h8ch) | gosaml2 (Go) | A logout request with no signature was read | `LogoutAdvisoryTest.test_logout_request_with_no_signature` |
| [CVE-2023-40178](https://github.com/advisories/GHSA-vx8m-6fhw-pccw) | node-saml (Node.js) | `NotOnOrAfter` of a logout request was not examined | `LogoutAdvisoryTest.test_logout_request_that_is_too_old` |

## SAML checks

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2018-14637](https://nvd.nist.gov/vuln/detail/CVE-2018-14637) | Keycloak (Java) | The time limits of an assertion were not examined | `ConditionTest.test_assertion_that_is_too_old` |
| [CVE-2016-4464](https://nvd.nist.gov/vuln/detail/CVE-2016-4464) | Apache CXF Fediz (Java) | The audience was not compared | `ConditionTest.test_assertion_for_a_different_service_provider` |
| [CVE-2020-5268](https://github.com/advisories/GHSA-9475-xg6m-j7pw) | Sustainsys.Saml2 (.NET) | A holder-of-key assertion was accepted as a bearer assertion | `ConditionTest.test_subject_confirmation_that_is_not_bearer` |

## Signature policy

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2026-102894](https://github.com/advisories/GHSA-62m9-f875-rqw6) | gpustack (Python) | The callback read the `NameID` and attributes of a response and made a session, with no signature check at all | `src/testing/signature_tests.cpp`, `signature policy` |

## Missing parts and large messages

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2020-7711](https://github.com/advisories/GHSA-mqqv-chpx-vq25) | goxmldsig (Go) | A signature with a missing element stopped the service | `MissingPartTest.test_signature_with_a_part_removed` |
| [CVE-2025-54572](https://github.com/advisories/GHSA-rrqh-93c8-j966) | ruby-saml (Ruby) | The size was examined after the base64 text was decoded | `MissingPartTest.test_message_that_is_large_and_not_base64` |

## Metadata

| Advisory | Product | Cause | Test |
| --- | --- | --- | --- |
| [CVE-2017-16852](https://nvd.nist.gov/vuln/detail/CVE-2017-16852) | Shibboleth Service Provider (C++) | Metadata was trusted with no check of its signature | `MetadataTest.test_metadata_with_no_valid_signature_when_a_signature_is_necessary` |

## Footguns with no single advisory

Well-known ways to break a SAML implementation that no one advisory owns. Each one has a
test, so a change that opens it fails the tests.

| Footgun | Rule | Test |
| --- | --- | --- |
| XInclude (`xi:include`) reads a file or a URL | The parser is not asked for XInclude processing: the element stays data, with its `href` attribute | `IncludeTest.test_include_of_a_file_is_not_processed` |
| A `ds:Reference` URI names a URL, a file or a second document | The URI is exactly `#` and the ID of the signed element, or empty for a whole-document signature of the root. xmlsec reads only the same document | `src/testing/signature_tests.cpp`, `file URI reference`, `HTTP URI reference`, `relative URI reference`, `URN reference`, `XPointer reference` |
| A time is not a date (`2099-02-30`) and calendar arithmetic moves it to a later day | `xs:dateTime` requires a day that the month has. The process refuses the time, and does not normalize it | `test_response.CheckTest.test_time_with_a_day_that_the_month_does_not_have`, `test_response.CheckTest.test_time_on_a_leap_day`, `test_response.CheckTest.test_time_of_the_subject_confirmation_that_is_not_a_date`, `src/testing/signature_metadata_tests.cpp`, `validUntil with February 30`, `validUntil in a non-leap year` |
| `xml:id` is an ID attribute that some libraries resolve and others do not | An `xml:id` attribute refuses the message; only `ID` (and `Id` in XML Encryption) is an ID | `src/testing/signature_tests.cpp`, `xml:id attribute` |
| A namespace declaration is used only in an attribute value (`xsi:type="xs:string"`) | Exclusive canonicalization does not cover such a declaration unless the effective PrefixList names it. A type with an uncovered prefix is text. A `PrefixList` under a transform that does not canonicalize is refused. The signed metadata root signature has the same rule | `test_response.ContentTest.test_type_of_a_value_with_a_prefix_that_the_signature_does_not_cover`, `test_response.ContentTest.test_prefix_list_on_the_enveloped_transform_is_refused`; `test_metadata_describe.SignedMetadataTypeTest.test_type_of_a_value_with_a_prefix_that_the_signature_does_not_cover` |

## Advisories with no test here

| Advisories | Cause that no test is here |
| --- | --- |
| [CVE-2020-29509, CVE-2020-29510, CVE-2020-29511](https://github.com/advisories/GHSA-4hq8-gmxx-h6w9) (Go `encoding/xml`, crewjam/saml, dex) | The defect is that a document changes when the Go library writes it and reads it again. The process parses a message one time, with one parser, and gives JSON: no second parse of written XML occurs. This is also the reason that a namespace declaration moved by a re-marshalling (Spring Security issue 19606) cannot change a signature here |
| Replay of an assertion ([CVE-2020-5261](https://github.com/advisories/GHSA-g6j2-ch25-5mmv) Sustainsys.Saml2, and others) | The gate reserves the `replay` entries of the result in its PostgreSQL function, in the login transaction (SPECIFICATION.md, section 6.6). Each entry is a SHA-256 key and the earliest expiry with the clock skew; the process keeps no state |
| [CVE-2026-40993](https://spring.io/security/cve-2026-40993/) (Spring Security, Java serialization of a database entry) | The process has no database and no Java serialization. A metadata file is XML, and the XML rules apply to it |
| [GHSA-8rmm-gm28-pj8q](https://github.com/advisories/GHSA-8rmm-gm28-pj8q) (Keycloak, XSS in the HTML form of the POST binding) | The process returns JSON and never an HTML form or a redirect. The caller makes the form (SPECIFICATION.md, section 14.4) |
| [GHSA-5rxp-2rhr-qwqv](https://github.com/advisories/GHSA-5rxp-2rhr-qwqv) (Elytron SAML adapters, session fixation) | The process has no session. The caller makes and rotates the session after a login |
| Product advisories with no public message (FortiOS CVE-2025-59718, Ivanti CVE-2024-21893, and others) | The record does not tell how the message is made |
| Defects in the code that an identity provider uses to build a message from a template ([CVE-2026-46490](https://github.com/advisories/GHSA-34r5-q4jw-r36m) samlify) | The process builds XML as a tree from JSON values, not from a text template. `test/test_create.py` has tests with markup in values |
