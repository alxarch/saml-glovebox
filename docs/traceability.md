# Requirement traceability

This file maps the rules of `SPECIFICATION.md` to the tests that exercise them. It is
the replacement for compiler coverage: coverage from a normal build does not speak for
the Fil-C artifact, and it does not answer "which rule has no test?"

A row names the test module and, where the name is not obvious, the test. A rule that
has no named test is a gap; when a rule is added, its row is added here.

## Process, transport, and start

| Rule | Test |
| --- | --- |
| JSON-RPC request/response shape, one line, ID echo, batches refused | `test_protocol.py`, `RequestTest` |
| Request line limit, response line limit, too-long line discarded | `test_protocol.py`, `LimitTest` |
| Time limit of the caller, the process does not stop itself, an idle process has no timer | `test_time_limit.py`; `python/tests/test_saml_glovebox_transport.py`, `test_timeout_kills_the_process` |
| Closed stdout and stdin read error give status 1; a blocked stdout write waits for the caller to stop the process | `test_protocol.py`, `IoFaultTest`; `test_time_limit.py`, `test_blocked_stdout_waits_for_the_caller` |
| `process.max_requests` and the stop after the last response | `test_max_requests.py` |
| An exception that is not a `Refusal` stops with status 133 | `test_protocol.py`, `UnexpectedExceptionTest` |
| Descriptor, role, endpoints, settings file, `process.info` | `test_start.py`, `StartTest`, `SettingsTest`, `RoleTest` |
| Key and certificate pairing, key sizes, retired keys | `test_start.py`, `KeyPairingTest` |
| The rules of a key file in each command, the warning `key_permissions`, no bytes of a key in the output | `test_key_files.py`, `KeyFileTest` |
| The key of the first signing certificate with a key signs, for each order of the options | `test_key_files.py`, `SigningKeyTest` |
| A different process of the same user cannot read the memory | `test_key_files.py`, `MemoryTest` |
| Default metadata directory and its safety | `test_start.py`, `MetadataDirectoryTest` |
| Configured metadata directory writable by others | `test_start.py`, `MetadataDirectoryTest.test_configured_directory_must_not_be_writable_by_others` |
| Self-test of the Fil-C libraries with a fixed signature and the local key | `test_start.py`, `StartTest.test_self_test` |

## Descriptor JSON and XML

| Rule | Test |
| --- | --- |
| One form predicate for each text definition in the JSON decoder and the XML reader; reserved namespaces in one table | `src/testing/descriptor_json_tests.cpp`; `src/testing/descriptor_xml_tests.cpp` |
| Extension values cannot look like a QName with a prefix of the writer, including `xenc11`, while other colon-containing values round-trip | `test_descriptor.py`, `DescriptorTest.test_extension_value_with_a_writer_prefix_is_refused`; `src/testing/descriptor_json_tests.cpp` |
| The strict reader refuses an empty `md:Extensions` instead of dropping it | `src/testing/descriptor_xml_tests.cpp` |
| `descriptor-CERT-02` compares the decoded DER of certificates in one check | `test_start.py`, `KeyPairingTest.test_one_certificate_in_two_keys_with_a_use_in_common` |

## XML rules and limits

| Rule | Test |
| --- | --- |
| Message size after decoding | `test_response.py`, `test_requests.py`, `test_worst.py` |
| No document type declaration, no entities, no external subset | `test_advisories.py`, `ParserTest`; `test_worst.py` |
| Text starts with `<`, no NUL, UTF-16/32 refused | `test_advisories.py`, `ParserTest` |
| `<` and `=` counts before the parser | `test_worst.py`, `test_500000_elements_refused_before_the_parser`, `test_27000_attributes_refused_before_the_parser` |
| Element and attribute counts, element depth, attributes of one element | `test_worst.py`; `test_response.py` |
| Namespace declarations, URI and prefix lengths, `PrefixList` | `test_worst.py`; `test_signatures.py` |
| Duplicate ID values, `xml:id` refused | `test_signatures.py`, `WrappingTest`; `test_advisories.py`, `SignatureWrappingTest` |
| Comments and processing instructions not in the result | `test_response.py`, `test_requests.py` |
| An element with text has no child element | `test_response.py`, `test_requests.py` |
| Duplicate singleton elements refused | `test_response.py`, `test_two_extensions_are_refused`; `test_requests.py`, `test_two_name_id_policies_are_refused` |

## Signatures

| Rule | Test |
| --- | --- |
| One `SignedInfo`, one `Reference`, the URI is `#ID` or empty for the root | `test_signatures.py`, `test_advisories.py` |
| Only enveloped signature and exclusive canonicalization; no XSLT/XPath; `InclusiveNamespaces` belongs only to canonicalization | `test_advisories.py`, `TransformTest`; `src/testing/signature_rule_tests.cpp`, `InclusiveNamespaces belongs only to canonicalization` |
| Only the effective exclusive canonicalization `PrefixList` covers a value prefix; a child of the enveloped transform is refused | `test_response.py`, `ContentTest.test_prefix_list_on_the_enveloped_transform_is_refused`; `test_metadata_describe.py`, `SignedMetadataTypeTest.test_inclusive_namespaces_on_the_enveloped_transform_is_refused`; `src/testing/signature_rule_tests.cpp`, `InclusiveNamespaces belongs only to canonicalization` |
| Signature coverage: a whole-document root signature without ID, a redirect query signature, and signed depth through decryption | `src/testing/signature_rule_tests.cpp`, `whole document signature without an ID covers a prefix`; `test_requests.py`, `LogoutTest.test_signed_query_covers_decryption`; `test_decrypt.py`, `DecryptTest.test_signed_depth_through_an_encrypted_assertion` |
| Permitted signature and digest algorithms; HMAC/MD5 refused | `test_signatures.py`; `test_advisories.py`, `AlgorithmTest` |
| `KeyInfo` from the message is not used | `test_advisories.py`, `KeyTest`; `test_signatures.py` |
| The signed ID is an NCName and resolves to the signed element | `test_signatures.py`, `test_signed_id_must_be_an_ncname`; `test_advisories.py` |
| Signature wrapping: all positions, duplicate IDs, two signatures, comment in text | `test_advisories.py`, `SignatureWrappingTest` |
| An invalid signature on the root or a top assertion refuses | `test_response.py`; `test_signatures.py` |
| An invalid signature on another element removes it | `test_signatures.py`; `test_response.py` |

## Encryption

| Rule | Test |
| --- | --- |
| Encrypted element allow-list, `CipherReference`/XPointer refused | `test_decrypt.py`; `test_advisories.py`, `EncryptionTest` |
| References to an ID in the same encrypted element only | `test_decrypt.py`; `test_worst.py` |
| KeyInfo of EncryptedData restricted; KeyInfo of EncryptedKey not used | `test_decrypt.py`, `test_encrypted_key_key_info_is_not_used` |
| MGF allow-list | `test_decrypt.py`, `test_mgf_that_is_not_permitted` |
| Encrypted keys, key-operation limit, nested encrypted elements | `test_decrypt.py`; `test_worst.py` |
| Uniform answer for each decryption failure | `test_decrypt.py`, `test_each_cause_of_a_failed_decryption_has_one_answer` |
| Encrypted element with no `EncryptedData` is not read | `test_signatures.py`, `test_encrypted_element_with_no_encrypted_data` |
| Encrypted element has one `EncryptedData` and encrypted keys; a direct `ds:Signature` is not part of the shape | `test_decrypt.py`, `EncryptedShapeTest.test_signed_encrypted_wrapper_is_not_decrypted`, `EncryptedShapeTest.test_plain_assertion_beside_encrypted_data_is_never_read` |
| `decryption.signed_only`: a query signature and an enclosing signature cover decryption | `test_decrypt.py`, `DecryptTest.test_setting_only_in_signed`; `test_requests.py`, `LogoutTest.test_signed_query_covers_decryption` |
| Decrypted data re-checked before insertion; IDs not duplicated | `test_decrypt.py`; `test_advisories.py` |
| An unsigned `AuthnRequest` refuses an encrypted element before decryption | `test_requests.py`, `AuthnRequestPostTest.test_unsigned_encrypted_subject_is_refused`, `test_unsigned_encrypted_element_outside_subject_is_refused` |

## SAML checks

| Rule | Test |
| --- | --- |
| Root type, version, issuer, one issuer for all signatures | `test_response.py`; `test_requests.py`; `test_advisories.py`, `ConditionTest` |
| Destination and `InResponseTo` | `test_response.py`; `test_requests.py`; `test_advisories.py` |
| Status and no assertion after a non-success status | `test_response.py`; `test_create.py` |
| Replay key and expiry in each accepted assertion; the contract of the gate function | `test_replay.py`, `ReplayResultTest`; `test_response.py`, `ContentTest.test_result_has_the_replay_key_and_expiry` |
| The embedded DDL, its SHA-256, `saml-glovebox sql migrations`, `saml-glovebox sql schema-version`, and the SQL validation text | `test_replay.py`, `MigrationsTest` |
| The DDL and function on a real PostgreSQL 16, 17 and 18: atomicity, `P0001`, `22023`/`54000`, exact expiry, namespace isolation, privileges, and concurrent separate processes | `test/postgres/test_replay_postgres.py`, `MigrationsTest`/`ReplayPostgresTest`; CI job `postgres` |
| The gate executes the fixed function in the login transaction and fails closed when the database is unavailable; that connection/transaction integration is an acceptance gate of the gate | `docs/assumptions-of-use.md` |
| Message age, issue time, conditions, clock skew | `test_response.py`; `test_requests.py`; `test_advisories.py`, `ConditionTest` |
| Audience, subject confirmation, bearer method, recipient | `test_response.py`; `test_advisories.py`, `ConditionTest` |
| AuthnRequest subject identifiers: one identifier, encrypted ID decryption, BaseID refusal | `src/testing/content_tests.cpp`; `test_requests.py`, `AuthnRequestPostTest.test_signed_encrypted_subject_has_the_identity`, `test_signed_encrypted_subject_that_no_key_decrypts_is_refused`, `test_signed_subject_with_two_identifiers_is_refused` |
| LogoutRequest identifier: BaseID refused, one NameID or decrypted EncryptedID required | `src/testing/content_tests.cpp`; `test_requests.py`, `LogoutTest.test_logout_request_with_no_name_id` |
| Assertion content that the JSON does not model is refused: `AuthzDecisionStatement`, unknown assertion child, unknown subject child | `src/testing/content_tests.cpp` |
| Advice is atomic: a part with no JSON shape omits the whole advice, not the assertion | `src/testing/content_tests.cpp` |
| Empty subjects, unknown attributes, and unknown children in parsed SAML containers are refused | `src/testing/content_tests.cpp` |
| Authentication statement and session end | `test_response.py` |
| Logout destination, time, and `InResponseTo` | `test_requests.py`; `test_advisories.py`, `LogoutAdvisoryTest` |
| AuthnRequest ACS URL/index, binding, `SPNameQualifier` | `test_requests.py`; `test_advisories.py` |
| Result schema of every method | `test_response.py`; `test_requests.py`; `test_create.py`; `test_metadata_describe.py` |

## Metadata

| Rule | Test |
| --- | --- |
| File name SHA-1, no path text, 1 MiB, no aggregate | `test_start.py`; `test_metadata_describe.py` |
| Entity ID, age, `validUntil`, role, endpoints, certificates | `test_start.py`; `test_metadata_describe.py`; `test_signatures.py`, `MetadataSignatureTest` |
| Missing/stale/expired/invalid/signature/role/certificate/endpoint errors | `test_signatures.py`, `MetadataSignatureTest`; `test_advisories.py` |
| One open file for type, age and bytes; a Kubernetes link inside the directory is used; a link outside, an unreadable file and a read error are `invalid` | `test_metadata_describe.py`, `MetadataFileTest`, `MetadataFilePermissionTest` |
| Signed metadata with `trust_certificate`, including a whole-document signature without ID | `test_signatures.py`, `MetadataSignatureTest.test_signed_metadata_without_id`, `test_signed_metadata` |
| Signed metadata `xsi:type`: only the effective `PrefixList` of the verified root signature covers a prefix, otherwise the value is text; `#default`; source trust unchanged; `InclusiveNamespaces` on the enveloped transform is refused | `test_metadata_describe.py`, `SignedMetadataTypeTest`; `test_metadata_self.py`, `MetadataSelfTest.test_metadata_self_is_described_with_the_types_its_signature_covers` |
| Explicit trust decision: no implicit mode, signed needs a certificate, source refuses one, `process.info` and the start log report it | `test_start.py`, `MetadataTrustTest`; `test_protocol.py`, `LogTest` |
| `metadata.describe` facts and extension selection | `test_metadata_describe.py` |

## Publication (§13.5)

`test_publish.py` covers the two publication stages and their shared rules. The tests use
the real executable, its file interfaces and the request schema.

| Rule | Test |
| --- | --- |
| 13.5.2 commands and exit statuses | `test_publish.py`, `CommandLineTest`, `PublishTest` |
| 13.5.3 request members, duplicate names, trust shapes, and the rules on sources and channels | `test_publish.py`, `RequestTest`, `SchemaTest` |
| 13.5.4 downloads, verified directories, refused bodies, and the hash chain between the stages | `test_publish.py`, `VerifyTest`, `PublishTest.test_a_body_that_stage_a_did_not_verify_is_not_published`, `RunTest.test_an_entities_file_that_changed_after_stage_a_is_not_used` |
| 13.5.5 stage A body limits, XML refusal, signature and `validUntil` trust | `test_publish.py`, `RefusalTest`, `VerifyTest` |
| 13.5.6 body and descriptor selection, priority, and omitted sources | `test_publish.py`, `BodiesTest`, `PublishTest.test_selection_by_priority_and_omit` |
| 13.5.7 changes of a descriptor, publication info, and asset/logos paths | `test_publish.py`, `PublishTest.test_the_published_file_has_the_changes`, `PublishTest.test_mdrpi_adds_publication_info_and_path` |
| 13.5.8 `validUntil`, the signature, and reuse of a signature | `test_publish.py`, `RunTest.test_a_new_signature_replaces_a_signed_file_that_is_not_reusable`, `PublishTest.test_publisher_certificate_must_be_valid_at_the_run_time` |
| 13.5.9 output directory, locks, manifests, and protected reuse of files | `test_publish.py`, `RunTest`, `BodiesTest`, `EntityFileTest` |
| 13.5.10 failed sources, partial publication, and the generated entity file | `test_publish.py`, `BodiesTest.test_one_failed_source_keeps_its_channel_and_not_the_others`, `EntityFileTest` |
| 13.5.14 logos and the entity file | `test_publish.py`, `LogoTest`, `EntityFileTest` |

## Create methods and round trip

| Rule | Test |
| --- | --- |
| AuthnRequest create: endpoint, signature, redirect/POST encoding | `test_create.py` |
| Response create: status/assertions agreement, destination, signing, encryption, order | `test_create.py` |
| Logout create: destination, signature, in-response-to | `test_create.py` |
| The result of verify can be given to create and verifies again | `test_create.py`, `test_round_trip_of_verified_attributes` |
| Error response is signed with `response.signing=assertions` | `test_create.py`, `test_error_response_is_signed_with_the_assertions_setting` |

## Profiles

| Rule set | Test |
| --- | --- |
| `web_sso` baseline table | `docs/conformance-web-sso.md`; the test modules named in its tables |
| `saml2int` rule table and RPC boundary proof | `test_profile_saml2int.py`; `docs/conformance-saml2int.md` |
| `eidas` rule table and RPC boundary proof | `test_profile_eidas.py`; `docs/conformance-eidas.md` |
| A rule in the table has a test, and a test names a rule in the table | `test_profile_saml2int.CoverageTest`, `test_profile_eidas.CoverageTest` |
| `require.force_authn_since` comes from the JSON result of `authn_request.create` | `test_profile_saml2int.ResponseRulesTest.test_idp07_force_authn_since` |

## Limits (§11)

Each limit has a test at the limit and one over it; the default rows are in
`test_worst.py` and the rule tests of the sections above.

| Limit | Test |
| --- | --- |
| Request line, response line, time | `test_protocol.py`; `test_time_limit.py` |
| Message bytes, elements, attributes, attributes of one element | `test_worst.py` |
| Element depth, namespace declarations, URI/prefix length, `PrefixList` | `test_worst.py`; `test_signatures.py` |
| Signatures and encrypted elements, nested levels, encrypted in child | `test_worst.py`; `test_decrypt.py` |
| Encrypted keys, key operations | `test_decrypt.py`; `test_worst.py` |
| Transforms, signed ID length | `test_signatures.py`; `test_worst.py` |
| Metadata bytes, certificates, entity ID | `test_start.py`; `test_signatures.py` |
| Relay state, extension names, JSON depth | `test_create.py`; `test_metadata_describe.py`; `test_protocol.py` |

## Mutation and external checks

| Check | What it covers |
| --- | --- |
| `test_mutation.py` request mutation | Random JSON-RPC lines: the process answers each with a correct shape and keeps serving |
| `test_mutation.py` message mutation | Random changes to valid responses: refusal or only signed content, no crash |
| `test_advisories.py` | The hostile message of each published SAML advisory |
| Debian `xmlsec1` signing/encryption | Independence: a different build must verify and decrypt what the process makes, and the reverse |
| `test_worst.py` | Worst message of each shape, time and resident memory |

The mutation run is longer in the CI job `fuzz`. The CI job `test` runs the tests on the
amd64 artifact and on the arm64 artifact. Neither is a compiler-coverage
claim: both run the Fil-C executable.
