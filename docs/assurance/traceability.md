# Requirement traceability

This file maps the rules of `SPECIFICATION.md` to the tests that exercise them. It is
the replacement for compiler coverage: coverage from a normal build does not speak for
the Fil-C artifact, and it does not answer "which rule has no test?"

A row names the test module and, where the name is not obvious, the test. For a C++ test,
the name is the name of the test case or of the case in it. A rule that has no named test
is a gap; when a rule is added, its row is added here. `tools/check-assurance.py` checks
that each named test is in the sources.

## Process, transport, and start

| Rule | Test |
| --- | --- |
| JSON-RPC request/response shape, one line, ID echo, batches refused | `test_protocol.py`, `RequestTest` |
| Request line limit, response line limit, too-long line discarded | `test_protocol.py`, `LimitTest` |
| Time limit of the caller, the process does not stop itself, an idle process has no timer | `test_time_limit.py`; `python/tests/test_saml_glovebox_transport.py`, `test_timeout_kills_the_process` |
| Closed stdout and stdin read error give status 1; a blocked stdout write waits for the caller to stop the process | `test_protocol.py`, `IoFaultTest`; `test_time_limit.py`, `test_blocked_stdout_waits_for_the_caller` |
| `process.max_requests` and the stop after the last response | `test_max_requests.py` |
| `--sandbox` (`full`, `syscalls`, `off`), fail closed: the two system call filters and the two Landlock file restrictions (of the start and of the requests), their rules for each kind of mode, the report in `process.describe` | `src/testing/sandbox_tests.cpp`; `test_sandbox.py` |
| The file restriction of the start comes from the command line alone, before the settings file is read: the rules of each mode, no default metadata directory | `src/testing/sandbox_tests.cpp`, `file restriction of the start from the options`; `src/testing/mode_tests.cpp`, `the options alone give the files of the start` |
| A path and `--sandbox` are only options: a settings file with one refuses the start | `src/testing/mode_tests.cpp`, `the options alone give the files of the start`; `test_start.py`, `SettingsTest.test_the_file_names_no_path_and_does_not_turn_the_sandbox_off`; `test_sandbox.py`, `test_the_settings_file_does_not_turn_the_restrictions_off` |
| A setting of the settings file by its path with a dot, such as `limits.elements`: refused, because the one form is the field in its group | `src/testing/mode_tests.cpp`, `a setting of the settings file by its path with a dot` |
| A kernel with no Landlock refuses the start with `--sandbox full`, and the message names `--sandbox syscalls` | `src/testing/sandbox_tests.cpp`, `a kernel with no Landlock refuses the file restrictions`; `test_sandbox.py`, `test_full_has_the_filters_and_the_file_restrictions` |
| A pinned certificate of `feed.sources`: the two forms of the fingerprint, the file beneath `--feed-certificates-dir`, the fingerprint of the file, no check of its dates, its end date in `process.describe` | `src/testing/mode_tests.cpp`, `the form of a SHA-256 fingerprint`, `the name of a file beneath a folder`; `test_publication_methods.py`, `FeedModeTest` |
| A certificate file of the descriptor is beneath the directory of the descriptor (`descriptor-CERT-01`) | `test_start.py`, `test_a_certificate_file_outside_the_directory_of_the_descriptor_is_refused` |
| With `--certificates-dir`, a certificate file of the descriptor is beneath that folder and not beneath the directory of the descriptor; a folder that cannot be opened refuses the start | `test_start.py`, `DescriptorFileTest.test_a_certificate_file_in_the_folder_of_certificates_dir`, `test_a_certificate_file_that_leaves_certificates_dir_is_refused`, `test_a_folder_of_certificates_dir_that_cannot_be_opened`; `test_metadata_sign.py`, `test_certificates_dir`; `src/testing/sandbox_tests.cpp`, `file restriction of the start from the options` |
| An exception that is not a `Refusal` stops with status 133 | `src/testing/rpc_tests.cpp`, `an unexpected exception stops with the unexpected status` |
| The events of the log, `certificates_ignored` and `certificate_without_key` | `test_protocol.py`, `LogTest`; `test_start.py`; `test_create.py` |
| `openrpc.json` and the process agree on the version, the limits and the words | `test_protocol.py`, `ContractTest`; `test_response.py`, `test_bounds_of_a_name_id`, `test_bounds_of_an_attribute`, `test_bounds_of_the_status_texts`; `test_requests.py`, `test_bounds_of_the_texts_of_a_request` |
| Descriptor, role, endpoints, settings file, `process.describe` | `test_start.py`, `StartTest`, `SettingsTest`, `RoleTest` |
| Role modes, subcommands, mode allowlists and mode-filtered discovery | `test_modes.py`; `test_publication_methods.py`; `test_metadata_self.py`; `src/testing/mode_tests.cpp` |
| `metadata.sha256` of a result is of the bytes of the file that the request read, and `settings_sha256` of `process.describe` and of the `start` line is of the settings file, absent without one | `test_metadata_describe.py`, `test_replaced_file_uses_the_age_of_the_new_file`; `test_start.py`, `test_file_with_all_the_settings`, `test_service_provider`; `test_publication_methods.py`, `test_mode_methods_and_describe`; `test_protocol.py`, `test_log_has_one_line_for_each_request` |
| The setting `restrictions` (section 10.5): its form, a contradiction refuses the start, no option, its report in `process.describe` | `test_restrictions.py`, `StartTest`, `DescribeTest`; `src/testing/restriction_tests.cpp`, `the lists that permit nothing with a profile` |
| The lists of `restrictions` for signatures, query signatures and encrypted elements; an entry of a peer replaces the default | `test_restrictions.py`, `SignatureTest`, `DecryptionTest`; `src/testing/restriction_tests.cpp`, `the restrictions of a peer` |
| The smallest key of a peer under each profile, the warning `certificate_key_too_small`, a trust certificate with a small key | `test_restrictions.py`, `SmallKeyTest` |
| The algorithms of the metadata signature (section 9.5) | `test_restrictions.py`, `MetadataSignatureTest` |
| Key and certificate pairing, key sizes, retired keys | `test_start.py`, `KeyPairingTest` |
| The rules of a key file in each command, the warning `key_permissions`, no bytes of a key in the output | `test_key_files.py`, `KeyFileTest` |
| The form of `--retired-key SHA256:FILE`: 64 hexadecimal digits, and the first colon ends the hash | `src/testing/mode_tests.cpp`, `the value of --retired-key`; `test_key_files.py`, `KeyOptionsTest.test_a_retired_key_with_a_malformed_value`, `test_the_hash_of_a_retired_key_has_upper_or_lower_case` |
| A key file has any name, and the process does not read the files beside it | `test_key_files.py`, `KeyOptionsTest.test_a_key_file_has_any_name`, `test_the_files_beside_a_key_file_are_not_read`; `src/testing/sandbox_tests.cpp`, `file restriction of the start from the options` |
| The file of a key option has a PEM private key: a certificate or a public key is refused | `test_key_files.py`, `KeyOptionsTest.test_a_file_that_is_not_a_private_key`; `test_start.py`, `KeyPairingTest.test_key_file_that_is_not_a_key` |
| A key file has one PEM block and white space only: a second key, a certificate, or text before or after the key is refused | `test_key_files.py`, `KeyFileTest.test_a_file_has_one_pem_private_key_and_white_space_only` |
| A start with no retired key keeps no retired key of an earlier start | `src/testing/key_tests.cpp`, "a start with no retired key keeps no retired key of an earlier start" |
| The `descriptor-PAIR-05` error names `--signing-key` | `test_metadata_sign.py`, `test_pair05` |
| The SHA-256 of the SubjectPublicKeyInfo of a retired key is the hash of its option, and the error gives the two hashes | `test_key_files.py`, `KeyOptionsTest.test_a_retired_key_with_a_different_hash` |
| A link to a key file resolves anywhere; a Kubernetes secret mount is read | `test_key_files.py`, `KeyOptionsTest.test_a_link_that_resolves_outside_its_folder`, `test_a_link_to_no_file`, `KeyFileTest.test_symbolic_links_of_a_kubernetes_secret` |
| The permissions of a key file give the warning `key_permissions` | `test_key_files.py`, `KeyFileTest.test_permissions_give_a_warning_in_each_command` |
| One active key at least is necessary | `test_start.py`, `StartTest.test_descriptor_and_key_are_necessary` |
| The process opens no configuration file and no certificate file of OpenSSL, also when `OPENSSL_CONF`, `SSL_CERT_FILE` or `SSL_CERT_DIR` names one | `test_key_files.py`, `OpensslFilesTest` |
| The same key two times refuses the start: in one option, and in the two options | `test_key_files.py`, `KeyOptionsTest.test_one_key_given_two_times` |
| The active keys pair with the certificates of the descriptor (`descriptor-PAIR-01` to `-04`) | `test_start.py`, `KeyPairingTest`; `test_decrypt.py`, `test_multiple_active_encryption_keys`; `test_key_files.py`, `SigningKeyTest` |
| `--active-key`, `--retired-key` and `--certificates-dir` are only options: a settings file with one refuses the start; `--active-keys` and `--retired-keys` are not known | `test_key_files.py`, `KeyOptionsTest.test_the_settings_file_names_no_key`, `test_the_directory_options_are_not_known` |
| The key of the first signing certificate with a key signs, for each order of the certificates | `test_key_files.py`, `SigningKeyTest` |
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
| An error that the parser can continue after is refused, also before a warning | `src/testing/signature_rule_tests.cpp`, `undeclared element prefix before a warning`; `src/testing/decrypt_tests.cpp`, `decrypted data that breaks a rule stays encrypted`; `src/testing/feed_tests.cpp` |
| `<` and `=` counts before the parser | `test_worst.py`, `test_elements_within_and_over_the_limit`, `test_attributes_within_and_over_the_limit`; `src/testing/worst_tests.cpp`, `parser elements`, `parser attributes` |
| Element and attribute counts, element depth, attributes of one element | `test_worst.py`; `test_response.py` |
| Namespace declarations, URI and prefix lengths, `PrefixList` | `test_worst.py`; `src/testing/signature_tests.cpp`, `signature namespace limit settings`, `signature inclusive prefix limit settings` |
| Duplicate ID values, `xml:id` refused | `src/testing/signature_tests.cpp`, `duplicate assertion ID`, `xml:id attribute`; `test_advisories.py`, `SignatureWrappingTest` |
| Comments and processing instructions not in the result | `test_response.py`, `test_requests.py` |
| Redirect: data after the end of the DEFLATE data is ignored, and the signature covers it; cut data is refused | `src/testing/redirect_tests.cpp`, `the DEFLATE data of a redirect`; `test_requests.py` |
| An element with text has no child element | `test_response.py`, `test_requests.py` |
| Duplicate singleton elements refused | `test_response.py`, `test_two_extensions_are_refused`; `test_requests.py`, `test_two_name_id_policies_are_refused` |

## Signatures

| Rule | Test |
| --- | --- |
| One `SignedInfo`, one `Reference`, the URI is `#ID` or empty for the root | `src/testing/signature_tests.cpp`, `signature examination before xmlsec`; `src/testing/signature_rule_tests.cpp`, `empty reference URI`; `test_advisories.py` |
| Only enveloped signature and exclusive canonicalization; no XSLT/XPath; `InclusiveNamespaces` belongs only to canonicalization | `test_advisories.py`, `TransformTest`; `src/testing/signature_rule_tests.cpp`, `InclusiveNamespaces belongs only to canonicalization` |
| A reference with no canonicalization transform is verified, and covers no value prefix | `src/testing/signature_rule_tests.cpp`, `a reference with no canonicalization transform` |
| Only the effective exclusive canonicalization `PrefixList` covers a value prefix; a child of the enveloped transform is refused | `test_response.py`, `ContentTest.test_prefix_list_on_the_enveloped_transform_is_refused`; `test_metadata_describe.py`, `SignedMetadataTypeTest.test_inclusive_namespaces_on_the_enveloped_transform_is_refused`; `src/testing/signature_rule_tests.cpp`, `InclusiveNamespaces belongs only to canonicalization` |
| Signature coverage: a whole-document root signature without ID, a redirect query signature, and signed depth through decryption | `src/testing/signature_rule_tests.cpp`, `whole document signature without an ID covers a prefix`; `test_requests.py`, `LogoutTest.test_signed_query_covers_decryption`; `test_decrypt.py`, `DecryptTest.test_signed_depth_through_an_encrypted_assertion` |
| Permitted signature and digest algorithms; HMAC/MD5 refused | `src/testing/signature_tests.cpp`, `HMAC signature method`, `MD5 digest method`; `src/testing/signature_rule_tests.cpp`, `signature algorithms and references`; `test_advisories.py`, `AlgorithmTest` |
| `KeyInfo` from the message is not used | `test_advisories.py`, `KeyTest`; `src/testing/signature_rule_tests.cpp`, `other signer` |
| The signed ID is an NCName and resolves to the signed element | `src/testing/signature_rule_tests.cpp`, `ID that is not an NCName`, `signature for another ID`; `test_advisories.py` |
| Signature wrapping: all positions, duplicate IDs, two signatures, comment in text | `test_advisories.py`, `SignatureWrappingTest` |
| An invalid signature on the root or a top assertion refuses | `test_response.py`; `src/testing/signature_tests.cpp`, `signed message verification` |
| An invalid signature on another element removes it | `src/testing/signature_rule_tests.cpp`, `signed element cases`, `many signed elements are removed`; `test_response.py` |

## Encryption

| Rule | Test |
| --- | --- |
| Encrypted element allow-list, `CipherReference`/XPointer refused | `test_decrypt.py`; `test_advisories.py`, `EncryptionTest`; `src/testing/decrypt_tests.cpp`, `refused shapes of an encrypted element` |
| References to an ID in the same encrypted element only | `test_decrypt.py`; `test_worst.py`; `src/testing/decrypt_tests.cpp`, `references of an encrypted element` |
| KeyInfo of EncryptedData restricted; KeyInfo of EncryptedKey not used | `test_decrypt.py`, `test_encrypted_key_key_info_is_not_used`; `src/testing/decrypt_tests.cpp`, `permitted shapes of an encrypted element` |
| The digest and the label of `rsa-oaep-mgf1p` | `test_decrypt.py`, `test_digest_of_rsa_oaep_mgf1p`; `src/testing/decrypt_tests.cpp`, `the parameters of the rsa-oaep-mgf1p key transport` |
| MGF allow-list | `test_decrypt.py`, `test_mgf_that_is_not_permitted`; `src/testing/decrypt_tests.cpp`, `the xmlenc11 RSA-OAEP key transport` |
| ECDH-ES: one ConcatKDF, the named curves, the originator and recipient key information, no nonce | `src/testing/decrypt_tests.cpp`, `the ECDH-ES key agreement`; `test_profile_eidas.py` |
| Encryption algorithms of each profile | `src/testing/decrypt_tests.cpp`, `the encryption algorithms of each profile` |
| Encrypted keys, key-operation limit, nested encrypted elements | `test_decrypt.py`; `test_worst.py`; `src/testing/decrypt_tests.cpp`, `the limits of the encrypted keys and the private key operations`, `the keys that the process tries` |
| Uniform answer for each decryption failure | `test_decrypt.py`, `test_each_cause_of_a_failed_decryption_has_one_answer`; `src/testing/decrypt_tests.cpp`, `decrypted data that breaks a rule stays encrypted` |
| Encrypted element with no `EncryptedData` is not read | `src/testing/signature_rule_tests.cpp`, `encrypted assertion without data` |
| Encrypted element has one `EncryptedData` and encrypted keys; a direct `ds:Signature` is not part of the shape | `test_decrypt.py`, `EncryptedShapeTest.test_signed_encrypted_wrapper_is_not_decrypted`, `EncryptedShapeTest.test_plain_assertion_beside_encrypted_data_is_never_read` |
| Unauthenticated encrypted data: an assertion with no verified signature of its own has the answer of data that is not XML | `test_decrypt.py`, `DecryptTest.test_assertion_with_a_bad_signature_in_encrypted_data`, `DecryptTest.test_unauthenticated_data_beside_a_signed_assertion_has_one_answer`; `test_worst.py`, `test_unauthenticated_data_counts_the_operations_of_each_key` |
| CBC data with no verified signature around it is not decrypted | `test_decrypt.py`, `DecryptTest.test_cbc_data_with_no_signature_around_it_is_not_decrypted`, `DecryptTest.test_algorithms`; `test_advisories.py`, `EncryptionTest.test_padding_of_aes_cbc_that_is_not_correct`; `src/testing/decrypt_tests.cpp`, `decryption with each permitted algorithm` |
| `decryption.signed_only`: a query signature and an enclosing signature cover decryption | `test_decrypt.py`, `DecryptTest.test_setting_only_in_signed`; `test_requests.py`, `LogoutTest.test_signed_query_covers_decryption` |
| Decrypted data re-checked before insertion; IDs not duplicated | `test_decrypt.py`; `test_advisories.py` |
| An unsigned `AuthnRequest` refuses an encrypted element before decryption | `test_requests.py`, `AuthnRequestPostTest.test_unsigned_encrypted_subject_is_refused`, `test_unsigned_encrypted_element_outside_subject_is_refused` |

## SAML checks

| Rule | Test |
| --- | --- |
| Root type, version, issuer, one issuer for all signatures | `test_response.py`; `test_requests.py`; `test_advisories.py`, `ConditionTest` |
| Destination and `InResponseTo` | `test_response.py`; `test_requests.py`; `test_advisories.py` |
| A non-success status is the error `status`, with the status only under a root signature | `test_response.py`; `test_create.py` |
| Replay key and expiry in each accepted assertion; the contract of the gate function | `test_replay.py`, `ReplayResultTest`; `test_response.py`, `ContentTest.test_result_has_the_replay_key_and_expiry` |
| The embedded DDL, its SHA-256, `saml-glovebox sql migrations`, `saml-glovebox sql schema-version`, and the SQL validation text | `test_replay.py`, `MigrationsTest` |
| The PostgreSQL guard of the SDK: the entries and the login in one transaction, a refusal that aborts it, the start check, the documented privileges, and the cleanup with its margin | `python/tests/test_saml_glovebox_client.py`, `test_the_postgres_guard_reserves_in_the_transaction_of_the_caller`, `test_a_refused_entry_aborts_the_transaction_of_the_caller`, `test_the_start_check_finds_a_missing_or_other_schema`, `test_the_documented_privileges_are_sufficient`, `test_the_purge_deletes_only_old_entries_of_the_namespace` |
| The DDL and function on a real PostgreSQL 16, 17 and 18: atomicity, `P0001`, `22023`/`54000`, exact expiry, namespace isolation, privileges, and concurrent separate processes | `test/postgres/test_replay_postgres.py`, `ReplayPostgresTest`; CI job `postgres` |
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
| Entity ID, age, `validUntil`, role, endpoints, certificates | `test_start.py`; `test_metadata_describe.py`; `src/testing/signature_metadata_tests.cpp`, `metadata file rules` |
| A `Location` or `ResponseLocation` that is not an http or https URL of 2048 characters at most makes the metadata invalid | `src/testing/feed_tests.cpp`, `the endpoint locations of peer metadata`; `test_create.py`; `test_metadata_describe.py` |
| Missing/stale/expired/invalid/signature/role/certificate/endpoint errors | `src/testing/signature_metadata_tests.cpp`, `signed metadata`, `metadata file rules`; `test_advisories.py` |
| One open file for type, age and bytes; a Kubernetes link inside the directory is used; a link outside, an unreadable file and a read error are `invalid` | `test_metadata_describe.py`, `MetadataFileTest`, `MetadataFilePermissionTest` |
| Signed metadata with `trust_certificate`, including a whole-document signature without ID | `src/testing/signature_metadata_tests.cpp`, `signed metadata is accepted`, `signed metadata without an ID is accepted`; `test_response.py`, `test_signed_metadata_is_trusted`, `test_signed_metadata_without_id_is_trusted` |
| Signed metadata `xsi:type`: only the effective `PrefixList` of the verified root signature covers a prefix, otherwise the value is text; `#default`; source trust unchanged; `InclusiveNamespaces` on the enveloped transform is refused | `test_metadata_describe.py`, `SignedMetadataTypeTest`; `test_metadata_self.py`, `MetadataSelfTest.test_metadata_self_is_described_with_the_types_its_signature_covers` |
| Explicit trust decision: no implicit mode, signed needs a certificate, source refuses one, `process.describe` and the start log report it | `test_start.py`, `MetadataTrustTest`; `test_protocol.py`, `LogTest` |
| `metadata.describe` facts and extension selection | `test_metadata_describe.py` |

## Publication (§13.5)

`test/test_publication_methods.py` covers the `peers`, `feed` and `publish` modes, their
settings, allowlists, discovery, `feed.verify`, `descriptor.sign`, the CAS bundles and refusals.
`python/tests/test_saml_glovebox_publication.py` covers the artifact module, the three host
scripts, incremental image state, local-filesystem imgproxy, release reuse and pruning.
`test/test_modes.py` covers the role modes, subcommands and allowlists.

| Rule | Test |
| --- | --- |
| 13.1.5 read of the descriptor XML: the codes `descriptor-XML-01` to `-16` | `src/testing/descriptor_xml_tests.cpp`, `descriptor XML cases`; `test_descriptor_xml.py` |
| 4.1 modes, subcommands, role checks and removed commands | `test_modes.py`, `test_publication_methods.py`, `test_metadata_sign.py`; per-mode settings, refusals and help: `test_publication_methods.py`, `test_start.py`, `SettingsTest.test_the_help_of_each_mode_names_only_its_settings`, `src/testing/mode_tests.cpp` |
| 4.1.1 locked folders, the time rule and one secret for each mode | `src/testing/mode_tests.cpp` (folder names, `..`, absolute names, symbolic links, a writable store, `mode_reads_clock`); `test_publication_methods.py`, `FeedModeTest`, `PublishModeTest` |
| 5 mode method allowlists and mode-filtered `rpc.discover` | `test_modes.py`; `test_publication_methods.py`, `test_mode_methods_and_describe`, `test_methods_of_other_modes_fail_before_parameter_decoding`; `test_metadata_self.py`; mode tags against the mode table: `src/testing/mode_tests.cpp`; SDK clients against the mode tags: `python/tests/test_saml_glovebox_models.py` |
| 9.8 `metadata.describe` in `peers` mode | `test_publication_methods.py`, `PeersModeTest` |
| 13.3 the settings column, `feed.sources` and the publisher policy settings | `src/testing/mode_tests.cpp`; `test_start.py`; `test_publication_methods.py` |
| 13.4.3 the signature method table of the three descriptor signers | `src/testing/mode_tests.cpp`; `test_metadata_self.py`; `test_publication_methods.py`, `PublishModeTest` |
| 13.5.1 `feed.verify` parameters, the source map, trust data refused, CAS bundle, logos and refusal | `test_publication_methods.py`, `FeedModeTest` |
| 13.5 each reason to skip a descriptor of a feed | `src/testing/feed_tests.cpp`, `the reasons to skip a descriptor of a feed`; `test_publication_methods.py`, `FeedModeTest` |
| 13.5.2 `descriptor.sign` parameters, the publisher policy members, effective `validUntil`, MDRPI, logos and sidecar | `test_publication_methods.py`, `PublishModeTest` |
| 5 per-mode `process.describe` shapes | `test_publication_methods.py`; `test_start.py`; `python/tests/test_saml_glovebox_client.py` |
| 13.5.2 conformance claim `sg:ConformsTo` and facts JSON `conforms_to` | `test_publication_methods.py`, `test_descriptor_sign_writes_bundle_and_result`; `test_start.py`, `StartTest.test_service_provider`; `test_metadata_describe.py`, `FieldsTest.test_service_provider` |
| 13.5.2 the facts JSON agrees with `entity.schema.json` | `test_publication_methods.py`, `test_the_facts_of_each_member_agree_with_the_schema` |
| 13.5.3 schemas, closed parameters, absolute paths, null policy objects and create-once reuse | `test_publication_methods.py`, `test_same_inputs_reuse_the_bundle`, `test_descriptor_sign_refusals_write_no_bundle`; `test_modes.py`; `python/tests/test_saml_glovebox_models.py` |
| Host artifact module, fetch, keyless verify, release writes, channel locks, indexes and pruning | `python/tests/test_saml_glovebox_publication.py` |
| Image normalization, command and local-filesystem imgproxy, incremental state and logos index | `python/tests/test_saml_glovebox_publication.py` |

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
| `web_sso` baseline table | `docs/assurance/conformance-web-sso.md`; the test modules named in its tables |
| `saml2int` rule table and RPC boundary proof | `test_profile_saml2int.py`; `docs/assurance/conformance-saml2int.md` |
| `eidas` rule table and RPC boundary proof | `test_profile_eidas.py`; `docs/assurance/conformance-eidas.md` |
| A rule in the table has a test, and a test names a rule in the table | `test_profile_saml2int.CoverageTest`, `test_profile_eidas.CoverageTest` |
| `require.force_authn_since` comes from the JSON result of `authn_request.create` | `test_profile_saml2int.ResponseRulesTest.test_idp07_force_authn_since` |
| `require.force_authn_since` is checked outside a strict profile, with no rule ID | `test_response.py`, `ForceAuthnSinceRequirementTest` |

## Limits (§11)

Each limit has a test at the limit and one over it; the default rows are in
`test_worst.py` and the rule tests of the sections above.

| Limit | Test |
| --- | --- |
| Request line, response line, time | `test_protocol.py`; `test_time_limit.py` |
| Message bytes, elements, attributes, attributes of one element | `test_worst.py` |
| Element depth, namespace declarations, URI/prefix length, `PrefixList` | `test_worst.py`; `src/testing/signature_tests.cpp` |
| Signatures and encrypted elements, nested levels, encrypted in child | `test_worst.py`; `test_decrypt.py` |
| Encrypted keys, key operations | `test_decrypt.py`; `test_worst.py` |
| Transforms, signed ID length | `src/testing/signature_rule_tests.cpp`, `signed element ID limits`; `test_worst.py` |
| Metadata bytes, certificates, entity ID | `test_start.py`; `src/testing/signature_metadata_tests.cpp`, `metadata file rules`; `src/testing/signature_tests.cpp`, `certificate count` |
| Relay state, extension names, JSON depth | `test_create.py`; `test_metadata_describe.py`; `test_protocol.py` |

## Mutation and external checks

| Check | What it covers |
| --- | --- |
| `test_mutation.py` request mutation | Random JSON-RPC lines: the process answers each with a correct shape and keeps serving |
| `test_mutation.py` message mutation | Random changes to valid responses: refusal or only signed content, no crash |
| `test_feed_load.py` | Large signed feeds, refused feeds and small feeds in one process: the same hashes each time, and memory that is free again. The job `gcverify` runs it with the runtime of Fil-C that checks the garbage collector |
| `test_advisories.py` | The hostile message of each published SAML advisory |
| Debian `xmlsec1` signing/encryption | Independence: a different build must verify and decrypt what the process makes, and the reverse |
| `test_worst.py` | Worst message of each shape, time and resident memory |

The mutation run is longer in the CI job `fuzz`. The CI job `test`, which a person starts,
and the job `build` of each release run the tests on the amd64 artifact and on the arm64
artifact. Neither is a compiler-coverage
claim: both run the Fil-C executable.
