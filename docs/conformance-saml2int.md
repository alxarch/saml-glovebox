# Conformance proof: saml2int

The proof suite is `test/test_profile_saml2int.py` and the C++ tests of `src/testing/`.
Each Python test names the rule IDs that it proves in the `@rule(...)` marker; a C++ test
that proves a rule names it in the second argument of `run_test`. A C++ test of any other
rule calls `run_test(name, body)`. `CoverageTest.test_every_rule_has_a_test` compares the
union of the Python markers and the rule IDs that
`saml-glovebox-unit-test --list-rules` reports with the rule table of the profile in
`process.info`; the list command does not run the tests. A rule with no test fails the
suite, and a test of a rule that the process does not list fails it too.

The tags are the D3 tags: `security` rules refuse an incoming message; `interop` rules
are enforced on outgoing messages only.

| Rule ID | Tag | Enforcement | Tests |
| --- | --- | --- | --- |
| `saml2int-SDP-G01` | security | `check_start` clock skew 180–300 s | `StartRulesTest.test_g01_clock_skew` |
| `saml2int-SDP-G02` | interop | `check_response_create` value ≤ 256 bytes | `CreateRulesTest.test_g02_attribute_value_length` |
| `saml2int-SDP-G03` | security | base XML parser (no DTD) | `ResponseRulesTest.test_g03_dtd_is_refused` |
| `saml2int-SDP-G04` | interop | `check_start` absolute entityID ≤ 256 bytes | `StartRulesTest.test_g04_entity_id` |
| `saml2int-SDP-MD02` | security | `metadata.trust` (source or signed) | `ResponseRulesTest.test_md02_source_trust_is_accepted`, `test_selection_peer_not_in_the_map` |
| `saml2int-SDP-MD03` | security | `check_start` and `check_peer_metadata` (`validUntil`) | `StartRulesTest.test_md03_start`, `ResponseRulesTest.test_md03_peer_metadata_needs_valid_until` |
| `saml2int-SDP-MD05` | security | `check_start` and `check_peer_metadata` (X.509 only) | `StartRulesTest.test_md05_start`, `ResponseRulesTest.test_md05_key_descriptor_needs_x509` |
| `saml2int-SDP-MD06` | security | key size, RSA ≥ 2048 | `StartRulesTest.test_md06_start`, `ResponseRulesTest.test_md06_peer_signing_key_size` |
| `saml2int-SDP-MD07` | security | key size, EC ≥ 256 | `StartRulesTest.test_md07_start` |
| `saml2int-SDP-MD08` | security | role key presence | `StartRulesTest.test_md08_start`, `ResponseRulesTest.test_md08_peer_idp_needs_signing_key` |
| `saml2int-SDP-IDP14` | interop | local IdP `shibmd:Scope` | `StartRulesTest.test_idp14_start` |
| `saml2int-SDP-ALG01` | security | start settings and incoming algorithm lists | `StartRulesTest.test_alg01_start`, `ResponseRulesTest.test_alg01_signature_method`, `RequestRulesTest.test_alg01_request_signature`, `ResponseRulesTest.test_selection_false_issuer_cannot_choose_a_profile` |
| `saml2int-SDP-SP02` | interop | `check_authn_request_create` HTTP-Redirect | `CreateRulesTest.test_sp02_redirect_binding` |
| `saml2int-SDP-SP04` | interop | `check_authn_request_create` NameIDPolicy | `CreateRulesTest.test_sp04_name_id_policy` |
| `saml2int-SDP-SP05` | interop | create writes the ACS URL and no index | `CreateRulesTest.test_sp05_acs_url_is_written_without_index` |
| `saml2int-SDP-SP06` | interop | base AuthnRequest ACS check | `RequestRulesTest.test_sp06_acs_url_must_be_in_metadata` |
| `saml2int-SDP-SP07` | interop | `check_authn_request_create` Comparison exact | `CreateRulesTest.test_sp07_comparison` |
| `saml2int-SDP-IDP04` | security | base request signature policy | `RequestRulesTest.test_idp04_signed_request_required` |
| `saml2int-SDP-IDP05` | interop | base request signature policy | `RequestRulesTest.test_idp05_unsigned_request_accepted` |
| `saml2int-SDP-IDP08` | interop | `response.verify` accepts only POST | `ResponseRulesTest.test_idp08_response_is_post_only` |
| `saml2int-SDP-IDP09` | security | root signature of a success response | `StartRulesTest.test_idp09_start`, `ResponseRulesTest.test_idp09_success_response_needs_root_signature`, `test_selection_peer_in_the_map` |
| `saml2int-SDP-IDP10` | security | one assertion, one AuthnStatement; create and verify | `ResponseRulesTest.test_idp10_one_assertion_and_statements`, `CreateRulesTest.test_idp10_create` |
| `saml2int-SDP-IDP11` | security | assertion encrypted; start and verify | `StartRulesTest.test_idp11_start`, `ResponseRulesTest.test_idp11_assertion_is_encrypted`, `CreateRulesTest.test_idp11_create` |
| `saml2int-SDP-IDP11b` | interop | no `EncryptedID`/`EncryptedAttribute` in create | `CreateRulesTest.test_idp11_create` |
| `saml2int-SDP-IDP12` | interop | transient NameID in create | `CreateRulesTest.test_idp12_transient_name_id` |
| `saml2int-SDP-IDP18` | interop | attribute NameFormat `uri` in create | `CreateRulesTest.test_idp18_attribute_name_format` |
| `saml2int-SDP-IDP07` | security | `require.force_authn_since` | `ResponseRulesTest.test_idp07_force_authn_since` |
| `saml2int-SDP-SP25` | interop | logout request uses HTTP-Redirect | `CreateRulesTest.test_sp25_logout_redirect` |
| `saml2int-SDP-IDP24` | interop | logout response uses HTTP-Redirect | `CreateRulesTest.test_idp24_logout_response_redirect` |
| `saml2int-SIA-3.3` | interop | one string value for `subject-id`/`pairwise-id` | `CreateRulesTest.test_sia_3_3_one_string_value` |
| `saml2int-SIA-3.3.1` | interop | `uniqueID@scope` syntax | `CreateRulesTest.test_sia_3_3_1_value_syntax` |
| `saml2int-SIA-3.5` | interop | scope declared in the local IdP metadata | `CreateRulesTest.test_sia_3_5_scope_is_declared` |
| `saml2int-REQ-AUTHN-CONTEXT` | security | optional `require.authn_context`, `exact` only | `ResponseRulesTest.test_require_authn_context` |

## Documented only

`SDP-MD09` to `MD12` (UIInfo, contacts, errorURL), `SDP-IDP13` (persistent identification),
`SDP-SP13`/`SP14` (the SP does not require a NameID), `SDP-IDP19`/`IDP20` (one text node and
one value), and `SIA-3.5.1` (the `subject-id:req` entity attribute) are operator or caller
duties. They have no process check and are not in the rule table.

## Local restriction

An `AuthnRequest` without a verified signature that contains an encrypted element is
refused before decryption (`signature`/`not_signed`). This is a local rule against
uncontrolled private-key work, not a rule of SAML2int 2.0. It is stricter than
`SDP-IDP04` for an unsigned request whose SP metadata does not set `AuthnRequestsSigned`.
`test_requests.AuthnRequestPostTest.test_unsigned_encrypted_subject_is_refused` and
`test_unsigned_encrypted_element_outside_subject_is_refused` prove the behaviour.
