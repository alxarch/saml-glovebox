# Conformance proof: eidas

The proof suite is `test/test_profile_eidas.py` and the C++ tests of `src/testing/`. Each
Python test names the rule IDs that it proves in the `@rule(...)` marker; a C++ test
that proves a rule names it in the second argument of `run_test` (for example
`run_test("...", {"eidas-RESP-02"}, ...)`). A C++ test of any other rule calls
`run_test(name, body)`. `CoverageTest.test_every_rule_has_a_test` compares the union of
the Python markers and the rule IDs that `saml-glovebox-unit-test --list-rules` reports
with the rule table of the profile in `process.info`; the list command does not run the
tests.

The tags are the D3 tags: `security` rules refuse an incoming message; `interop` rules are
enforced on outgoing messages only. The current profile covers the cryptographic rules,
the level-of-assurance check, the response attribute typing, the typed
`authn_request.create` member and the metadata rules below. Building and signing the
local metadata is a separate offline command, not a profile rule; it is implemented in
`SPECIFICATION.md` section 13.4.

| Rule ID | Tag | Enforcement | Tests |
| --- | --- | --- | --- |
| `eidas-SIG-01` | security | response signed directly; start and incoming | `StartRulesTest.test_sig01_response_signing`, `ResponseRulesTest.test_sig01_success_response_needs_root_signature` |
| `eidas-SIG-02` | security | RSA-PSS and RSA ≥ 3072 at start | `StartRulesTest.test_sig02_rsa_pss_and_size` |
| `eidas-SIG-03` | security | an IdP descriptor has a signing key | `StartRulesTest.test_sig03_idp_needs_signing_key` |
| `eidas-ENC-01` | security | assertion encrypted; start and incoming | `StartRulesTest.test_enc01_response_encryption`, `ResponseRulesTest.test_enc01_assertion_is_encrypted` |
| `eidas-ENC-02` | security | AES-GCM content encryption at start | `StartRulesTest.test_enc02_aes_gcm` |
| `eidas-KEY-01` | security | RSA ≥ 3072, local and peer | `StartRulesTest.test_key01_rsa_size`, `ResponseRulesTest.test_key01_peer_rsa_size` |
| `eidas-KEY-02` | security | EC ≥ 256 on a named curve; SP encryption key | `StartRulesTest.test_key02_ec_size_and_encryption_certificate`, `ResponseRulesTest.test_key02_peer_ec_size` |
| `eidas-KEY-03` | security | key transport `rsa-oaep-sha256` or `ecdh-es` at start | `StartRulesTest.test_key03_key_transport` |
| `eidas-ALG-01` | security | incoming signature and digest lists | `ResponseRulesTest.test_alg01_signature_method` |
| `eidas-LOA-01` | security | the response `AuthnContextClassRef` is an eIDAS LoA URI | `ResponseRulesTest.test_loa01_response_class_is_an_eidas_loa` |
| `eidas-LOA-02` | security | the response meets `require.authn_context` | `ResponseRulesTest.test_loa02_requirement` |
| `eidas-LOA-03` | security | `require.authn_context` is necessary | `ResponseRulesTest.test_loa03_requirement_is_necessary` |
| `eidas-REQ-01` | security | the local SP has `AuthnRequestsSigned`, the local IdP `WantAuthnRequestsSigned` | `StartRulesTest.test_req01_signed_request` |
| `eidas-REQ-02` | security | `ForceAuthn` is true | `CreateRequestRulesTest.test_req02_force_authn` |
| `eidas-REQ-03` | security | `IsPassive` is false | `CreateRequestRulesTest.test_req03_is_passive` |
| `eidas-REQ-04` | interop | no `AssertionConsumerServiceURL` and no `ProtocolBinding` | `CreateRequestRulesTest.test_valid_request` |
| `eidas-REQ-05` | security | `RequestedAuthnContext` is present with a valid eIDAS LoA form | `CreateRequestRulesTest.test_req05_requested_authn_context` |
| `eidas-REQ-06` | interop | `NameIDPolicy` is present | `CreateRequestRulesTest.test_req06_name_id_policy` |
| `eidas-REQ-07` | security | the `eidas` member and `SPType` source | `CreateRequestRulesTest.test_req07_typed_member_and_sp_type` |
| `eidas-REQ-08` | interop | requested attributes are known and include the mandatory natural-person set | `CreateRequestRulesTest.test_req08_requested_attributes` |
| `eidas-REQ-09` | security | the caller cannot give eIDAS extension elements | `CreateRequestRulesTest.test_req09_caller_eidas_extension` |
| `eidas-ATTR-01` | interop | no mix of natural-person and legal-person attributes | `CreateRequestRulesTest.test_attr01_natural_and_legal` |
| `eidas-RESP-02` | security | a response assertion has a `NameID`; create and verify | `ResponseCreateRulesTest.test_valid_response`, `ResponseRulesTest.test_resp02_response_needs_name_id` |
| `eidas-RESP-03` | security | every `AuthnContextClassRef` is an eIDAS LoA URI | `ResponseCreateRulesTest.test_resp03_authn_context` |
| `eidas-ATTR-02` | interop | attributes use `NameFormat` uri, known names and non-empty values | `ResponseCreateRulesTest.test_attr02_attribute_shape` |
| `eidas-ATTR-03` | interop | the mandatory natural-person set, typed `DateOfBirth` and a valid `PersonIdentifier` | `ResponseCreateRulesTest.test_attr03_mandatory_attributes` |
| `eidas-2.4.2-required-attribute` | security | every `require.required_attributes` name is in an assertion | `ResponseRulesTest.test_required_attributes` |
| `eidas-MD-01` | security | `metadata.require_valid_until` is true | `StartRulesTest.test_md01_valid_until` |
| `eidas-MD-02` | security | every `KeyDescriptor` has a `use` | `StartRulesTest.test_md02_key_descriptor_use` |
| `eidas-MD-03` | security | the signing and encryption keys are different | `StartRulesTest.test_md03_different_keys` |
| `eidas-MD-04` | interop | the entityID is an HTTPS URL | `StartRulesTest.test_md04_https_entity_id` |
| `eidas-KEY-04` | security | a local EC key is P-384 or P-521; P-256 is inbound only | `StartRulesTest.test_key04_local_p256_is_refused`, `ResponseRulesTest.test_p256_peer_is_accepted_inbound` |
| `eidas-MD-05` | interop | the local metadata has `eidas:NodeCountry` | `StartRulesTest.test_md05_node_country` |
| `eidas-IDP-07` | security | every `AuthnInstant` is after `require.force_authn_since` | `ResponseRulesTest.test_idp07_force_authn_since` |

## Reduced profiles

This deployment is an eIDAS **Connector/SP only**. Two deliberate reductions apply:

- **KA-Nonce / ECDH-ES.** eIDAS Cryptographic Requirements v1.4.1 section 3.2.2.2 says the
  receiver MUST support the optional `KA-Nonce`. `saml-glovebox` refuses a `KA-Nonce` instead of
  deriving a key the sender did not derive. A peer that sends ECDH-ES with a nonce is
  therefore refused. The supported eIDAS key transport is **RSA-OAEP with RSA 3072**.
  The Swedish and Greek SAML nodes use RSA key transport; this reduction does not affect
  them.
- **P-256 is inbound only.** A peer certificate on P-256 is accepted for incoming
  signatures and messages. A **local** eIDAS EC key must be P-384 or P-521
  (`eidas-KEY-04`). New keys must not be P-256. This is a local policy prompted by the
  December 2026 NSA advisory, not a change to the eIDAS v1.4.1 curve list.

## Limits of this version

The `alg:` algorithm-support extension, UIInfo, organization and contact details are
members of the descriptor (`SPECIFICATION.md` section 13.1). `metadata.self` and the
offline command `saml-glovebox metadata sign` (section 13.4) write them in the signed metadata.
The descriptor rules refuse an algorithm that the eIDAS rules do not permit
(`eidas-ALG-01`). `eidas:SPType` and `eidas:NodeCountry` come from the `eidas` member;
`NodeCountry` is checked as ISO 3166-1 alpha-2.

- Attribute typing outside the mandatory natural-person set (for example
  `CurrentAddress`, transliteration values, legal-person typed values) is not enforced.
- `eidas:NodeCountry` is read from the role descriptor (eIDAS SAML Message Format 4.2) and
  is checked as ISO 3166-1 alpha-2. `eidas:SPType` is read from the entity descriptor or
  from the role descriptor: Format 4.1 names no level, and the Connector example of 6.1 has
  the entity level. Two different values are refused. The write of the descriptor puts
  SPType in the entity descriptor.
- ECDH-ES with `KA-Nonce` is not implemented; see the reduced profile above.
