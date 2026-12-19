# Conformance baseline: SAML V2.0 Web Browser SSO and Single Logout

Status of saml-glovebox against the two profiles it implements:

- **SSO profile:** SAML V2.0 Web Browser SSO, `saml-profiles-2.0-os` section 4.1
  (including 4.1.3.3, 4.1.3.5, 4.1.4.1–4.1.4.3, 4.1.4.5, 4.1.5, 4.1.6).
- **SLO profile:** SAML V2.0 Single Logout, `saml-profiles-2.0-os` section 4.4
  (4.4.3.1, 4.4.3.4, 4.4.3.5, 4.4.4.1, 4.4.4.2, 4.4.5).

This document records what the implementation in `src/` does, where the process enforces
each rule, and which test proves it.

Where a rule comes from SAML Core (for example `Destination` on a signed message, or the
`SPNameQualifier` rule) and the profile repeats it only through "assertions valid in other
respects", the table says so explicitly.

## How to read the tables

| Status | Meaning |
| --- | --- |
| **OK** | Enforced, and a named test exercises the rule. |
| **OK, strict** | Enforced more strictly than the base profile requires. |
| **RELAX** | Enforced by default, but a setting named in SPECIFICATION.md section 6.6 can turn the check off. |
| **GAP** | The base-profile rule is not enforced, or an API can emit a message that violates it. |
| **DELEGATED** | The rule is actor behaviour outside XML validation (session management, IdP policy, replay reservation). `saml-glovebox` returns the data the caller needs, but the process itself does not enforce the rule. |
| **N/A** | The rule concerns a binding, actor, or optional feature that this version does not implement. |

Setting names in this document are the names in the implementation and in
`settings.schema.json`:

- `checks.enforce_audience`
- `checks.enforce_destination_when_signed`
- `checks.enforce_authn_statement`

Common implementation entry points used in the tables:

- `src/methods.cpp` — the message methods, `process.describe` and `metadata.sign`.
- `src/methods_metadata.cpp` — `metadata.describe`.
- `src/publication_methods.cpp` — `feed.verify` and `descriptor.sign`.
- `src/verify.cpp` — message decoding, XML rules, signature walk, issuer binding.
- `src/signature.cpp` — signature examination and xmlsec verification.
- `src/decrypt.cpp` — encrypted-element examination and decryption.
- `src/redirect.cpp` — HTTP-Redirect query parsing and query-signature bytes.
- `src/checks.cpp` — SAML checks of section 6.6.
- `src/content.cpp` — verified XML to result structs.
- `src/content_metadata.cpp` — peer metadata to the result of `metadata.describe`.
- `src/create.cpp` — outgoing messages of section 8.
- `src/build.cpp` — XML construction, signing, serialisation, POST/Redirect encoding.
- `src/descriptor.cpp` — local descriptor and peer role metadata reading.
- `src/metadata.cpp` — metadata file lookup, age, `validUntil`, trust.

---

## 1. `process.describe`

`src/methods.cpp::process_info` is informational. It does not process a SAML message and
therefore has no SSO/SLO message-processing rule of its own. It reports the local
descriptor facts and the effective policy that the profile rules below depend on.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.6: `<md:SingleSignOnService>`, `<md:AssertionConsumerService>`, `<md:SingleLogoutService>` describe the endpoints used by the profile | The local descriptor is read at start; `process.describe` returns the local entity ID, role, endpoints, signing/decryption certificates and descriptor SHA-256 | `src/descriptor.cpp::read_role_descriptor`, `read_endpoints`; `src/methods.cpp::process_info` | `test_start.StartTest.test_service_provider`, `test_start.StartTest.test_identity_provider`, `test_start.StartTest.test_info_agrees_with_the_schema` | OK |
| 4.1.6: `WantAuthnRequestsSigned`, `AuthnRequestsSigned`, `WantAssertionsSigned` are metadata facts that drive signing policy | The local flags are read into the process state and turned into the effective signature policy; `process.describe` reports the effective `verification.signature_policy` (`"descriptor"` when no setting overrides it) but not the raw flag values | `src/descriptor.cpp::read_role_descriptor`; `src/methods.cpp::response_verify`, `Expectation::for_authn_request`; `src/methods.cpp::process_info` | `test_start.StartTest.test_service_provider`, `test_start.SettingsTest.test_option` | OK |
| 4.4.5: `<md:SingleLogoutService>` with `Location`/`ResponseLocation` | The SLO endpoint and its `ResponseLocation` are read and reported | `src/descriptor.cpp::read_endpoints`; `src/methods.cpp::process_info` | `test_start.StartTest.test_identity_provider` | OK |
| 6.6 named relaxations and other effective policy | `process.describe` reports `allow_unsolicited`, `enforce_audience`, `enforce_destination_when_signed`, `enforce_authn_statement`, `clock_skew_seconds`, `max_message_age_seconds`, response signing/encryption policy | `src/methods.cpp::process_info` | `test_start.StartTest.test_service_provider`, `test_start.SettingsTest.test_option` | OK |
| Profile message rules | Not applicable: no message is decoded or built | — | `test_response.PolicyAndRoleTest.test_parameters` (role/method set) | N/A |

**Note.** `process.describe` does not expose the raw `WantAssertionsSigned` /
`AuthnRequestsSigned` / `WantAuthnRequestsSigned` booleans. `metadata.describe` does for a
peer; for the local entity they are visible only through their effect on policy. This is
a reporting limitation, not a profile violation.

---

## 2. `metadata.describe`

`src/methods_metadata.cpp::metadata_describe` reads a peer metadata file and returns the profile
facts that other methods use. It applies the same metadata validity rules as verification
(XML rules, entity ID, age, `validUntil`, trust) and does not itself verify a SAML message.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.6: use peer metadata to discover SSO service, ACS endpoints, SLO service, `NameIDFormat`, `AttributeConsumingService` | Returns the peer entity ID, role, endpoints (ACS + SLO for `sp`; SSO + SLO for `idp`), `md:NameIDFormat`, and attribute-consuming services | `src/metadata.cpp::load_peer_document`; `src/descriptor.cpp::read_role_descriptor`, `read_endpoints`; `src/content_metadata.cpp::metadata_description` | `test_metadata_describe.FieldsTest.test_service_provider`, `test_metadata_describe.FieldsTest.test_identity_provider`, `test_metadata_describe.FieldsTest.test_valid_until` | OK |
| 4.1.6: `WantAuthnRequestsSigned`, `AuthnRequestsSigned`, `WantAssertionsSigned` | Returns the flag of the selected role descriptor (`want_authn_requests_signed` for `idp`; `authn_requests_signed` and `want_assertions_signed` for `sp`); absent flag is `false` | `src/descriptor.cpp::read_role_descriptor`; `src/content_metadata.cpp::metadata_description` | `test_metadata_describe.FieldsTest.test_service_provider`, `test_metadata_describe.FieldsTest.test_identity_provider`, `test_metadata_describe.FieldsTest.test_flags_that_the_document_does_not_have_are_false` | OK |
| 4.1.6: index and `isDefault` on `<md:AssertionConsumerService>` | Returned in endpoint order with `index`, `is_default`; only POST/Redirect bindings are used | `src/descriptor.cpp::read_endpoints`; `src/content_metadata.cpp::metadata_description` | `test_metadata_describe.FieldsTest.test_service_provider` | OK |
| 4.4.5: `<md:SingleLogoutService>` for logout messages | SLO endpoints are returned for both roles, including `response_location` when present | `src/descriptor.cpp::read_endpoints`; `src/content_metadata.cpp::metadata_description` | `test_metadata_describe.FieldsTest.test_service_provider`, `test_start.StartTest.test_identity_provider` | OK |
| 9.4/9.5 metadata validity (not a profile rule, but a prerequisite for 4.1.6/4.4.5) | Entity ID equality, age, `validUntil`, signature trust, no aggregate; a file without the requested role gives `no_role` | `src/metadata.cpp::load_peer_document`, `metadata_signature_coverage` | `test_metadata_describe.ErrorTest.*`, `test_metadata_describe.RoleTest.test_document_without_the_role`, `test_metadata_describe.LenientTest.test_file_that_the_other_methods_accept` | OK |
| Profile message processing | Not applicable: metadata facts only | — | `test_metadata_describe.FieldsTest.test_each_role_has_the_method` | N/A |

---

## 3. `authn_request.create`

`src/create.cpp::authn_request_create` builds the SP's `<AuthnRequest>`. The base profile
rules for the SP's request are 4.1.3.3 and 4.1.4.1; metadata use is 4.1.6.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.3.3: send the request to the IdP's single sign-on service, using the chosen binding | Destination is the peer's `<md:SingleSignOnService>` for the requested binding (default: Redirect if present, else POST); an unknown peer or missing endpoint is `metadata`/`no_endpoint` | `src/create.cpp::authn_request_create`, `peer_endpoint` | `test_create.AuthnRequestCreateTest.test_redirect_with_no_signature`, `test_create.AuthnRequestCreateTest.test_binding_and_endpoint`, `test_create.AuthnRequestCreateTest.test_identity_provider_that_is_not_known` | OK |
| 4.1.4.1: `<Issuer>` MUST be present, the SP's unique identifier, Format omitted or entity | The local entity ID is always written; Format is omitted | `src/create.cpp::authn_request_create`, `issuer_element` | `test_create.AuthnRequestCreateTest.test_redirect_with_no_signature`, `test_create.AuthnRequestCreateTest.test_signed_post` | OK |
| 4.1.4.1: request MAY be signed; sign when metadata requires it | Signs when the local descriptor has `AuthnRequestsSigned="true"` or the IdP metadata has `WantAuthnRequestsSigned="true"`; Redirect signature over the query string, POST signature in XML | `src/create.cpp::authn_request_create`; `src/create.cpp::encode_message`; `src/build.cpp::sign_element`, `encode_redirect` | `test_create.AuthnRequestCreateTest.test_signed_redirect`, `test_create.AuthnRequestCreateTest.test_signed_post`, `test_create.AuthnRequestCreateTest.test_identity_provider_that_wants_signed_requests` | OK |
| 4.1.4.1: `<Subject>` MUST NOT contain `<SubjectConfirmation>` | The create input has only `subject_name_id`; the builder writes `<Subject><NameID>…</NameID></Subject>` and has no way to add a confirmation | `src/create.cpp::authn_request_create`; `src/json/decode_create.cpp::decode_authn_request_create_params` | `test_create.AuthnRequestCreateTest.test_options`, `test_create.AuthnRequestCreateTest.test_a_value_of_the_caller_cannot_become_markup` | OK |
| 4.1.4.1: `<NameIDPolicy AllowCreate="true">` is how the SP permits the IdP to create an identifier | The caller may supply `name_id_policy` and `allow_create`; the value is written unchanged. The policy decision remains the IdP's | `src/create.cpp::name_id_policy_element`, `authn_request_create`; `src/json/decode_create.cpp::decode_authn_request_create_params` | `test_create.AuthnRequestCreateTest.test_options` | DELEGATED |
| 4.1.4.1 + 4.1.6: the SP may indicate binding and ACS; the IdP must verify the ACS belongs to the SP | The request always sets `ProtocolBinding` to HTTP-POST and `AssertionConsumerServiceURL` to the local default ACS (or the selected index); the URL is from the local descriptor, not caller text | `src/create.cpp::authn_request_create`, `local_consumer_service` | `test_create.AuthnRequestCreateTest.test_redirect_with_no_signature`, `test_create.AuthnRequestCreateTest.test_values_that_are_refused` | OK |
| 4.1.3.4: `ForceAuthn`, `IsPassive`, `RequestedAuthnContext` are passed to the IdP | Written when supplied; no local interpretation | `src/create.cpp::authn_request_create`, `requested_authn_context_element`; `src/json/decode_create.cpp` | `test_create.AuthnRequestCreateTest.test_options`, `test_create.AuthnRequestCreateTest.test_values_that_are_refused` | DELEGATED |
| 4.1.6 / 4.4.5 metadata use | The peer metadata file is required; destination comes only from it | `src/metadata.cpp::load_peer_metadata`; `src/create.cpp::peer_endpoint` | `test_create.AuthnRequestCreateTest.test_binding_and_endpoint`, `test_create.AuthnRequestCreateTest.test_identity_provider_that_is_not_known` | OK, strict |
| 4.1.4.1: Artifact binding | Not implemented; only POST/Redirect endpoints are read and emitted | `src/create.cpp::peer_endpoint`; `src/descriptor.cpp::read_endpoints` | `test_create.AuthnRequestCreateTest.test_binding_and_endpoint` | N/A |

**Notes.** The create method refuses a destination that the IdP metadata does not contain,
which is stricter than "metadata MAY be used". It also refuses a caller-selected ACS index
that the local descriptor does not have. The `AllowCreate` flag is a hint to the IdP; the
process cannot enforce the IdP's identifier policy.

---

## 4. `authn_request.decode`

`src/methods.cpp::authn_request_decode` decodes and validates a request received by an
IdP. It applies 4.1.4.1, the IdP-side processing obligations of 4.1.3.4, and the signature
rules of 4.1.6 / the binding.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.4.1: `<Issuer>` MUST be present, the SP's unique identifier, Format omitted or entity | The message must have an issuer (root, since an AuthnRequest has no assertion); empty or non-entity Format is refused | `src/verify.cpp::verify_message`, `issuer_of` | `test_requests.AuthnRequestPostTest.test_request_with_no_signature`, `test_requests.AuthnRequestPostTest.test_signed_request` | OK |
| 4.1.4.1: request MAY be signed; a signed request identifies its issuer | Signature is optional unless the local descriptor has `WantAuthnRequestsSigned` or the requester metadata has `AuthnRequestsSigned`; then root/query signature is required. Result has `signed_request` vs `unsigned_request` shape | `src/methods.cpp::Expectation::for_authn_request`; `src/verify.cpp::verify_message`, `verify_tree` | `test_requests.AuthnRequestPostTest.test_request_with_no_signature`, `test_requests.AuthnRequestPostTest.test_signed_request`, `test_requests.AuthnRequestPostTest.test_requester_that_signs_its_requests`, `test_requests.AuthnRequestPostTest.test_local_entity_that_wants_signed_requests` | OK |
| 4.1.4.1: whether signed or not, the IdP MUST verify `AssertionConsumerServiceURL` / `AssertionConsumerServiceIndex` belongs to the SP | The URL or index must select an HTTP-POST ACS in the requester metadata; both together, an unknown URL/index, a non-POST endpoint, or a non-POST `ProtocolBinding` is refused; default endpoint is returned when neither is present | `src/checks.cpp::check_authn_request` | `test_requests.AuthnRequestPostTest.test_assertion_consumer_service_of_the_request`, `test_requests.AuthnRequestPostTest.test_metadata_with_no_usable_endpoint` | OK |
| 4.1.4.1: `<Subject>` MUST NOT contain `<SubjectConfirmation>` | `authn_request.decode` refuses any `<SubjectConfirmation>` in the request subject (`malformed`, detail `subject_confirmation`) | `src/content.cpp::AuthnRequestDetails::from_element` | `test_requests.AuthnRequestPostTest.test_subject_confirmation_is_not_permitted` | OK |
| 4.1.4.1 + SAML core 2.4.1: the request subject names one principal by one identifier | A signed request's `NameID` is read from a `NameID` or from the decrypted content of an `EncryptedID`; more than one identifier is refused. A `BaseID` subject is refused, also in an unsigned request. A signed request with an encrypted identifier that no key decrypts is refused rather than returned without the constraint. An unsigned request still has no identity field | `src/content.cpp::subject_identifier`, `AuthnRequestDetails::from_element` | `test_requests.AuthnRequestPostTest.test_signed_encrypted_subject_has_the_identity`, `test_signed_subject_with_two_identifiers_is_refused`; `src/testing/content_tests.cpp` | OK, strict |
| 4.1.4.1: `AllowCreate` controls whether a new identifier may be created | Returned in `name_id_policy`; the actual identifier policy is not enforced | `src/content.cpp::AuthnRequestDetails::from_element` | `test_requests.AuthnRequestPostTest.test_request_with_no_signature` (round-trip only) | DELEGATED |
| 4.1.3.4: `ForceAuthn` obligates the IdP to freshly authenticate; `IsPassive` constrains interaction | Both booleans are validated and returned; saml-glovebox does not perform authentication | `src/content.cpp::AuthnRequestDetails::from_element`; `src/json/decode_create.cpp` | `test_requests.AuthnRequestPostTest.test_invalid_boolean_attributes_are_refused`, `test_requests.AuthnRequestPostTest.test_false_boolean_forms_are_accepted` | DELEGATED |
| SAML Core 3.4.1.1: `NameIDPolicy/@SPNameQualifier` is the requester or its affiliation | Must equal the request issuer; a different value is `condition`/`name_id_policy` | `src/checks.cpp::check_authn_request` | `test_requests.AuthnRequestPostTest.test_sp_name_qualifier_must_be_the_requester` | OK, strict |
| SAML Core 3.2.2 / 4.1.6: `Destination` on a signed message | If present it must be a local SSO endpoint; if absent and the message is signed, refused by default | `src/checks.cpp::check_destination`, `check_authn_request` | `test_requests.AuthnRequestPostTest.test_destination` | OK |
| 6.6 (not in 4.1): message age, issue time, missing/invalid booleans, duplicate singletons | Message older than `max_message_age_seconds` + skew is refused; future `IssueInstant` is refused; invalid `xs:boolean` is malformed; duplicate `NameIDPolicy` is malformed | `src/checks.cpp::check_identity`, `check_message_age`; `src/content.cpp` | `test_requests.AuthnRequestPostTest.test_old_request_is_refused`, `test_requests.AuthnRequestPostTest.test_issue_time_in_the_future`, `test_requests.AuthnRequestPostTest.test_two_name_id_policies_are_refused` | OK, strict |
| 4.1.4.1: request delivered by POST or Redirect | Both bindings are accepted; Redirect query signature is verified over the bytes as sent; wrong parameter is refused | `src/methods.cpp::verify_message`; `src/redirect.cpp::read_redirect_query`; `src/verify.cpp::verify_redirect_message` | `test_requests.AuthnRequestRedirectTest.test_signed_query`, `test_requests.AuthnRequestRedirectTest.test_changed_query`, `test_requests.AuthnRequestPostTest.test_message_of_a_different_type` | OK |
| 4.1.4.1: Artifact binding | Not implemented; `message` has only `post` and `redirect` shapes | `src/types.hpp`; `src/json/decode_shapes.cpp` | `test_requests.AuthnRequestPostTest.test_methods_are_for_an_identity_provider` | N/A |

**Notes.** `authn_request.decode` is stricter than the base profile in several places:
issuer format, entity-format check, `Destination` endpoint matching, message age,
`SPNameQualifier`, duplicate-element rejection, subject identifier handling, and refusal
of any unknown/invalid shape rather than ignoring it. A subject with a `BaseID` is refused
because the JSON has no shape for one. An encrypted element in an unsigned request is also
refused before decryption (section 12).

---

## 5. `response.create`

`src/create.cpp::response_create` builds the IdP's `<Response>` for HTTP-POST. Applicable
rules: 4.1.3.5 (delivery and POST signature requirement), 4.1.4.2 (response content),
4.1.5 (unsolicited response), 4.1.6 (ACS/metadata). Encryption is outside the profile but
is part of the message the SP receives.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.4.2: an error response MUST NOT include assertions; a success response MUST contain at least one assertion | Status `Success` requires at least one assertion; a non-success status forbids assertions; a different combination is `invalid_params` | `src/create.cpp::response_create`; `src/json/decode_response.cpp::decode_response_create_params` | `test_create.ResponseCreateTest.test_status_and_assertions_must_agree`, `test_create.ResponseCreateTest.test_error_response` | OK |
| 4.1.4.2: `<Issuer>` of the response and of each assertion is the IdP entity ID, Format omitted or entity | The local entity ID is written as issuer of the response and each assertion; Format omitted | `src/create.cpp::response_create`, `assertion_element`, `issuer_element` | `test_create.ResponseCreateTest.test_signed_and_encrypted_response` | OK |
| 4.1.4.2: the set of assertions MUST contain at least one `<AuthnStatement>` | `response.create` refuses a success response whose assertions have no `AuthnStatement` (`invalid_params`, detail `authn_statement`); one statement in the set is sufficient | `src/create.cpp::response_create`; `src/json/decode_response.cpp::decode_response_create_params` | `test_create.ResponseCreateTest.test_success_response_needs_an_authn_statement` | OK |
| 4.1.4.2: at least one assertion with an `<AuthnStatement>` must have a bearer `<SubjectConfirmation>` | Every generated assertion gets a `<Subject>` with the name ID and one bearer confirmation; the recipient defaults to the ACS destination | `src/create.cpp::subject_element`, `assertion_element` | `test_create.ResponseCreateTest.test_signed_and_encrypted_response`, `test_create.ResponseCreateTest.test_lifetimes_and_conditions` | OK, strict (all assertions) |
| 4.1.4.2: bearer `<SubjectConfirmationData>` has `Recipient` = SP ACS URL and `NotOnOrAfter`; no `NotBefore`; `InResponseTo` matches the request | `Recipient` defaults to the response destination (validated ACS); `NotOnOrAfter` from the confirmation lifetime; `NotBefore` never written; `InResponseTo` from the parameter (omitted when empty) | `src/create.cpp::subject_element`, `response_create` | `test_create.ResponseCreateTest.test_signed_and_encrypted_response`, `test_create.ResponseCreateTest.test_lifetimes_and_conditions`, `test_create.ResponseCreateTest.test_response_with_no_request` | OK |
| 4.1.4.2: assertions with a bearer confirmation MUST contain an `<AudienceRestriction>` including the SP entity ID | The default audience is `[[sp]]`. A caller that supplies `audiences` can replace it with a list that does not contain the SP; this is kept as a `web_sso` caller capability and is a profile-boundary rule for `saml2int`/`eidas` | `src/json/decode_response.cpp::decode_response_create_params`; `src/create.cpp::conditions_element` | `test_create.ResponseCreateTest.test_lifetimes_and_conditions` (valid case) | RELAX (profile boundary) |
| 4.1.4.2: if the IdP supports SLO, authentication statements must carry `SessionIndex` | A random `SessionIndex` is generated when the caller does not supply one | `src/create.cpp::authn_statement_element` | `test_create.ResponseCreateTest.test_signed_and_encrypted_response` | OK |
| 4.1.5: an unsolicited response MUST NOT contain `InResponseTo` (or a bearer-data `InResponseTo`) | When `in_response_to` is empty, both attributes are omitted; when present, both are written | `src/create.cpp::response_create`, `subject_element` | `test_create.ResponseCreateTest.test_response_with_no_request` | OK |
| 4.1.3.5 / 4.1.4.5: with HTTP-POST, the enclosed assertion(s) MUST be signed | `response.signing=both` signs each assertion and the response; `assertions` signs each assertion and signs a response with no assertion at the root. `response.signing=response` is refused at start, so the process never emits an unsigned enclosed assertion | `src/create.cpp::response_create`; `src/build.cpp::check_own_message`; `src/settings.cpp` | `test_create.ResponseCreateTest.test_what_is_signed`, `test_start.SettingsTest.test_response_only_signing_is_not_permitted` | OK |
| 4.1.3.5 + 4.1.4.1/4.1.6: deliver to an ACS controlled by the SP; honour a requested ACS/binding | The destination must be an HTTP-POST ACS in the SP metadata; the URL or index of the request is already resolved by `authn_request.decode` before this method | `src/create.cpp::response_create`, `peer_consumer_service`; `src/checks.cpp::check_authn_request` | `test_create.ResponseCreateTest.test_destination_must_be_in_the_metadata`, `test_create.ResponseCreateTest.test_signed_and_encrypted_response` | OK, strict |
| 4.1.4.2 / 4.1.4.3: response must be verifiable by the SP | Before returning, a POST message is serialised, parsed, and its signatures verified with the process's own section 6.4 rules; a message the process would refuse is not returned | `src/create.cpp::encode_message`; `src/build.cpp::check_own_message` | `test_create.ResponseCreateTest.test_a_message_that_breaks_a_rule_is_a_fault_of_the_parameters`, `test_create.ResponseCreateTest.test_round_trip_of_verified_attributes` | OK |
| 4.1.6: metadata of the SP (ACS, encryption certificate, `WantAssertionsSigned`) | Read from the SP metadata; encryption certificate selects encryption; `WantAssertionsSigned` forces assertion signatures | `src/metadata.cpp::load_peer_metadata`; `src/create.cpp::response_create` | `test_create.ResponseCreateTest.test_encryption_settings`, `test_create.ResponseCreateTest.test_what_is_signed` | OK |
| 4.1.4.1/4.1.4.2: Artifact binding, SOAP | Not implemented; only HTTP-POST | `src/create.cpp::response_create`; `src/create.cpp::encode_message` | `test_create.ResponseCreateTest.test_signed_and_encrypted_response` | N/A |

**Notes.** `response.create` is stricter than the base profile on destination and on
self-verification. It keeps one caller capability that can produce a nonconforming base
message: a supplied audience that omits the SP. That is a profile-boundary rule for
`saml2int`/`eidas`, not a base-profile rule, and the default audience is the SP.
`response.signing=response` is refused at start, and a success response needs an
`AuthnStatement`.

---

## 6. `response.verify`

`src/methods.cpp::response_verify` implements the SP's processing rules: 4.1.4.2
(validation of response content), 4.1.4.3 (processing rules), 4.1.4.5 (POST-specific),
4.1.5 (unsolicited), and 4.1.6. Message hardening from SPECIFICATION.md sections 6.2–6.8
is additional, not from the profile.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.1.4.3: verify signatures on the assertion(s) and the response | The signature policy comes from the descriptor and the optional stricter setting; invalid signature on root or top assertion refuses the message; invalid signature elsewhere removes the element | `src/methods.cpp::response_verify`; `src/verify.cpp::verify_tree`, `verify_signature`; `src/signature.cpp::verify_signature`, `examine_signature` | `test_response.PolicyAndRoleTest.test_setting_signature_policy`, `test_response.ContentTest.test_assertion_with_no_signature_is_not_returned`, `test_response.SignatureRulesTest.test_signer_that_the_metadata_does_not_have`, `test_advisories.SignatureWrappingTest.test_changed_assertion_with_its_digest_in_a_different_place` | OK |
| 4.1.4.5 / 4.1.3.5: with HTTP-POST, the enclosed assertion(s) MUST be signed | Default policy `either` accepts a signed response whose assertion has no signature; `verification.signature_policy=response` also accepts it. This is a named `web_sso` relaxation for status-only IdPs. `WantAssertionsSigned=true` selects `assertions` and does require it; `saml2int`/`eidas` can enforce the strict rule | `src/methods.cpp::response_verify`; `src/verify.cpp::verify_tree`; `SPECIFICATION.md` 6.4.4 | `test_response.PolicyAndRoleTest.test_setting_signature_policy`, `test_response.PolicyAndRoleTest.test_want_assertions_signed_of_the_descriptor` | RELAX (named) |
| 4.1.4.5: the SP MUST ensure bearer assertions are not replayed | No replay detection in the process. The result gives one `replay` entry for each accepted assertion: the SHA-256 key and the earliest expiry including the clock skew. `replay_contract` names the gate's fixed PostgreSQL function; SPECIFICATION.md section 6.6 makes the gate reserve the keys in the login transaction and fail closed | `src/content.cpp::response_content`, `src/replay.cpp::make_replay_entry`; no check in `src/checks.cpp`; DDL in `sql/replay/0001_replay.sql` | `test_replay.ReplayResultTest`, `test_replay.MigrationsTest`; `test/postgres/test_replay_postgres.py` against PostgreSQL 16-18; the gate's login transaction remains an integration gate | DELEGATED (contract) |
| 4.1.4.3: bearer `SubjectConfirmationData/@Recipient` must match the ACS URL that received the response | `require.recipient` is the receiving ACS; it must be a local ACS location, and the assertion `Recipient` must equal it exactly | `src/methods.cpp::response_verify`; `src/checks.cpp::check_subject_confirmation` | `test_response` recipient tests; the required parameter is covered in `test_response.PolicyAndRoleTest.test_parameters` | OK, strict |
| 4.1.4.3: bearer `NotOnOrAfter` must not have passed, subject to clock skew | `NotOnOrAfter` must be present and in the future; a missing value or an expired value fails | `src/checks.cpp::check_subject_confirmation` | `test_response.CheckTest.test_subject_confirmation`, `test_response.CheckTest.test_times_of_the_conditions_with_the_clock_skew` | OK |
| 4.1.4.3: bearer data MUST NOT contain `NotBefore` | Any `NotBefore` on the bearer confirmation data fails the check | `src/checks.cpp::check_subject_confirmation` | `test_response.CheckTest.test_subject_confirmation` | OK |
| 4.1.4.3: `InResponseTo` in bearer data equals the original `AuthnRequest` ID; unsolicited MUST NOT have it | Solicited mode requires equality; unsolicited mode requires absence; a mismatch or an unexpected value fails `subject_confirmation` | `src/checks.cpp::check_subject_confirmation`, `check_in_response_to` | `test_response.CheckTest.test_in_response_to_of_the_subject_confirmation`, `test_response.CheckTest.test_in_response_to`, `test_response.CheckTest.test_response_with_no_request` | OK |
| 4.1.4.3: verify that assertions relied upon are valid in other respects | Conditions times, audience, subject confirmation, assertion ID/version/issue time and issuer are checked | `src/checks.cpp::check_response`, `check_identity`, `check_conditions` | `test_response.CheckTest.test_audience`, `test_response.CheckTest.test_times_of_the_conditions_with_the_clock_skew`, `test_response.CheckTest.test_version_of_an_assertion` | OK |
| 4.1.4.3: an assertion that is not valid or whose confirmation cannot be met SHOULD be discarded | `saml-glovebox` refuses the entire message instead of discarding the assertion | `src/checks.cpp::check_response`; `src/verify.cpp::verify_tree` | `test_response.CheckTest.test_subject_confirmation`, `test_response.ContentTest.test_assertion_with_no_signature_is_not_returned` | OK, strict |
| 4.1.4.3: a `SessionNotOnOrAfter` in an `AuthnStatement` ends the security context at that time | A past `SessionNotOnOrAfter` refuses the response; the accepted value is returned for the caller's session logic | `src/checks.cpp::check_response` | `test_response.CheckTest.test_authn_statement` | OK, strict |
| 4.1.4.2: at least one assertion MUST contain an `AuthnStatement` | Default requires at least one `AuthnStatement` across the top assertions | `src/checks.cpp::check_response` | `test_response.CheckTest.test_authn_statement` | OK (RELAX) |
| 4.1.4.2: at least one assertion with an `AuthnStatement` has a bearer subject confirmation; saml-glovebox requires every top assertion to have one | Every top assertion must have a bearer confirmation that passes; an assertion without one is refused | `src/checks.cpp::check_response`, `check_subject_confirmation` | `test_response.CheckTest.test_subject_confirmation` | OK, strict |
| 4.1.4.2: assertion(s) with a bearer confirmation MUST contain an `AudienceRestriction` including the SP entity ID | Each `AudienceRestriction` must contain the local entity ID; at least one restriction is required by default | `src/checks.cpp::check_conditions` | `test_response.CheckTest.test_audience` | OK (RELAX) |
| 4.1.4.2: if SLO is supported, an `AuthnStatement` must carry `SessionIndex` | No check for the presence of `SessionIndex` in an incoming `AuthnStatement` | No check in `src/checks.cpp::check_response` | **None** | **GAP** |
| 4.1.4.2: an error response MUST NOT include assertions; a success response MUST contain at least one | A non-success status is the error `status` and gives no assertions; a success with no covered assertion is `signature`/`no_assertion` | `src/checks.cpp::check_response`, `status_code`; `src/content.cpp::response_content` | `test_response.ContentTest.test_status_that_is_not_success_is_an_error_and_not_a_result`, `test_response.ContentTest.test_success_with_no_assertion_is_refused`, `test_response.ContentTest.test_error_response_with_no_signature_is_refused` | OK |
| 4.1.4.2: response and assertion issuers are the IdP; Format entity | Issuer required (root or first assertion); Format omitted or entity; every top assertion issuer must equal the message issuer | `src/verify.cpp::verify_message`, `issuer_of` | `test_response.ContentTest.test_root_with_no_issuer_gives_no_issuer`, `test_response.IssuerRulesTest.test_assertion_with_a_different_issuer`, `test_response.PolicyAndRoleTest.test_required_issuer`, `src/testing/signature_tests.cpp` (`issuer rules`) | OK, strict |
| 4.1.5: an unsolicited response MUST NOT contain `InResponseTo`; the SP may accept it | Unsolicited mode requires `checks.allow_unsolicited=true`; then `InResponseTo` and bearer `InResponseTo` must be absent | `src/checks.cpp::check_response`, `check_in_response_to`; `src/methods.cpp::response_verify` | `test_response.CheckTest.test_response_with_no_request` | OK |
| 4.1.4.5: only HTTP-POST carries a response | `response.verify` has only the `post` binding; a redirect shape is `invalid_params` | `src/json/decode_shapes.cpp`; `src/methods.cpp::response_verify` | `test_response.PolicyAndRoleTest.test_parameters` | OK |
| 4.1.6: Destination must be a local endpoint; signed messages carry Destination (SAML Core) | If present, `Destination` must be a local ACS; if absent on a signed response, refused by default | `src/checks.cpp::check_response` | `test_response.CheckTest.test_destination`, `test_response.CheckTest.test_signed_response_needs_a_destination` | OK (RELAX) |
| 6.6 (not in 4.1): message age, assertion issue time, unknown condition, UTC-only times | Enforces maximum age, future issue time, unknown conditions, strict UTC dates | `src/checks.cpp::check_message_age`, `check_identity`, `check_conditions`; `src/times.cpp` | `test_response.CheckTest.test_message_age`, `test_response.CheckTest.test_condition_that_is_not_known`, `test_response.CheckTest.test_time_that_is_not_utc`, `test_response.CheckTest.test_time_with_a_day_that_the_month_does_not_have` | OK, strict |
| 6.7: encrypted assertions may be decrypted before the checks | `EncryptedAssertion`, `EncryptedID`, `EncryptedAttribute` are decrypted under the section 6.7 allow-list and limits; an undecryptable `EncryptedID` in a verified assertion refuses | `src/verify.cpp::verify_tree`; `src/decrypt.cpp::decrypt_element` | `test_decrypt.DecryptTest.test_encrypted_assertion`, `test_response.ContentTest.test_encrypted_assertion`, `test_response.ContentTest.test_encrypted_name_id` | OK |
| 6.4/6.5/6.8: signature wrapping, issuer binding, redirect signature | Additional hardening beyond the profile; see the sections 6.4–6.8 rules | `src/verify.cpp`, `src/signature.cpp`, `src/redirect.cpp` | `test_response.WrappingRulesTest.*`, `test_advisories.SignatureWrappingTest.*` | OK, strict |

**Notes.** `response.verify` is materially stricter than the base profile except for the
POST assertion-signature rule and replay. The `either` default is the most visible profile
gap: a valid signature on the response alone is enough, although 4.1.4.5 says the enclosed
assertions MUST be signed. `Recipient` is matched exactly against `require.recipient`, the
receiving ACS, and the caller must supply it.

---

## 7. `logout_request.create`

`src/create.cpp::logout_request_create` builds the `<LogoutRequest>` that a session
participant (SP) or an IdP session authority sends. Applicable rules: 4.4.3.1, 4.4.4.1,
4.4.5.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.4.4.1: `<Issuer>` MUST be present, the requester's unique identifier, Format omitted or entity | The local entity ID is always written; Format omitted | `src/create.cpp::logout_request_create`, `issuer_element` | `test_create.LogoutCreateTest.test_logout_request_of_the_identity_provider`, `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.3.1 / 4.4.4.1: the request MUST be signed when HTTP-POST or Redirect is used; the requester authenticates itself | Both logout create methods always sign; Redirect signs the query string, POST signs the XML | `src/create.cpp::logout_request_create`; `src/create.cpp::encode_message`; `src/build.cpp::sign_element`, `encode_redirect` | `test_create.LogoutCreateTest.test_logout_request_of_the_identity_provider`, `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.3.1 / 4.4.4.1: a session participant's request has at least one `<SessionIndex>`; a session authority may omit it | A local SP (session participant) must supply one; a local IdP (session authority) may omit it. The profile is selected per peer, default `web_sso` | `src/create.cpp::logout_request_create`; `src/profiles/profile_rules.cpp::logout_needs_session_index` | `test_create.LogoutCreateTest.test_service_provider_logout_request_needs_a_session_index`, `test_create.LogoutCreateTest.test_identity_provider_logout_request_may_omit_session_index` | OK (role-aware) |
| 4.4.4.1: the principal is identified by a `NameID` that strongly matches the assertion's identifier | The caller supplies the name ID; it is written unchanged. The match is the caller's session-store responsibility | `src/create.cpp::logout_request_create`, `name_id_element` | `test_create.LogoutCreateTest.test_logout_request_of_the_identity_provider` | DELEGATED |
| 4.4.5: use the peer's `<md:SingleLogoutService>` | Destination is the peer SLO endpoint for the requested binding; a missing endpoint or unknown peer is `metadata`/`no_endpoint` | `src/create.cpp::logout_request_create`, `peer_endpoint`; `src/metadata.cpp::load_peer_metadata` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider`, `test_create.LogoutCreateTest.test_values_that_are_refused` | OK |
| 4.4.4.1: no required `NotOnOrAfter`, but a short lifetime is good practice | A `NotOnOrAfter` of 300 seconds is always written | `src/create.cpp::logout_request_create` | `test_create.LogoutCreateTest.test_logout_request_of_the_identity_provider` | OK, strict |
| 4.4.5: encrypting the `NameID` MAY use the responder's encryption certificate | Not implemented in this version; the name ID is plain XML | `src/create.cpp::logout_request_create`; `src/content.cpp::LogoutRequestDetails::from_element` | No create-side test (decryption of an `EncryptedID` is tested) | N/A |

---

## 8. `logout_request.verify`

`src/methods.cpp::logout_request_verify` validates a peer's `<LogoutRequest>`. Applicable
rules: 4.4.3.1 (message receipt and signature), 4.4.4.1 (content), 4.4.5 (destination).

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.4.4.1: `<Issuer>` MUST be present, the requester's unique identifier, Format entity | Issuer is required and must equal the `issuer` parameter; Format must be omitted or entity | `src/verify.cpp::verify_message`, `issuer_of`; `src/checks.cpp::check_logout`, `required_issuer` | `test_requests.LogoutTest.test_logout_request_from_a_form`, `test_requests.LogoutTest.test_logout_request_needs_the_issuer` | OK |
| 4.4.3.1 / 4.4.4.1: the request MUST be signed for HTTP-POST or Redirect | Signature policy is always `RESPONSE`: a root or query signature is required; an unsigned POST or Redirect request is refused | `src/methods.cpp::Expectation::for_logout`; `src/verify.cpp::verify_tree` | `test_requests.LogoutTest.test_logout_message_needs_a_signature`, `test_requests.LogoutTest.test_logout_request_from_a_form`, `test_requests.LogoutTest.test_logout_request_from_a_url` | OK, strict |
| 4.4.4.1: a `NameID` identifies the principal; the caller matches it strongly to the session | A readable `NameID` (plain or decrypted `EncryptedID`) is required; the result returns the name ID for the caller's match | `src/content.cpp::LogoutRequestDetails::from_element`; `src/checks.cpp::check_logout` does not match sessions | `test_requests.LogoutTest.test_logout_request_from_a_form`, `test_requests.LogoutTest.test_logout_request_with_no_name_id` | DELEGATED |
| 4.4.3.1 / 4.4.4.1: a session participant's request has at least one `<SessionIndex>`; a session authority may omit it | A local IdP receiving from an SP refuses an empty list; a local SP receiving from an IdP accepts it. The profile is selected per peer, default `web_sso` | `src/content.cpp::LogoutRequestDetails::from_element`; `src/profiles/profile_rules.cpp::logout_needs_session_index` | `test_requests.AuthnRequestPostTest.test_logout_request_of_the_sp_needs_a_session_index`, `test_requests.LogoutTest.test_logout_request_from_the_idp_without_session_index` | OK (role-aware) |
| 4.4.4.1: no `NotOnOrAfter` is required; if present, it must be future | A past `NotOnOrAfter` fails `time`; a missing one is accepted | `src/checks.cpp::check_logout` | `test_requests.LogoutTest.test_logout_request_that_is_too_old`, `test_requests.LogoutTest.test_logout_request_that_is_not_a_date` | OK, strict |
| 4.4.5 + SAML Core: `Destination` must be the local SLO endpoint; signed messages carry it | If present it must be a local `SingleLogoutService` location or response location; a signed message without `Destination` is refused by default | `src/checks.cpp::check_destination`, `check_logout` | `test_requests.LogoutTest.test_destination` | OK (RELAX) |
| 4.4.3.1: a request and a response are distinct messages | A `LogoutRequest` is accepted only by `logout_request.verify`; a response goes to `logout_response.verify`; wrong parameter names are refused | `src/methods.cpp::verify_message`, `logout_request_verify` | `test_requests.LogoutTest.test_each_method_accepts_only_its_message`, `test_requests.LogoutTest.test_message_in_the_wrong_parameter` | OK |
| 6.6 (not in 4.4): message age, ID, version, issue time | Maximum message age, future issue time, version, ID length are enforced | `src/checks.cpp::check_identity`, `check_message_age` | `test_requests.LogoutTest.test_old_logout_messages_are_refused` | OK, strict |
| 4.4.3.1: RelayState | Returned decoded for the caller | `src/content.cpp::read_relay_state`; `src/redirect.cpp` | `test_requests.LogoutTest.test_logout_request_from_a_url` | OK |

**Notes.** A logout request is required to be signed even for a non-POST/Redirect
delivery that this version does not implement. That is stricter than the profile's
"signing or a binding-specific mechanism". The unconditional signature policy may reject a
future SOAP-authenticated logout, but that binding is out of scope.

---

## 9. `logout_response.create`

`src/create.cpp::logout_response_create` builds a `<LogoutResponse>`. Applicable rules:
4.4.3.4/4.4.3.5 (respond to the request), 4.4.4.2 (content and signature), 4.4.5
(destination).

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.4.3.4/4.4.3.5: the responder MUST issue a `LogoutResponse` with an appropriate status after processing | `status` is required by the schema/decoder with default success; the status element is always written | `src/create.cpp::logout_response_create`, `status_element`; `src/json/decode_create.cpp` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.4.2: `<Issuer>` MUST be present, the responder's unique identifier, Format entity | The local entity ID is always written; Format omitted | `src/create.cpp::logout_response_create`, `issuer_element` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.4.2: the responder MUST authenticate itself and protect integrity, by signing or a binding mechanism | Always signed; Redirect query signature or POST XML signature | `src/create.cpp::logout_response_create`; `src/create.cpp::encode_message`; `src/build.cpp::sign_element`, `encode_redirect` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.3.5 + SAML Core: the response answers the caller's request | `in_response_to` is a required parameter and is written; the result exposes the ID for the caller | `src/create.cpp::logout_response_create`; `src/json/decode_create.cpp` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider`, `test_create.LogoutCreateTest.test_values_that_are_refused` | OK, strict |
| 4.4.5: use the peer's SLO endpoint; a separate response location may exist | Destination is the peer's SLO `ResponseLocation` when present, else `Location` | `src/create.cpp::logout_response_create`, `peer_endpoint`; `src/descriptor.cpp::read_endpoints` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.3.4/4.4.3.5: binding may differ from the request if both support it | The binding is the caller's `binding` parameter, or Redirect when present in metadata | `src/create.cpp::peer_endpoint`, `logout_response_create` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK |
| 4.4.4.2: status code meaning | Any status code is written as given; "appropriate status" is the caller's decision | `src/create.cpp::status_element`; `src/json/decode_create.cpp` | `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | DELEGATED |

---

## 10. `logout_response.verify`

`src/methods.cpp::logout_response_verify` validates a peer's `<LogoutResponse>`.
Applicable rules: 4.4.3.4/4.4.3.5, 4.4.4.2, 4.4.5, plus the SAML Core response fields.

| Profile rule (section) | saml-glovebox behaviour (SPEC §) | Enforced at | Test(s) | Status |
| --- | --- | --- | --- | --- |
| 4.4.4.2: `<Issuer>` MUST be present, the responder's unique identifier, Format entity | Issuer is required and must equal the `issuer` parameter; Format must be omitted or entity | `src/verify.cpp::verify_message`, `issuer_of`; `src/checks.cpp::check_logout` | `test_requests.LogoutTest.test_logout_response` | OK |
| 4.4.3.4/4.4.3.5: the response MUST be signed for HTTP-POST or Redirect | Signature policy is always `RESPONSE`; POST or query signature required | `src/methods.cpp::Expectation::for_logout`; `src/verify.cpp::verify_tree` | `test_requests.LogoutTest.test_logout_message_needs_a_signature`, `test_requests.LogoutTest.test_logout_response` | OK, strict |
| 4.4.3.4/4.4.3.5 + SAML Core: the response answers the caller's request | `request_id` is required, and `InResponseTo` must equal it; a missing or different value is `condition`/`in_response_to` | `src/checks.cpp::check_logout`, `check_in_response_to` | `test_requests.LogoutTest.test_logout_response`, `test_create.LogoutCreateTest.test_logout_request_and_response_of_the_service_provider` | OK, strict |
| 4.4.3.4/4.4.3.5: the response MUST contain a status | `Status/StatusCode/@Value` is required; a missing status is malformed | `src/checks.cpp::status_code`, `check_logout`; `src/content.cpp::logout_response_content` | `test_requests.LogoutTest.test_logout_response` (success only) | OK |
| 4.4.5 + SAML Core: `Destination` must be a local SLO endpoint or response location | If present it must match a local SLO endpoint: a `LogoutRequest` uses `Location`, a `LogoutResponse` can use `Location` or `ResponseLocation`; a signed message without `Destination` is refused by default | `src/checks.cpp::check_destination`, `check_logout` | `test_requests.LogoutTest.test_destination`, `test_requests.LogoutTest.test_request_cannot_target_the_response_location` | OK |
| 4.4.3.4: a response and a request are distinct messages | A `LogoutResponse` is accepted only by `logout_response.verify`; wrong parameter names are refused | `src/methods.cpp::verify_message`, `logout_response_verify` | `test_requests.LogoutTest.test_each_method_accepts_only_its_message`, `test_requests.LogoutTest.test_message_in_the_wrong_parameter` | OK |
| 4.4.5: RelayState | Returned decoded for the caller | `src/content.cpp::read_relay_state`; `src/redirect.cpp` | `test_requests.LogoutTest.test_logout_request_from_a_url` (request side); same reader for a response | OK |
| 6.6 (not in 4.4): message age, ID, version, issue time | Maximum message age, future issue time, version and ID length are enforced | `src/checks.cpp::check_identity`, `check_message_age` | `test_requests.LogoutTest.test_old_logout_messages_are_refused` | OK, strict |
| 4.4.4.2: the responder authenticates itself | Only signature is accepted as authentication; no other binding mechanism in this version | `src/methods.cpp::Expectation::for_logout` | `test_requests.LogoutTest.test_logout_message_needs_a_signature` | OK, strict |

---

## 11. The three named relaxations

These are the implemented setting names. Each default is `true`; a request cannot change
them.

| Setting and default | What it disables | Profile rule that is then violated | Test that shows the relaxation |
| --- | --- | --- | --- |
| `checks.enforce_audience` = `true` | The requirement that an assertion has at least one `AudienceRestriction`; each existing restriction must still contain the local entity | 4.1.4.2: assertion(s) with a bearer confirmation MUST contain an `AudienceRestriction` including the SP | `test_response.CheckTest.test_audience` (`--checks-enforce-audience false` accepted) |
| `checks.enforce_destination_when_signed` = `true` | The requirement that a signed message carries `Destination`; an existing `Destination` must still be a local endpoint | SAML Core 3.2.2 (reached through 4.1.4.3 "valid in other respects"): a signed message carrying `Destination` must have it; the profile itself does not spell this out | `test_response.CheckTest.test_signed_response_needs_a_destination` (`--checks-enforce-destination-when-signed false` accepted) |
| `checks.enforce_authn_statement` = `true` | The requirement that a success response has at least one `AuthnStatement` | 4.1.4.2: the set of assertions MUST contain at least one `AuthnStatement` | `test_response.CheckTest.test_authn_statement` (`--checks-enforce-authn-statement false` accepted) |

**Observation.** These are deliberate, documented relaxations for deployments that need
them. They are base-profile deviations only when set to `false`; the defaults conform.
`checks.enforce_destination_when_signed` relaxes a SAML Core rule, not a rule written in
section 4.1 of the profile.

---

## 12. Where saml-glovebox is stricter than the base profile

These are not violations. This table records them so that a comparison does not mistake
them for missing rules.

| Area | Stricter behaviour | SPEC § | Test(s) |
| --- | --- | --- | --- |
| Issuer | Every message needs an issuer; every top assertion issuer must equal the message issuer; Format must be entity | 6.5 | `test_response.IssuerRulesTest.test_assertion_with_a_different_issuer`, `test_response.ContentTest.test_root_with_no_issuer_gives_no_issuer`, `test_response.PolicyAndRoleTest.test_required_issuer`, `src/testing/signature_tests.cpp` (`issuer rules`) |
| Destination | Must be a local endpoint of the correct kind; signed messages must carry it by default | 6.6 | `test_response.CheckTest.test_destination`, `test_requests.AuthnRequestPostTest.test_destination`, `test_requests.LogoutTest.test_destination` |
| Audience | Every restriction must contain the local entity; at least one restriction is required by default | 6.6 | `test_response.CheckTest.test_audience` |
| Subject confirmation | Every top assertion must have a valid bearer confirmation, not merely one assertion | 6.6 | `test_response.CheckTest.test_subject_confirmation` |
| Invalid assertion | Refuses the whole message instead of discarding the invalid assertion (`SHOULD` in 4.1.4.3) | 6.4.3, 6.6 | `test_response.SignatureRulesTest.*`, `test_response.ContentTest.test_assertion_with_no_signature_is_not_returned`, `test_advisories.SignatureWrappingTest.test_changed_assertion_with_its_digest_in_a_different_place` |
| Message age | Maximum age plus clock skew; not a profile rule | 6.6 | `test_response.CheckTest.test_message_age`, `test_requests.AuthnRequestPostTest.test_old_request_is_refused` |
| LogoutResponse `InResponseTo` | Required and checked; the profile only implies the correlation | 6.6 | `test_requests.LogoutTest.test_logout_response` |
| Logout signature | Always required, not only when a particular binding is used | 6.4.4 | `test_requests.LogoutTest.test_logout_message_needs_a_signature` |
| `SPNameQualifier` | Must equal the requester (SAML Core 3.4.1.1) | 6.6 | `test_requests.AuthnRequestPostTest.test_sp_name_qualifier_must_be_the_requester` |
| Unsigned AuthnRequest encryption | An unsigned AuthnRequest refuses an encrypted element before decryption; the profile permits unsigned requests and does not forbid encrypted content | 6.7 | `test_requests.AuthnRequestPostTest.test_unsigned_encrypted_subject_is_refused`, `test_requests.AuthnRequestPostTest.test_unsigned_encrypted_element_outside_subject_is_refused` |
| XML/signature/encryption hardening | Wrapping, duplicate ID, canonicalization, transform, algorithm, decryption-oracle and limit rules | 6.3, 6.4, 6.7, 11 | `test_response.SignatureRulesTest.*`, `test_response.WrappingRulesTest.*`, `test_decrypt.DecryptTest.*`, `test_advisories.py` |

---

## 13. Base-profile violations found

These are the places where saml-glovebox, as configured by default or through a documented
option, can accept or emit a message that does not satisfy the base profile.

1. **Incoming POST responses may have unsigned assertions (4.1.4.5, also 4.1.3.5).**
   `response.verify` defaults to `SignaturePolicy::EITHER`. A response whose root is signed
   and whose assertion is not is accepted, as a named `web_sso` relaxation for identity
   providers that sign only the response. The profile says the enclosed assertions MUST be
   signed when HTTP-POST is used. The process does not emit this shape:
   `response.signing=response` is refused at start.
   Evidence: `src/methods.cpp::response_verify`; `src/verify.cpp::verify_tree`;
   `src/create.cpp::response_create`; `src/settings.cpp`.
   Tests showing the accepted shape: `test_response.PolicyAndRoleTest.test_setting_signature_policy`,
   `test_create.ResponseCreateTest.test_what_is_signed`.

2. **Replay detection is not performed (4.1.4.5).**
   The profile makes the SP responsible for keeping used bearer assertions for their
   validity window. `saml-glovebox` explicitly has no database and no state; it reports one `replay`
   entry for each accepted assertion (a SHA-256 key and the earliest expiry including the
   clock skew) and a `replay_contract` for the gate's fixed PostgreSQL function.
   SPECIFICATION.md section 6.6 makes the reservation, the transaction and the fail-closed
   decision obligations of the gate. A gate that ignores them is nonconformant; the
   process alone does not satisfy the rule.
   Evidence: `src/checks.cpp` (no replay state); `src/content.cpp::response_content`;
   `src/replay.cpp::make_replay_entry`; `sql/replay/0001_replay.sql`;
   `test_replay.ReplayResultTest` and `test_replay.MigrationsTest`;
   `test/postgres/test_replay_postgres.py` against PostgreSQL 16, 17 and 18, including
   concurrent separate processes. The gate's own login transaction remains an integration
   gate.

3. **`response.verify` does not require `SessionIndex` although SLO is supported (4.1.4.2).**
   The profile says any `AuthnStatement` in an IdP that supports Single Logout must carry
   `SessionIndex`. `check_response` checks `SessionNotOnOrAfter` but not `SessionIndex`.
   The test builder always supplies one, so no test covers the missing case.
   Evidence: `src/checks.cpp::check_response`.

4. **The three named relaxations, when set to `false`, violate 4.1.4.2 / SAML Core.**
   `checks.enforce_audience=false` drops the mandatory audience restriction;
   `checks.enforce_authn_statement=false` drops the mandatory `AuthnStatement`;
   `checks.enforce_destination_when_signed=false` drops the Core `Destination`
   requirement for signed messages. These are documented options, not default behaviour.
   Evidence and tests: section 11 above.

### Profile-boundary rules kept permissive in `web_sso`

These are accepted intentionally in the base profile and are enforced when the peer's
profile is `saml2int` or `eidas`:

- **4.1.4.2 audience:** a caller that supplies `audiences` may omit the SP in the base
  profile. The strict profiles require the SP entity ID. The default audience is `[[sp]]`,
  so a caller that does not override it is conformant.

### Actor-behaviour rules that are not enforced by the process

These are not XML conformance defects in the sense above, but a deployment that relies on
saml-glovebox alone does not satisfy them. They are outside the process boundary by design.

- **4.1.4.1 `AllowCreate`**: the IdP's decision whether to create a new identifier is not
  made by saml-glovebox.
- **4.1.3.4 `ForceAuthn` / `IsPassive`**: the IdP's authentication behaviour is not
  performed by saml-glovebox; the flags are returned.
- **4.4.4.1 strong `NameID` match**: the caller must match the logout name ID to the
  session; saml-glovebox returns the fields.
- **4.4.4.2 "appropriate status"**: the caller chooses the logout status code.

---

## 14. Rules that have no test

A rule listed here is implemented or partially implemented, but no test in `test/`
or `src/testing/` exercises the rule (or exercises only the positive side). This is
the answer to "which rule has no test?" for the profile surface. A rule that is a **GAP**
above is listed again only if its absence of a test is independent of the gap.

| Method | Profile rule | Why there is no test |
| --- | --- | --- |
| `authn_request.decode` | 4.1.4.1: `<Issuer>` Format is omitted or the entity format | `src/testing/signature_tests.cpp` (`issuer rules`) covers `response.verify` only; no AuthnRequest variant. The code path is shared (`issuer_of`), so a unit-level test would close it. |
| `authn_request.decode` | 4.1.4.1: `AllowCreate` policy | Delegated to the IdP; no observable process behaviour. |
| `authn_request.decode` | 4.1.3.4: `ForceAuthn` forces fresh authentication; `IsPassive` constrains interaction | Delegated to the caller; only the boolean parsing is tested. |
| `response.create` | 4.1.4.2: bearer assertion has an `AudienceRestriction` containing the SP | A `web_sso` capability allows a caller-supplied list without the SP. `test_create.ResponseCreateTest.test_lifetimes_and_conditions` uses a list that contains the SP. |
| `response.verify` | 4.1.4.2: `SessionIndex` required when SLO is supported | Not enforced; the test builder always writes `_s1`. |
| `response.verify` | 4.1.4.5: replay detection | Delegated; the key vector, the expiry and the contract are tested, and the DDL/function are tested on PostgreSQL 16-18 including concurrent separate processes. The gate's login transaction and the refusal path through it remain gate integration tests. |
| `response.verify` | 4.1.4.3: `Address` attribute is optional and MAY be checked | Not checked by design (no client address in the process). The profile makes it optional; no test is needed for conformance. |
| `logout_request.verify` | 4.4.4.1: `<Issuer>` Format is entity | The shared issuer code is tested for `response.verify`; no logout-specific test. |
| `logout_response.verify` | 4.4.3.4/4.4.3.5: a `LogoutResponse` without a `Status` is refused | Enforced by `status_code`, but no test removes the status element; `test_requests.LogoutTest.test_logout_response` only uses success. |
| `logout_response.verify` | 4.4.4.2: `<Issuer>` Format is entity | Shared issuer code; no logout-response-specific format test. |
| `logout_request.create` / `logout_response.create` | 4.4.4.1/4.4.4.2: the issuer is the local entity with entity Format | The create round-trip verifies the issuer value, but there is no assertion on the absence of a `Format` attribute or on an explicit entity `Format`. Low risk; the builder omits it. |

---

## 15. Summary by method

| Method | Base-profile posture |
| --- | --- |
| `process.describe` | Informational; reports the endpoints, certificates, effective policy and the `replay` mode and contract that the profile rules depend on. No message rules. |
| `metadata.describe` | Returns the 4.1.6 / 4.4.5 metadata facts and applies the metadata validity rules. No message rules. |
| `authn_request.create` | Conformant for 4.1.3.3 / 4.1.4.1, stricter on destination; `AllowCreate` policy delegated. |
| `authn_request.decode` | Conformant and stricter; `AllowCreate` / `ForceAuthn` are delegated. |
| `response.create` | Conformant by default. A supplied audience that omits the SP is a `web_sso` capability and a profile-boundary rule for `saml2int`/`eidas`. `response.signing=response` is refused at start; a success response needs an `AuthnStatement`. |
| `response.verify` | Conformant and stricter, except the POST assertion-signature rule under the default `either` policy and no replay detection. Replay is a gate obligation: the process reports the keys and the contract. Named relaxations weaken audience/authn-statement/Destination. `Recipient` is the exact receiving ACS. |
| `logout_request.create` | Conformant and always signed; a local SP must supply a `SessionIndex`, a local IdP may omit it. |
| `logout_request.verify` | Conformant; a local IdP requires a `SessionIndex` from an SP, a local SP accepts an IdP session-authority request without one. NameID-to-session match is the caller's. |
| `logout_response.create` | Conformant; always signed; status choice is the caller's. |
| `logout_response.verify` | Conformant and stricter; requires `InResponseTo`; `test_requests.LogoutTest.test_request_cannot_target_the_response_location` covers `ResponseLocation`; no dedicated test for a missing status. |
