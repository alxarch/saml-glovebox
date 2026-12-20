# Profiles

`saml-glovebox` has three interoperability profiles:

| Profile | Purpose |
| --- | --- |
| `web_sso` | The base profile. SAML V2.0 Web Browser SSO and Single Logout with no extra rules |
| `saml2int` | The SAML2int 2.0 interoperability profile |
| `eidas` | The eIDAS cryptographic and attribute profile, for `sp` and `idp` |

`web_sso` is the default. The profiles add rules to the base profile. A deployment
chooses the profile of each peer. The caller never selects a profile in a request.

## Configuration

Two places name profiles:

1. **The local descriptor** has `conforms_to`. It is necessary. The value is one
   of `["web_sso"]`, `["saml2int"]`, `["eidas"]` or `["saml2int", "eidas"]`. The
   descriptor must obey every rule of each listed profile. `web_sso` is alone in
   its list. The list adds checks only: it changes no XML member and adds no
   default.
2. **The settings file** has `profile`. It gives the profile of each peer, by exact
   entity ID, and an optional default:

```json
{
  "mode": "sp",
  "profile": {
    "default": {"name": "saml2int"},
    "peers": {
      "https://idp.example.org/metadata": {"name": "web_sso"}
    }
  }
}
```

`profile` exists only in the settings file. It has no command line option. At
start, each profile named in the settings must be in the descriptor `conforms_to`
(`descriptor-CONFORM-01`). `web_sso` is in each list. A profile in `conforms_to`
that no setting uses is permitted.

`process.describe` reports the default profile, the peer map, the rule IDs of each
profile in use and the `conforms_to` list of the local descriptor. `metadata.describe`
reports the computed `conforms_to` list of the selected role of a peer metadata file.

Publication adds a peer metadata conformance claim to each signed role descriptor and to
each role object of the published entity JSON. The claim uses the peer metadata rules, not
the local descriptor rules. The XML claim is the element `sg:ConformsTo` in the role
`md:Extensions`, namespace `urn:saml-glovebox:metadata:1`, with `version="1"` and
one or two `sg:Profile` children in canonical order. A discovery service can filter on the
claim; a runtime still enforces its own profile rules.

The setting `restrictions` makes the permitted algorithms of a peer shorter, in addition to
its profile. It never permits what the profile refuses, and it is not a claim of conformance.
See `SPECIFICATION.md`, section 10.5.

## What the process enforces

Incoming rules refuse a message. Outgoing rules apply to messages that a `create`
method builds.

- **`web_sso`** implements the SAML V2.0 Web Browser SSO and Single Logout baseline.
  See `docs/assurance/conformance-web-sso.md` for the rule tables and the places
  where `saml-glovebox` is stricter than the base profile.
- **`saml2int`** adds rules. The rules include clock skew of 180 to 300 seconds, RSA
  keys of at least 2048 bits and EC keys of at least 256 bits, and `validUntil` in
  peer metadata. They also include algorithm permission and requirement lists,
  HTTP-Redirect for logout, response signature and encryption requirements, and
  `force_authn_since`. See `docs/assurance/conformance-saml2int.md` for the rule
  table and tests.
- **`eidas`** adds rules. The rules include a direct signature on success
  responses, RSA-PSS with RSA of at least 3072 bits, AES-GCM, and RSA-OAEP-SHA256
  or ECDH-ES key transport. They also include level-of-assurance checks in
  `require.authn_context`, the mandatory natural-person attribute set, distinct
  signing and encryption keys, an HTTPS entity ID, and a local EC key of P-384 or
  P-521. See `docs/assurance/conformance-eidas.md` for the rule table, the reduced
  profile and the limits.

`require` of `response.verify` accepts the strict-profile members:

- `force_authn_since`: the earliest accepted `AuthnInstant`. Take the value from
  `issue_instant` of the result of `authn_request.create`. The process checks it under
  each profile; outside a strict profile the error has no rule ID.
- `authn_context`: `class_refs` and the optional `comparison` (`exact` by default
  or `minimum`). Under `eidas`, the member is necessary and the class must be an
  eIDAS LoA URI. Under `saml2int`, `minimum` is refused.
- `required_attributes`: names that must appear in an assertion of a success
  response. Optional under `eidas` and accepted under the other profiles.

An absent optional member means no check.

## Caller duties

Some profile rules belong to the caller or the deployment:

- The IdP decides whether to create a new identifier (`AllowCreate`).
- The IdP performs authentication for `ForceAuthn` and `IsPassive`. The process
  checks the flags on requests and returns them, but does not run the
  authentication interaction.
- The caller matches the logout name ID to its own session and chooses the logout
  status code.
- A service provider must check the `AuthnRequest` destination and options that
  belong to its integration, such as a consent page.
- The service provider compares the scopes of attributes with the metadata of the identity
  provider, and applies each rule of its own for one peer. See "Policy for each peer" in
  `docs/integration-guide.md`.

The process cannot bind a login to a session and cannot enforce session rules.

## Descriptor rules

A descriptor that names `saml2int` or `eidas` must comply with that profile:

- `eidas` needs the `eidas` member: `NodeCountry` in the role and `SPType` for an
  SP. It is refused without the profile in `conforms_to`.
- A local eIDAS EC key must be P-384 or P-521. P-256 is inbound only.
- An RSA signing key can name `saml2int` or `eidas`, not both: `saml2int` requires
  RSA-SHA256 and `eidas` requires RSA-PSS. An EC signing key can name both.
- `saml2int` requires a literal `Scope` value for a local IdP. A regular expression
  scope is refused.

The descriptor validator applies the rules that need no certificate. The process
and `saml-glovebox sp|idp sign-metadata` apply all of them. The error includes the
rule ID.

## Reduced eIDAS profile

The `sp` mode is for an eIDAS Connector or service provider. The `idp` mode has the eIDAS
rules too, so that it can take the place of an eIDAS identity provider in the tests of a
service provider. It is not a complete eIDAS Proxy-Service. It makes only responses that
obey the rules, so a test of a wrong response needs a different tool.

This version has two reductions:

- **KA-Nonce / ECDH-ES**: the process refuses a `KA-Nonce` instead of deriving a
  key that the sender did not derive. A peer that sends ECDH-ES with a nonce is
  refused. RSA-OAEP with RSA 3072, and ECDH-ES with no nonce, are supported.
- **P-256 is inbound only**: a peer certificate on P-256 is accepted for incoming
  signatures and messages. A local eIDAS EC key must be P-384 or P-521.

## Conformance proofs

Each profile has a proof suite with tests marked by rule ID. The tests compare
their IDs with the rule table that `process.describe` reports. A rule with no test
fails the suite, and a test of a rule that the process does not list fails too.

- `docs/assurance/conformance-web-sso.md`
- `docs/assurance/conformance-saml2int.md`
- `docs/assurance/conformance-eidas.md`

`docs/assurance/traceability.md` maps the specification rules and limits to the
tests that exercise them.
