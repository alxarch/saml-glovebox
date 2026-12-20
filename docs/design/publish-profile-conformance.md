# Publish profiles and channel conformance

Status: investigation. No implementation is part of this note.

## Question

Can the `publish` mode accept a `conforms_to` style requirement so that a channel
contains only descriptors that conform to one or more profiles? Can publication
transform a descriptor to make it conform? Do profiles contradict each other for
one descriptor?

## Current boundary

The process has two distinct profile scopes. They must not be confused.

### Local descriptor JSON (`conforms_to`)

A local descriptor has `conforms_to` with one of these lists:

- `["web_sso"]`
- `["saml2int"]`
- `["eidas"]`
- `["saml2int", "eidas"]`

The schema applies the static rules of each named profile
(`descriptor.schema.json`, definitions `saml2int_rules` and `eidas_rules`). The
process applies the same rules and the profile start rules in
`src/profiles/profile_rules.cpp`:

- `check_local_entity()` checks keys, certificates, role flags and eIDAS
  extensions.
- `check_start()` checks settings that depend on the profile, such as clock skew,
  RSA padding, `validUntil` requirement and response encryption settings.
- `saml-glovebox sp|idp sign-metadata` calls `check_local_entity()` for each named
  profile. It applies no settings rules.

### Peer metadata XML (runtime `settings.profile`)

A `sp`, `idp` or `metadata` process reads peer metadata as XML. For each peer, the
settings select one profile (`profiles::for_peer`). `src/metadata.cpp` calls
`profiles::check_peer_metadata()`. That function applies only the peer metadata
rules:

| Profile | Peer metadata rules |
| --- | --- |
| `web_sso` | None |
| `saml2int` | Root `validUntil` is present (`saml2int-SDP-MD03`); every `KeyDescriptor` has an `X509Certificate` (`saml2int-SDP-MD05`); RSA key ≥ 2048 bits (`MD06`); EC key ≥ 256 bits (`MD07`); IdP has a signing certificate and SP has an encryption certificate (`MD08`) |
| `eidas` | RSA key ≥ 3072 bits (`eidas-KEY-01`); EC key ≥ 256 bits on a named curve (`eidas-KEY-02`); IdP has a signing certificate and SP has an encryption certificate (`KEY-01`/`KEY-02` error path) |

The peer path does not apply the local entity rules: absolute entity ID length
(`saml2int-SDP-G04`), IdP scope (`saml2int-SDP-IDP14`), eIDAS `NodeCountry`,
`SPType`, HTTPS entity ID, key `use`, distinct signing and encryption keys, or
`algorithm_support`. Those checks need the JSON descriptor or local keys.

The publication methods read XML metadata, not JSON descriptors:

- `feed.verify` extracts `md:EntityDescriptor` documents from a feed.
- `descriptor.sign` reads one `md:EntityDescriptor` XML file, applies publication
  changes, signs the root with the publisher key and calls
  `check_metadata_document()`.
- `check_metadata_document()` applies the XML rules, root signature trust,
  `validUntil` syntax, entity ID equality and `read_role_descriptor()`. It does not
  call `profiles::check_peer_metadata()`.

## Discovery-time claim instead of a channel filter

A channel property is too narrow. The same published descriptor can serve many
MDQ queries, and clients can ask for an IdP that conforms to `saml2int`, an IdP
that conforms to `eidas`, or an SP that conforms to either. A channel-only filter
duplicates descriptors across channels and cannot answer a per-query filter.

The better model is a conformance claim in the descriptor representation:

- The JSON representation (for example `peers/saml/idp/ENTITY_ID.json` or the
  published `entities/<sha1>.json`) carries `conforms_to`.
- The signed XML representation carries the same claim in metadata extensions.
- A discovery service filters on the claim without asking saml-glovebox to parse
  XML again.
- The claim is advisory discovery data. A runtime still applies its own profile
  rules to incoming metadata and messages.

### JSON projection

The published JSON facts are a projection of the descriptor. Add `conforms_to` to
the role object (`idp` or `sp`) or to the entity file when the host store has one
role per file.

The process computes the value from the final signed descriptor with the peer
metadata rule set. Use the same closed lists as the descriptor:

- `["web_sso"]`: no optional profile rule passes.
- `["saml2int"]`: only the `saml2int` peer rules pass.
- `["eidas"]`: only the `eidas` peer rules pass.
- `["saml2int", "eidas"]`: both peer rule sets pass.

This value means peer metadata conformance, not local descriptor conformance. The
runtime and publisher must use the same definition. If the source XML can have
both roles, compute the value for each role. A single entity-level value is the
intersection of the roles.

Changing `entity.schema.json` and `entities/<sha1>.json` changes the entity file
shape. The change can be made in entity file version 2: this repository makes no
backwards-compatibility promise for the entity file shape.

### XML representation

SAML Metadata has no standard `conforms_to` attribute. Two extension choices fit
the signed XML. Their interoperability differs.

#### `mdattr:EntityAttributes`

`mdattr:EntityAttributes` is a standard metadata extension, but the OASIS
specification defines it for `md:EntityDescriptor` and `md:EntitiesDescriptor`,
not for a role descriptor. Metadata filters and aggregators commonly read it at
the entity level.

```xml
<md:Extensions>
  <mdattr:EntityAttributes
    xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:attribute">
    <saml:Attribute
      Name="urn:saml-glovebox:profile-conformance"
      NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
      <saml:AttributeValue>saml2int</saml:AttributeValue>
      <saml:AttributeValue>eidas</saml:AttributeValue>
    </saml:Attribute>
  </mdattr:EntityAttributes>
</md:Extensions>
```

Advantages:

- standard element, known to metadata aggregators and existing attribute filters;
- entity-level placement follows the specification;
- no new namespace or XML reader for standard tools that already parse entity
  attributes.

Drawbacks:

- the claim is entity-level, so a dual-role entity has one value for both roles;
  an IdP role that passes `saml2int` is filtered out if its SP role does not;
- the claim appears in `entity_attributes` of the published JSON facts and mixes
  with real entity attributes such as `supported-encryption-algorithms`;
- `descriptor.sign` must merge or replace one attribute in existing
  `mdattr:EntityAttributes` elements without changing the other attributes;
- role-level placement in a role `md:Extensions` is schema-valid but outside the
  intended placement, so standard filters may not look there.

#### Dedicated extension element

Put a custom element in `md:Extensions` of each role descriptor:

```xml
<md:Extensions>
  <sg:Profiles xmlns:sg="urn:saml-glovebox:metadata:1">
    <sg:Profile>saml2int</sg:Profile>
    <sg:Profile>eidas</sg:Profile>
  </sg:Profiles>
</md:Extensions>
```

Advantages:

- `md:Extensions` in a role descriptor exists for publisher-consumer extension
  content. A consumer that does not know the namespace ignores it;
- the claim is role-specific and matches the JSON `idp` and `sp` objects and the
  role-specific MDQ path;
- it does not change `entity_attributes` or collide with entity categories or
  eIDAS entity attributes;
- `descriptor.sign` can replace the one element without examining other
  extensions.

Drawbacks:

- generic SAML tools do not filter on it without custom code;
- the namespace and element shape need documentation and a reader in
  `metadata.describe` or a dedicated process method;
- a federation aggregator that rebuilds descriptors may drop unknown extensions,
  as it may drop any extension it does not preserve.

#### XML encoding recommendation

Use a **dedicated role-level extension element in `md:Extensions`** as the
canonical claim. Role-specific conformance is the correct unit for discovery: the
IdP and SP roles have different profile rules, and an entity can carry both roles.
The custom element is legal under the metadata schema, is covered by the root
signature and does not break compliant consumers. Update our own reader and
filters to understand it.

If interoperability with an existing metadata filter that only understands
`mdattr:EntityAttributes` is a hard requirement, add an entity-level
`EntityAttributes` attribute as a second, derived claim. Define it as the
intersection of the role claims. Do not put `EntityAttributes` in a role
descriptor. A second claim adds a consistency risk, so keep it derived from the
same computed values.

### Channel property

A channel property is still useful as a publication policy, but it is not the
source of truth:

- A channel can require `conforms_to` and omit descriptors that do not pass. The
  host then publishes only descriptors whose claim includes the profile.
- The descriptor claim then answers discovery queries for other profiles without a
  separate channel.

If a channel property is added, use the same closed lists and skip semantics as
the rest of selection. Still compute the claim for every descriptor.

## Control surface: request parameter or CLI flag

The conformance value itself is deterministic: it is a function of the final
descriptor bytes and the peer profile rules. A process option cannot change which
profile rules a descriptor passes. The only choices are whether to emit a claim
and, if multiple encodings exist, which encoding to emit.

### Per-request JSON-RPC parameter

A request member such as `conformance_claim` fits the existing `descriptor.sign`
design:

- `descriptor.sign` puts the per-release values in the request (`now`,
  `publication_id`, `creation_instant`); the publisher policy (`mdrpi.publisher`,
  `assets_base_url`, the maximum validity) is a setting of the process, and the
  key and the computed profiles give the signature method (SPECIFICATION.md,
  section 13.4.3).
- The request member can be in the canonical signing inputs, so two requests with
  different settings get different `sign_inputs_key` values and cannot collide in
  the CAS.
- One publish process can serve channels or federation exports with different
  claim needs. No separate process is needed for each claim mode. (A host already runs
  separate processes for each publisher policy.)
- A null or absent value must be explicit. The method has no implicit defaults for
  policy members, and a missing member must not silently select a different signed
  output.
- Add the member to `publish-methods.schema.json`, `openrpc.json` and the canonical
  signing inputs. This is an interface change.

The risk is that channels can sign the same descriptor with different claims. The
claim then depends on the channel, not on the descriptor. If a request member
selects only the encoding or `none`, and the computed profile list is always the
maximum, the risk is small. Do not let a request member supply a profile list as
a claim: that would let a caller assert conformance that the process did not
verify. A separate `require_conforms_to` member may state a channel requirement,
but the process computes the claim from the descriptor.

### Per-process CLI flag

A flag such as `--profile-claim=none|extension|entity-attributes` applies to every
request of one process.

Problems:

- The output bytes depend on process configuration, not only on the request. The
  content-addressed path `signatures/<descriptor_sha256>/<sign_inputs_key>` does
  not include process flags. A request with the same parameters can reuse a bundle
  written by a process with a different flag. The flag must enter
  `sign_inputs_key` or `rules_version`; then the mode contract and check/self-test
  commands must validate the flag.
- The host must run separate publish processes for each flag value. A deployment that
  publishes both a custom-extension export and an EntityAttributes export needs two
  process contexts.
- The `publish` mode has its own slice of the settings: the publisher key and
  certificate, the store and the publisher policy. A flag for output shape expands
  that slice and must enter the signing inputs.
- Process configuration is a poor fit for a per-descriptor compatibility choice.
  The same descriptor can need different output for two federation targets.

A CLI flag is reasonable only for a deployment-wide invariant, for example "this
publisher never emits non-standard XML extensions". Even then, include the flag in
the signing inputs and document the process context.

### Control recommendation

Compute the claim for every signed descriptor. Make the claim value independent of
the caller. Do not add a CLI flag for the claim value.

If the XML encoding must be selectable for compatibility, use an explicit
request member with values such as `none`, `extension` and
`entity-attributes`. Include the member in the signing inputs and in the sidecar
result. For the first version, always emit the role-level extension and avoid the
extra control surface. A channel `conforms_to` requirement can use the computed
claim without changing the signed XML.

## Can publication transform a descriptor to conform?

`descriptor.sign` currently changes these fields:

- sets or replaces `validUntil`;
- adds or replaces `mdrpi:PublicationInfo`;
- removes the old root publication of the feed, which `verified.json` gives;
- rewrites logo URLs to `assets_base_url`;
- replaces the root signature with the publisher signature.

Only `validUntil` overlaps a peer profile rule (`saml2int-SDP-MD03`). The other
peer rules concern facts that the publisher cannot invent:

| Rule | Can publication transform it? | Reason |
| --- | --- | --- |
| `saml2int-SDP-MD03` (`validUntil` present) | Yes, already done | `descriptor.sign` writes an effective `validUntil` |
| `saml2int-SDP-MD05` (every `KeyDescriptor` has `X509Certificate`) | No | A `KeyValue` cannot become a certificate without the entity key |
| `saml2int-SDP-MD06` / `MD07` (key size) | No | Certificate and key bytes are immutable |
| `saml2int-SDP-MD08` (IdP signing key, SP encryption key) | No | Adding a certificate needs key material; removing a role changes the entity |
| `eidas-KEY-01` / `KEY-02` (key size and named curve) | No | Same reason |
| eIDAS local metadata rules (`NodeCountry`, `SPType`, HTTPS entity ID, key `use`, distinct keys) | No, and not peer rules | The publisher cannot assert another entity's facts |

A transformation that adds `eidas:NodeCountry`, changes `authn_requests_signed`,
rewrites `algorithm_support` or splits a `signing_and_encryption` key would
change statements about the peer's capabilities. The signed output would no longer
describe the entity. Reject those transformations.

Conclusion: publication must filter nonconforming descriptors. It must not repair
them.

## Do profiles contradict each other?

Yes for a local JSON descriptor and for runtime settings. No for the peer metadata
rule set used by publication.

### Local descriptor schema contradictions (verified with `descriptor.schema.json`)

1. **RSA signing method.** `saml2int` allows only `rsa-sha256` and `ecdsa-sha256`.
   `eidas` allows only RSA-PSS methods and ECDSA methods. A descriptor that names
   both profiles cannot list an RSA signing method that both accept.
   - `saml2int` SP example relabelled with `conforms_to: ["eidas"]` fails with:
     `eidas is missing`, `rsa-oaep-mgf1p` is not `rsa-oaep-sha256`, and
     `rsa-sha256` is not an eIDAS signing method.
   - `eidas` SP example relabelled with `conforms_to: ["saml2int"]` fails with:
     `sha512` and `sha384` are not SHA-256, `rsa-pss-sha256` is not
     `rsa-sha256` or `ecdsa-sha256`, and `ecdsa-sha384` is not permitted.
   - The valid `saml2int-and-eidas` example uses an EC P-384 signing key and
     `signing_methods: [{"method": "ecdsa-sha256"}]`. The intersection is non-empty
     only for ECDSA-SHA256.
2. **Runtime settings conflict.** `check_start()` runs every profile named
   anywhere in `settings.profile`. If both `saml2int` and `eidas` are named:
   - with an RSA signing key, `saml2int-SDP-ALG01` requires
     `signature.rsa_padding=pkcs1` and `eidas-SIG-02` requires
     `signature.rsa_padding=pss`;
   - for an IdP, `saml2int-SDP-ALG01` requires
     `response.key_transport=rsa-oaep-mgf1p` and `eidas-KEY-03` requires
     `rsa-oaep-sha256` or `ecdh-es`. No single value satisfies both.
   Thus one process cannot serve a mix of `saml2int` and `eidas` peers when the
   settings name both profiles and the local entity is an IdP. EC signing keys
   remove the padding conflict but not the IdP key-transport conflict.

### Peer metadata rules do not contradict

`check_peer_metadata()` rules are compatible:

- `saml2int` adds `validUntil` and every-`X509Certificate` checks.
- `eidas` adds stronger key size and named-curve checks.
- Both require the role signing or encryption certificate.

The combination is stricter than either member, but it has models. Examples:

- **Conforms to `eidas` only:** an IdP with a valid `validUntil`, an RSA 3072
  signing certificate, and an extra `KeyDescriptor` with `KeyValue` and no
  `X509Certificate` fails `saml2int-SDP-MD05` but passes the eIDAS peer key rules.
- **Conforms to `saml2int` only:** an IdP with a valid `validUntil` and an RSA
  2048 signing certificate passes `saml2int` and fails `eidas-KEY-01` (RSA < 3072).
- **Conforms to both:** an IdP with a valid `validUntil` and an RSA 3072 signing
  certificate or a named-curve EC certificate passes both peer rule sets.

Therefore a channel list `["saml2int", "eidas"]` is meaningful for publication.
It means each descriptor passes both peer rule sets after signing.

## Concrete descriptor claim examples

JSON role object in `entities/<sha1>.json` (entity schema version 2):

```json
{
  "version": 2,
  "protocol": "saml",
  "entity_id": "https://idp.example.eu/idp",
  "idp": {
    "conforms_to": ["saml2int", "eidas"],
    "single_sign_on_services": ["..."],
    "keys": ["..."]
  }
}
```

XML role claim using EntityAttributes:

```xml
<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:Extensions>
    <mdattr:EntityAttributes
      xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:attribute">
      <saml:Attribute
        Name="urn:saml-glovebox:profile-conformance"
        NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">
        <saml:AttributeValue>saml2int</saml:AttributeValue>
        <saml:AttributeValue>eidas</saml:AttributeValue>
      </saml:Attribute>
    </mdattr:EntityAttributes>
  </md:Extensions>
  <!-- other role members -->
</md:IDPSSODescriptor>
```

`descriptor.sign` computes the maximum list that the final signed descriptor
passes:

- `["web_sso"]` when no optional peer rule set passes;
- `["saml2int"]` when only `saml2int` passes;
- `["eidas"]` when only `eidas` passes;
- `["saml2int", "eidas"]` when both pass.

The same list goes into the XML claim, the entity facts JSON and the
`result.json` sidecar. The request of `descriptor.sign` does not need a
`conforms_to` parameter for the claim. A channel policy may still pass a
requirement, or the host may read the computed claim and skip the descriptor.

The claim changes the signed bytes. The signing-input address includes the rules
version; bump it when the claim changes the output. An old claim in the input
descriptor is removed or replaced before signing, so a stale claim cannot survive
a re-sign.

## Recommendation

1. Encode conformance in the published descriptor itself:
   - add `conforms_to` to the JSON entity facts in entity schema version 2;
   - add a signed XML claim in each role's `md:Extensions`, using
     `mdattr:EntityAttributes` with a dedicated attribute URI or a dedicated
     extension element.
2. Compute the claim in `descriptor.sign` on the final signed descriptor with
   `profiles::check_peer_metadata()`. Return the same value in the result,
   sidecar facts and `result.json`. Always emit the role-level XML extension in
   the first version; do not add a process flag. If an encoding selector is
   needed later, use one explicit request member and include it in the signing
   inputs.
3. Keep the claim scoped to peer metadata rules. Document that it is advisory
   discovery data, not a substitute for the runtime profile check. A runtime with
   `settings.profile` still enforces the rules on the metadata it reads.
4. Do not transform descriptors to conform. Keep only the existing publication
   changes: `validUntil`, MDRPI, logos, the publisher signature and now the
   conformance claim.
5. If a channel policy is still useful, let the channel require a profile and skip
   descriptors whose computed claim lacks it. Do not make the channel property the
   only way to express conformance.
6. Keep local-profile combination conflicts out of publication. A JSON local
   descriptor still uses its own `conforms_to` and settings rules; publication
   claims use the peer metadata rule set.

## Open questions

- If an entity-level `mdattr:EntityAttributes` claim is added for standard filters,
  which attribute URI and value URNs should identify it?
- Should the JSON claim be in each role object (`idp`/`sp`) or once at the entity
  level? A file can hold both roles; a role-specific MDQ path suggests role-level
  claims.
- Should a channel with `conforms_to` fail the whole channel when a previously
  published entity loses conformance, or skip the descriptor and record a skip
  count?
- Should `check_peer_metadata()` gain the remaining local-style metadata checks
  (entity ID length for `saml2int-SDP-G04`, IdP scope for `IDP14`, eIDAS key `use`
  and distinct keys) for peers as well? If it does, the claim becomes stronger and
  the runtime and publisher stay aligned. This is a separate change.
- How does the discovery service filter before the runtime? The claim is a
  publisher statement; a consumer must trust the publisher signature or still run
  the runtime profile check.
