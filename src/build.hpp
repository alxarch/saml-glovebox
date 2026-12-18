// The building of an outgoing message: the XML tree, the signature, and the encoding for
// the binding. SPECIFICATION.md, section 8.
//
// The XML is made with the tree functions of libxml2 and never by joining text, so a value
// of the caller cannot become markup.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "algorithms.hpp"
#include "descriptor.hpp"
#include "handles.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "types.hpp"
#include "xml/writer.hpp"

// A new ID for a message or an assertion: "_" and 40 hexadecimal digits from the random
// generator of OpenSSL.
std::string new_id();

// The local signing key and the data that the signatures use. The caller gives every
// value: the building layer reads no process state.
struct SigningContext {
    const RoleDescriptor &local_entity;
    const std::vector<PrivateKey> &keys;
    const SigningPair &signing_pair;
    RsaPadding rsa_padding = RsaPadding::PKCS1;
    const Limits &limits;
    int64_t now = 0;
};

// `now` plus `offset_seconds` as SAML text in UTC: "2026-12-01T10:00:00Z".
std::string utc_text(int64_t now, int64_t offset_seconds);

// The declarations of the root of each message: `samlp` and `saml`.
extern const std::vector<xml::Namespace> MESSAGE_NAMESPACES;

// The shape of a signature element with no values: the signature algorithm, the URI of the
// one reference ("#id", or "" for the whole document), and the PrefixList of its exclusive
// canonicalization, if it has one.
struct SignatureTemplate {
    SignatureMethod method = SignatureMethod::RSA_SHA256;
    std::string uri;
    std::optional<std::string> inclusive_prefixes;
};

// A ds:Signature element of `document` with no values: exclusive canonicalization, the
// algorithm of `shape`, one reference with the enveloped transform and exclusive
// canonicalization, SHA-256, and a ds:KeyInfo with a place for the certificate. The element
// is not in the tree: the caller puts it in its place. Throws an internal error if xmlsec
// cannot make it.
xmlNode *signature_template(xmlDoc *document, const SignatureTemplate &shape);

// Puts the values in `signature`, an element of signature_template that is in its place in
// the document, with `key` and its certificate. Throws an internal error if xmlsec cannot
// sign.
void sign_template(xmlNode *signature, const PrivateKey &key, const Certificate &certificate);

// Signs the element of the document that has the ID `id`: an enveloped signature with
// exclusive canonicalization, one reference to the element, and the signing certificate of
// the local entity in ds:KeyInfo. The signature element is put after the saml:Issuer child.
void sign_element(xmlDoc *document, const std::string &id, const SigningContext &context);

// Signs the root of the document with `method` and `key`: an enveloped
// signature with exclusive canonicalization, one reference with an empty URI (the whole
// document), the PrefixList `xs`, and `certificate` in ds:KeyInfo. The
// signature is the first child of the root. SPECIFICATION.md, sections 13.1.6 and 13.4.
void sign_root_with_key(xmlDoc *document, SignatureMethod method, const PrivateKey &key,
                        const Certificate &certificate);

// Signs the root of the document as sign_root_with_key does, with the signing key of the
// local entity and the algorithm of signing_signature_method.
void sign_root(xmlDoc *document, const SigningContext &context);

// Signs the root of a descriptor document with the signing key of the context and the method
// of descriptor_signature_method: metadata.sign. `eidas`: conforms_to has eidas.
void sign_descriptor_root(xmlDoc *document, const SigningContext &context, bool eidas);

// The algorithm of each signature that the process makes. ECDSA always uses SHA-256. An RSA
// key uses SHA-256 with the padding of the setting signature.rsa_padding.
SignatureMethod signing_signature_method(const SigningContext &context);

// The signature method of a descriptor that the process signs: the table of SPECIFICATION.md,
// section 13.4.3. ECDSA-SHA256 for an EC key; for an RSA key, RSA-PSS-SHA256 if the profiles
// of the descriptor have eidas, and RSA-SHA256 if not. sign-metadata, metadata.sign and
// descriptor.sign use it; the setting signature.rsa_padding is for messages only.
SignatureMethod descriptor_signature_method(const PrivateKey &key, bool eidas);

// The certificate of the signing key of the local entity: the first signing certificate of
// the descriptor that has a key.
const Certificate &signing_certificate(const SigningContext &context);

// The size in bits of the signing key of the local entity.
int64_t signing_key_bits(const SigningContext &context);

// The document as XML text in UTF-8.
std::string serialize(xmlDoc *document);

// The rule for the signature of the root of a message that the process made.
enum class RootSignature : std::uint8_t {
    ALLOW_ABSENT,
    REQUIRED,
};

// Checks a message that the process made with the rules for an incoming message: the XML
// rules, and the signature rules for the signature of the root and of each child of the
// root, with the signing certificate of the local entity. With REQUIRED, the root must have
// a signature. Throws an internal error if the process would refuse its own message. A
// redirect message has no signature in its XML; its query signature is not examined.
void check_own_message(const std::string &xml, RootSignature root_signature,
                       const SigningContext &context);

// One element to encrypt for a certificate of a peer.
struct EncryptElement {
    xmlNode *element;
    const char *wrapper_name;
    const Certificate &certificate;
    DataEncryption data_algorithm;
    KeyTransportAlgorithm key_transport;
};

// Encrypts the element for the certificate of a peer: the element is put in a new SAML
// element with the name `wrapper_name` (for example "EncryptedAssertion") and is replaced
// there by xenc:EncryptedData, with a new random key that is encrypted for the public key
// of the certificate with `key_transport`. `data_algorithm` is the algorithm that encrypts
// the element.
void encrypt_element(const EncryptElement &input);

// The value of the form field of the HTTP-POST binding: the XML as base64 text.
std::string encode_post(const std::string &xml);

// The signature of a query string.
enum class QuerySignature : std::uint8_t {
    NONE,
    SIGNED,
};

// What encode_redirect gets: the parts of the query string.
struct RedirectToEncode {
    // The XML of the message.
    std::string xml;
    // "SAMLRequest" or "SAMLResponse": the name of the parameter that has the message.
    std::string field;
    // "" for no relay state.
    std::string relay_state;
};

// The query string of the HTTP-Redirect binding: the deflated message, the relay state if
// there is one, and, with SIGNED, SigAlg and Signature with the signing key of the local
// entity.
std::string encode_redirect(const RedirectToEncode &message, QuerySignature signature,
                            const SigningContext &context);
