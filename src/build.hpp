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

#include "descriptor.hpp"
#include "handles.hpp"
#include "types.hpp"
#include "xml/writer.hpp"

// A new ID for a message or an assertion: "_" and 40 hexadecimal digits from the random
// generator of OpenSSL.
std::string new_id();

// The present time plus `offset_seconds` as SAML text in UTC: "2026-12-01T10:00:00Z".
std::string utc_text(int64_t offset_seconds);

// The declarations of the root of each message: `samlp` and `saml`.
extern const std::vector<xml::Namespace> MESSAGE_NAMESPACES;

// Signs the element of the document that has the ID `id`: an enveloped signature with
// exclusive canonicalization, one reference to the element, and the signing certificate of
// the local entity in ds:KeyInfo. The signature element is put after the saml:Issuer child.
void sign_element(xmlDoc *document, const std::string &id);

// Signs the root of the document: an enveloped signature with exclusive canonicalization,
// one reference with an empty URI (the whole document), and the signing certificate of the
// local entity in ds:KeyInfo. The signature is the first child of the root.
// SPECIFICATION.md, section 13.1.6.
void sign_root(xmlDoc *document);

// The algorithm of each signature that the process makes. ECDSA always uses SHA-256. An RSA
// key uses SHA-256 with the padding of the setting signature.rsa_padding.
SignatureMethod signing_signature_method();

// The certificate of the signing key of the local entity: the first signing certificate of
// the descriptor that has a key.
Certificate signing_certificate();

// The size in bits of the signing key of the local entity.
int64_t signing_key_bits();

// The document as XML text in UTF-8.
std::string serialize(xmlDoc *document);

// Checks a message that the process made with the rules for an incoming message: the XML
// rules, and the signature rules for the signature of the root and of each child of the
// root, with the signing certificate of the local entity. With `root_signed`, the root must
// have a signature. Throws an internal error if the process would refuse its own message.
// A redirect message has no signature in its XML; its query signature is not examined.
void check_own_message(const std::string &xml, bool root_signed);

// Encrypts the element `element` for the certificate of a peer: the element is put in a new
// SAML element with the name `wrapper_name` (for example "EncryptedAssertion") and is
// replaced there by xenc:EncryptedData, with a new random key that is encrypted for the
// public key of the certificate with `key_transport`. `data_algorithm` is the algorithm that
// encrypts the element.
void encrypt_element(xmlNode *element, const char *wrapper_name, const Certificate &certificate,
                     DataEncryption data_algorithm, KeyTransportAlgorithm key_transport);

// The value of the form field of the HTTP-POST binding: the XML as base64 text.
std::string encode_post(const std::string &xml);

// The query string of the HTTP-Redirect binding: the deflated message as `field`
// ("SAMLRequest" or "SAMLResponse"), `relay_state` if it is not "", and, if `sign` is true,
// SigAlg and Signature with the signing key of the local entity.
std::string encode_redirect(const std::string &xml, const std::string &field,
                            const std::string &relay_state, bool sign);
