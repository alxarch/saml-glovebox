#include "build.hpp"

#include <array>
#include <cstdint>
#include <ctime>

#include <libxml/tree.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <xmlsec/crypto.h>
#include <xmlsec/templates.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/xmltree.h>
#include <zlib.h>

#include "algorithms.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

std::string new_id() {
    std::array<uint8_t, 20> bytes = {};
    if (RAND_bytes(bytes.data(), static_cast<int32_t>(bytes.size())) != 1) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::RANDOM,
            .message = "OpenSSL cannot make random bytes",
        };
    }
    static const char digits[] = "0123456789abcdef";
    std::string id = "_";
    for (uint8_t byte : bytes) {
        id += digits[byte / 16];
        id += digits[byte % 16];
    }
    return id;
}

std::string utc_text(int64_t now, int64_t offset_seconds) {
    return utc_seconds_text(now + offset_seconds);
}

const std::vector<xml::Namespace> MESSAGE_NAMESPACES = {{"samlp", xml::NS_SAMLP},
                                                        {"saml", xml::NS_SAML}};

// The signing key of the local entity: the key of signing_certificate.
static const PrivateKey &signing_key(const SigningContext &context) {
    return context.keys[context.signing_pair.key];
}

const Certificate &signing_certificate(const SigningContext &context) {
    return context.local_entity.certificates[context.signing_pair.certificate];
}

// True if the signing key is an elliptic curve key.
static bool signing_key_is_elliptic(const SigningContext &context) {
    return EVP_PKEY_get_base_id(signing_key(context).pkey.get()) == EVP_PKEY_EC;
}

SignatureMethod signing_signature_method(const SigningContext &context) {
    if (signing_key_is_elliptic(context)) {
        return SignatureMethod::ECDSA_SHA256;
    }
    if (context.rsa_padding == RsaPadding::PSS) {
        return SignatureMethod::RSA_PSS_SHA256;
    }
    return SignatureMethod::RSA_SHA256;
}

SignatureMethod descriptor_signature_method(const PrivateKey &key, bool eidas) {
    if (EVP_PKEY_get_base_id(key.pkey.get()) == EVP_PKEY_EC) {
        return SignatureMethod::ECDSA_SHA256;
    }
    if (eidas) {
        return SignatureMethod::RSA_PSS_SHA256;
    }
    return SignatureMethod::RSA_SHA256;
}

// The xmlsec transform of the signature algorithm of signing_signature_method.
static xmlSecTransformId signing_transform(SignatureMethod method) {
    // signing_signature_method gives only three of the algorithms. The compiler stops if
    // an algorithm has no `case` here.
    switch (method) {
    case SignatureMethod::RSA_SHA256:
        return xmlSecTransformRsaSha256Id;
    case SignatureMethod::RSA_PSS_SHA256:
        return xmlSecTransformRsaPssSha256Id;
    case SignatureMethod::ECDSA_SHA256:
        return xmlSecTransformEcdsaSha256Id;
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::RSA_PSS_SHA512:
    case SignatureMethod::ECDSA_SHA1:
    case SignatureMethod::ECDSA_SHA224:
    case SignatureMethod::ECDSA_SHA384:
    case SignatureMethod::ECDSA_SHA512:
        return xmlSecTransformIdUnknown;
    }
    return xmlSecTransformIdUnknown;
}

xmlNode *signature_template(xmlDoc *document, const SignatureTemplate &shape) {
    // The signature element with no values: exclusive canonicalization, the signature
    // algorithm, one reference with the two transforms, and a place for the certificate.
    xmlNode *signature =
        xmlSecTmplSignatureCreateNsPref(document, xmlSecTransformExclC14NId,
                                        signing_transform(shape.method), nullptr, BAD_CAST "ds");
    if (signature == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make a signature element",
        };
    }
    XmlNodeOwner owner(signature);
    xmlNode *reference = xmlSecTmplSignatureAddReference(
        signature, xmlSecTransformSha256Id, nullptr, BAD_CAST shape.uri.c_str(), nullptr);
    if (reference == nullptr ||
        xmlSecTmplReferenceAddTransform(reference, xmlSecTransformEnvelopedId) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make the reference of a signature",
        };
    }
    xmlNode *canonicalization =
        xmlSecTmplReferenceAddTransform(reference, xmlSecTransformExclC14NId);
    if (canonicalization == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make the reference of a signature",
        };
    }
    if (shape.inclusive_prefixes.has_value() &&
        xmlSecTmplTransformAddC14NInclNamespaces(
            canonicalization, BAD_CAST shape.inclusive_prefixes.value().c_str()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make the reference of a signature",
        };
    }
    xmlNode *key_info = xmlSecTmplSignatureEnsureKeyInfo(signature, nullptr);
    if (key_info == nullptr || xmlSecTmplKeyInfoAddX509Data(key_info) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make the key information of a signature",
        };
    }
    return owner.release();
}

void sign_template(xmlNode *signature, const PrivateKey &key, const Certificate &certificate) {
    const std::string &der = certificate.der;
    XmlSecKey loaded = xmlsec_key(key.pkey);
    if (loaded == nullptr ||
        xmlSecCryptoAppKeyCertLoadMemory(
            loaded.get(), reinterpret_cast<const xmlSecByte *>(der.data()),
            static_cast<xmlSecSize>(der.size()), xmlSecKeyDataFormatCertDer) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot use the signing key",
        };
    }

    DSigContext context(xmlSecDSigCtxCreate(nullptr));
    if (context == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot make a signature context",
        };
    }
    // The context owns the key after this line, and releases it.
    context->signKey = loaded.release();
    if (xmlSecDSigCtxSign(context.get(), signature) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "xmlsec cannot sign the message",
        };
    }
}

void sign_element(xmlDoc *document, const std::string &id, const SigningContext &context) {
    // The element with the ID. The ID is registered so that the reference "#id" finds it.
    xml::register_ids(document);
    xmlAttr *id_attribute = xmlGetID(document, BAD_CAST id.c_str());
    if (id_attribute == nullptr || id_attribute->parent == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "the element to sign is not in the message",
        };
    }
    xmlNode *element = id_attribute->parent;

    // The type of a typed attribute value has the prefix "xs" (create.cpp). Only a value
    // uses it, so exclusive canonicalization covers its declaration only if the PrefixList
    // has it.
    XmlNodeOwner signature_owner(
        signature_template(document, {
                                         .method = signing_signature_method(context),
                                         .uri = "#" + id,
                                         .inclusive_prefixes = "xs",
                                     }));
    xmlNode *signature = signature_owner.get();
    // SAML: the signature is after the issuer.
    std::optional<xml::Node> issuer = xml::Node(element).find_one_child(xml::SAML.Issuer);
    if (!issuer.has_value() || xmlAddNextSibling(issuer.value().raw, signature) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "the element to sign has no issuer",
        };
    }
    (void)signature_owner.release();

    sign_template(signature, signing_key(context), signing_certificate(context));
}

void sign_root_with_key(xmlDoc *document, SignatureMethod method, const PrivateKey &key,
                        const Certificate &certificate) {
    xmlNode *root = xmlDocGetRootElement(document);
    if (root == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "the document has no root element",
        };
    }
    // The type of a typed attribute value of the descriptor has the prefix "xs". Only a value
    // uses it, so exclusive canonicalization covers its declaration only if the PrefixList
    // has it.
    XmlNodeOwner signature_owner(signature_template(document, {
                                                                  .method = method,
                                                                  .uri = "",
                                                                  .inclusive_prefixes = "xs",
                                                              }));
    xmlNode *signature = signature_owner.get();
    // The signature is the first child of the root.
    xmlNode *first = xmlFirstElementChild(root);
    xmlNode *added = nullptr;
    if (first == nullptr) {
        added = xmlAddChild(root, signature);
    } else {
        added = xmlAddPrevSibling(first, signature);
    }
    if (added == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "the signature cannot be put in the document",
        };
    }
    (void)signature_owner.release();
    sign_template(signature, key, certificate);
}

void sign_root(xmlDoc *document, const SigningContext &context) {
    sign_root_with_key(document, signing_signature_method(context), signing_key(context),
                       signing_certificate(context));
}

void sign_descriptor_root(xmlDoc *document, const SigningContext &context, bool eidas) {
    const PrivateKey &key = signing_key(context);
    sign_root_with_key(document, descriptor_signature_method(key, eidas), key,
                       signing_certificate(context));
}

int64_t signing_key_bits(const SigningContext &context) {
    return signing_key(context).bits;
}

std::string serialize(xmlDoc *document) {
    xmlChar *text = nullptr;
    int32_t size = 0;
    xmlDocDumpMemoryEnc(document, &text, &size, "UTF-8");
    XmlText owned(text);
    if (text == nullptr || size <= 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SERIALIZE,
            .message = "the message cannot be written as XML",
        };
    }
    return std::string(reinterpret_cast<const char *>(text), static_cast<size_t>(size));
}

// The outgoing messages have one choice in each saml:AuthnContext: a class reference or a
// declaration reference, and never both. The check walks the whole tree because the
// context is in an assertion, not the root of the message.
static void check_authn_context_choices(xml::Node element) {
    for (xml::Node child : element.children()) {
        if (child.name() == xml::SAML.AuthnContext) {
            size_t alternatives = child.count(xml::SAML.AuthnContextClassRef) +
                                  child.count(xml::SAML.AuthnContextDeclRef);
            if (alternatives != 1 || child.count(xml::SAML.AuthnContextDecl) != 0) {
                throw Refusal{
                    .reason = ErrorReason::INTERNAL_ERROR,
                    .detail = ErrorDetail::OWN_MESSAGE,
                    .message = "the message has an authentication context that is not one choice",
                };
            }
            try {
                (void)AuthnContext::from_element(child);
            } catch (const Refusal &) {
                throw Refusal{
                    .reason = ErrorReason::INTERNAL_ERROR,
                    .detail = ErrorDetail::OWN_MESSAGE,
                    .message = "the message has an authentication context that breaks a rule",
                };
            }
        }
        check_authn_context_choices(child);
    }
}

void check_own_message(const std::string &xml, RootSignature root_signature,
                       const SigningContext &context) {
    try {
        xml::Doc document = xml::parse(xml, MAX_MESSAGE_BYTES, context.limits);
        xml::register_ids(document.get());
        // The signed element is the root, or an assertion in it: each element with a
        // signature child is verified with the signing certificate of the local entity.
        std::vector<Certificate> own = {signing_certificate(context)};
        SigningCertificates certificates = prepare_certificates(own);
        xml::Node root = xml::root_of(document.get());
        check_authn_context_choices(root);
        std::vector<xml::Node> candidates = {root};
        for (xml::Node child : root.children()) {
            candidates.push_back(child);
        }
        bool root_verified = false;
        for (xml::Node element : candidates) {
            std::optional<xml::Node> signature = element.find_child(xml::DSIG.Signature);
            if (!signature.has_value()) {
                continue;
            }
            SignatureResult result = verify_signature({
                .element = element,
                .signature = signature.value(),
                .position = position_of(element, root),
                .certificates = certificates,
                .limits = context.limits,
            });
            if (element.count(xml::DSIG.Signature) != 1 || !is_valid_signature(result)) {
                throw Refusal{
                    .reason = ErrorReason::INTERNAL_ERROR,
                    .detail = ErrorDetail::OWN_SIGNATURE,
                    .message = "the process cannot verify its own signature",
                };
            }
            if (element == root) {
                root_verified = true;
            }
        }
        if (root_signature == RootSignature::REQUIRED && !root_verified) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::OWN_SIGNATURE,
                .message = "the message has no signature",
            };
        }
    } catch (const Refusal &refusal) {
        if (refusal.reason == ErrorReason::INTERNAL_ERROR) {
            throw;
        }
        // A rule for incoming messages refuses the message: the caller gave values that make
        // a message that a peer with the same rules would refuse. It is a fault of the
        // parameters, and not of a message of a peer.
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = refusal.detail,
            .message = "the message that the parameters make breaks a rule: " + refusal.message,
        };
    }
}

std::string encode_post(const std::string &xml) {
    std::string encoded((xml.size() + 2) / 3 * 4 + 1, '\0');
    int32_t size = EVP_EncodeBlock(reinterpret_cast<uint8_t *>(encoded.data()),
                                   reinterpret_cast<const uint8_t *>(xml.data()),
                                   static_cast<int32_t>(xml.size()));
    encoded.resize(static_cast<size_t>(size));
    return encoded;
}

// Raw DEFLATE data of `text`, with no zlib header, as the redirect binding tells.
static std::string deflate_raw(const std::string &text) {
    z_stream stream = {};
    if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) !=
        Z_OK) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DEFLATE,
            .message = "zlib cannot start",
        };
    }
    std::string deflated(deflateBound(&stream, static_cast<uLong>(text.size())), '\0');
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(text.data()));
    stream.avail_in = static_cast<uInt>(text.size());
    stream.next_out = reinterpret_cast<Bytef *>(deflated.data());
    stream.avail_out = static_cast<uInt>(deflated.size());
    int32_t status = deflate(&stream, Z_FINISH);
    size_t size = deflated.size() - stream.avail_out;
    deflateEnd(&stream);
    if (status != Z_STREAM_END) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DEFLATE,
            .message = "zlib cannot deflate the message",
        };
    }
    deflated.resize(size);
    return deflated;
}

// The percent-encoding of a value of a query string. Only letters, digits, `-`, `_`, `.`
// and `~` stay as they are.
static std::string percent_encode(const std::string &text) {
    static const char digits[] = "0123456789ABCDEF";
    std::string encoded;
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        bool letter =
            (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
        bool digit = character >= '0' && character <= '9';
        if (letter || digit || character == '-' || character == '_' || character == '.' ||
            character == '~') {
            encoded += character;
        } else {
            encoded += '%';
            encoded += digits[byte / 16];
            encoded += digits[byte % 16];
        }
    }
    return encoded;
}

// The signature of `text` with the signing key of the local entity and the algorithm
// `method`. For an elliptic curve key the result is the two numbers r and s, as XML
// Signature has them.
static std::string sign_text(const std::string &text, SignatureMethod method,
                             const SigningContext &signing) {
    const Pkey &key = signing_key(signing).pkey;
    DigestContext context(EVP_MD_CTX_new());
    if (context == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "OpenSSL cannot make a signature context",
        };
    }
    std::string signature;
    size_t size = 0;
    bool done = EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1;
    if (done && signature_method_is_pss(method)) {
        EVP_PKEY_CTX *padding = EVP_MD_CTX_pkey_ctx(context.get());
        done = padding != nullptr &&
               EVP_PKEY_CTX_set_rsa_padding(padding, RSA_PKCS1_PSS_PADDING) == 1 &&
               EVP_PKEY_CTX_set_rsa_pss_saltlen(padding, RSA_PSS_SALTLEN_DIGEST) == 1 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(padding, EVP_sha256()) == 1;
    }
    done = done && EVP_DigestSign(context.get(), nullptr, &size,
                                  reinterpret_cast<const uint8_t *>(text.data()), text.size()) == 1;
    if (done) {
        signature.resize(size);
        done = EVP_DigestSign(context.get(), reinterpret_cast<uint8_t *>(signature.data()), &size,
                              reinterpret_cast<const uint8_t *>(text.data()), text.size()) == 1;
        signature.resize(size);
    }
    if (!done) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "OpenSSL cannot sign the query string",
        };
    }
    if (!signature_method_is_elliptic(method)) {
        return signature;
    }

    // OpenSSL gives the DER form of an ECDSA signature. The numbers r and s each get the
    // length of the order of the curve.
    const uint8_t *position = reinterpret_cast<const uint8_t *>(signature.data());
    ECDSA_SIG *parsed = d2i_ECDSA_SIG(nullptr, &position, static_cast<int64_t>(signature.size()));
    if (parsed == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "OpenSSL gave an ECDSA signature that cannot be read",
        };
    }
    int32_t number_size = (EVP_PKEY_get_bits(key.get()) + 7) / 8;
    std::string raw(static_cast<size_t>(number_size) * 2, '\0');
    uint8_t *out = reinterpret_cast<uint8_t *>(raw.data());
    bool converted =
        BN_bn2binpad(ECDSA_SIG_get0_r(parsed), out, number_size) == number_size &&
        BN_bn2binpad(ECDSA_SIG_get0_s(parsed), out + number_size, number_size) == number_size;
    ECDSA_SIG_free(parsed);
    if (!converted) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGN,
            .message = "the ECDSA signature cannot be written",
        };
    }
    return raw;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::string encode_redirect(const std::string &xml, const std::string &field,
                            const std::string &relay_state, QuerySignature signature,
                            const SigningContext &context) {
    std::string query = field + "=" + percent_encode(encode_post(deflate_raw(xml)));
    if (!relay_state.empty()) {
        query += "&RelayState=" + percent_encode(relay_state);
    }
    if (signature == QuerySignature::NONE) {
        return query;
    }
    SignatureMethod method = signing_signature_method(context);
    query += "&SigAlg=" + percent_encode(std::string(signature_method_uri(method)));
    // The signature is for the query string to this point.
    query += "&Signature=" + percent_encode(encode_post(sign_text(query, method, context)));
    return query;
}

// The URI of the named curve of an ephemeral key of the eIDAS profile.
static const char *ec_curve_uri(std::string_view group) {
    if (group == "prime256v1" || group == "secp256r1") {
        return "urn:oid:1.2.840.10045.3.1.7";
    }
    if (group == "secp384r1") {
        return "urn:oid:1.3.132.0.34";
    }
    if (group == "secp521r1") {
        return "urn:oid:1.3.132.0.35";
    }
    return nullptr;
}

// A new ephemeral key on the curve of `recipient`, for one ECDH-ES key agreement.
static Pkey generate_ephemeral_key(EVP_PKEY *recipient) {
    PkeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, recipient, nullptr));
    if (context == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL cannot make a key agreement context",
        };
    }
    EVP_PKEY *generated = nullptr;
    bool done =
        EVP_PKEY_keygen_init(context.get()) > 0 && EVP_PKEY_generate(context.get(), &generated) > 0;
    Pkey ephemeral(generated);
    if (!done) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL cannot make an ephemeral key",
        };
    }
    return ephemeral;
}

// The keys manager of one ECDH-ES encryption: the public key of the service provider and
// the ephemeral private key of the message, each with the name that the KeyInfo gives.
static KeysManager ecdh_keys_manager(const Certificate &certificate, const Pkey &ephemeral) {
    KeysManager manager(xmlSecKeysMngrCreate());
    if (manager == nullptr || xmlSecCryptoAppDefaultKeysMngrInit(manager.get()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make a keys manager",
        };
    }
    XmlSecKey recipient(
        xmlSecCryptoAppKeyLoadMemory(reinterpret_cast<const xmlSecByte *>(certificate.der.data()),
                                     static_cast<xmlSecSize>(certificate.der.size()),
                                     xmlSecKeyDataFormatCertDer, nullptr, nullptr, nullptr));
    if (recipient == nullptr || xmlSecKeySetName(recipient.get(), BAD_CAST "_recipient") < 0 ||
        xmlSecCryptoAppDefaultKeysMngrAdoptKey(manager.get(), recipient.get()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot use the encryption certificate",
        };
    }
    (void)recipient.release();

    XmlSecKey originator = xmlsec_key(ephemeral);
    if (originator == nullptr || xmlSecKeySetName(originator.get(), BAD_CAST "_originator") < 0 ||
        xmlSecCryptoAppDefaultKeysMngrAdoptKey(manager.get(), originator.get()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot use the ephemeral key",
        };
    }
    // The manager owns the key after this line.
    (void)originator.release();
    return manager;
}

// Adds ds:KeyValue/dsig11:ECKeyValue with the named curve and public point of `key`.
static void add_ec_key_value(xmlNode *parent, EVP_PKEY *key) {
    std::array<char, 64> group = {};
    size_t group_size = 0;
    if (EVP_PKEY_get_group_name(key, group.data(), group.size(), &group_size) != 1) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL cannot read the curve of the ephemeral key",
        };
    }
    const char *uri = ec_curve_uri(group.data());
    if (uri == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "the curve of the ephemeral key is not in the eIDAS profile",
        };
    }
    // The provider gives the uncompressed point, as ECKeyValue wants: 0x04 and the two
    // coordinates.
    std::array<uint8_t, 256> point = {};
    size_t length = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(),
                                        &length) != 1) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL cannot read the ephemeral public key",
        };
    }
    int32_t bits = EVP_PKEY_get_bits(key);
    if (bits <= 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL cannot read the size of the ephemeral key",
        };
    }
    size_t coordinate = (static_cast<size_t>(bits) + 7) / 8;
    if (length != 1 + 2 * coordinate || point[0] != 0x04) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "OpenSSL gave an ephemeral public key that is not an "
                       "uncompressed point of its curve",
        };
    }
    std::string bytes(reinterpret_cast<const char *>(point.data()), length);
    xmlNode *key_value = xmlSecAddChild(parent, BAD_CAST "KeyValue", xmlSecDSigNs);
    xmlNode *ec = xmlSecAddChild(key_value, BAD_CAST "ECKeyValue", xmlSecDSig11Ns);
    xmlNode *curve = xmlSecAddChild(ec, BAD_CAST "NamedCurve", xmlSecDSig11Ns);
    xmlSetProp(curve, BAD_CAST "URI", BAD_CAST uri);
    xmlNode *public_key = xmlSecAddChild(ec, BAD_CAST "PublicKey", xmlSecDSig11Ns);
    xmlNodeSetContent(public_key, BAD_CAST encode_post(bytes).c_str());
}

// Removes the ds:KeyName children of a KeyInfo node: they are for the lookup during the
// encryption, not for the message that a peer reads.
static void remove_key_names(xmlNode *key_info) {
    for (xmlNode *child = key_info->children; child != nullptr;) {
        xmlNode *next = child->next;
        if (child->type == XML_ELEMENT_NODE && xmlStrEqual(child->name, BAD_CAST "KeyName") == 1 &&
            child->ns != nullptr && xmlStrEqual(child->ns->href, xmlSecDSigNs) == 1) {
            xml::remove_node(child);
        }
        child = next;
    }
}

// The xenc:AgreementMethod of one ECDH-ES EncryptedKey. The OriginatorKeyInfo has the
// ephemeral public key and the RecipientKeyInfo has the certificate of the peer, so a peer
// can read them; the ds:KeyName children are only for the xmlsec lookup and are removed
// after the encryption.
static xmlNode *add_ecdh_agreement(xmlNode *key_info, EVP_PKEY *ephemeral,
                                   const Certificate &certificate) {
    xmlNode *agreement = xmlSecAddChild(key_info, BAD_CAST "AgreementMethod", xmlSecEncNs);
    if (agreement == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the key agreement",
        };
    }
    xmlSetProp(agreement, BAD_CAST "Algorithm", BAD_CAST "http://www.w3.org/2009/xmlenc11#ECDH-ES");
    xmlNode *derivation = xmlSecAddChild(agreement, BAD_CAST "KeyDerivationMethod", xmlSecEnc11Ns);
    if (derivation == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the key derivation",
        };
    }
    xmlSetProp(derivation, BAD_CAST "Algorithm",
               BAD_CAST "http://www.w3.org/2009/xmlenc11#ConcatKDF");
    xmlNode *params = xmlSecAddChild(derivation, BAD_CAST "ConcatKDFParams", xmlSecEnc11Ns);
    if (params == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the key derivation",
        };
    }
    xmlSetProp(params, BAD_CAST "AlgorithmID", BAD_CAST "");
    xmlSetProp(params, BAD_CAST "PartyUInfo", BAD_CAST "");
    xmlSetProp(params, BAD_CAST "PartyVInfo", BAD_CAST "");
    xmlNode *digest = xmlSecAddChild(params, BAD_CAST "DigestMethod", xmlSecDSigNs);
    if (digest == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the key derivation digest",
        };
    }
    xmlSetProp(digest, BAD_CAST "Algorithm", BAD_CAST "http://www.w3.org/2001/04/xmlenc#sha256");
    xmlNode *originator = xmlSecAddChild(agreement, BAD_CAST "OriginatorKeyInfo", xmlSecEncNs);
    if (originator == nullptr ||
        xmlSecTmplKeyInfoAddKeyName(originator, BAD_CAST "_originator") == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the originator key information",
        };
    }
    add_ec_key_value(originator, ephemeral);
    xmlNode *recipient = xmlSecAddChild(agreement, BAD_CAST "RecipientKeyInfo", xmlSecEncNs);
    if (recipient == nullptr ||
        xmlSecTmplKeyInfoAddKeyName(recipient, BAD_CAST "_recipient") == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the recipient key information",
        };
    }
    xmlNode *x509 = xmlSecTmplKeyInfoAddX509Data(recipient);
    xmlNode *certificate_node = x509 == nullptr ? nullptr : xmlSecTmplX509DataAddCertificate(x509);
    if (certificate_node == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the recipient certificate",
        };
    }
    xmlNodeSetContent(certificate_node, BAD_CAST certificate.base64.c_str());
    return agreement;
}

// Declares on `element` each namespace that is in scope at `element` and that an ancestor
// declares. The encrypted data is then XML that a reader can parse with no ancestor: a
// service provider decrypts it out of the message. The declarations include the prefixes
// that only a value uses (the "xs" of a typed attribute value), which the PrefixList of the
// signature names. Exclusive canonicalization writes a declaration only where a node uses
// it or where the PrefixList names it, so the signature of the element does not change.
static void declare_namespaces_in_scope(xmlNode *element) {
    xmlNs **in_scope = xmlGetNsList(element->doc, element);
    if (in_scope == nullptr) {
        return;
    }
    for (size_t i = 0; in_scope[i] != nullptr; i++) {
        const xmlNs *ns = in_scope[i];
        if (ns->prefix != nullptr && xmlStrEqual(ns->prefix, BAD_CAST "xml")) {
            continue;
        }
        bool declared_here = false;
        for (const xmlNs *own = element->nsDef; own != nullptr; own = own->next) {
            if (xmlStrEqual(own->prefix, ns->prefix)) {
                declared_here = true;
            }
        }
        if (!declared_here && xmlNewNs(element, ns->href, ns->prefix) == nullptr) {
            xmlFree(static_cast<void *>(in_scope));
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::OUT_OF_MEMORY,
                .message = "no memory for the message",
            };
        }
    }
    xmlFree(static_cast<void *>(in_scope));
}

void encrypt_element(const EncryptElement &input) {
    xmlNode *element = input.element;
    const char *wrapper_name = input.wrapper_name;
    const Certificate &certificate = input.certificate;
    const DataEncryption data_algorithm = input.data_algorithm;
    const KeyTransportAlgorithm key_transport = input.key_transport;
    // The algorithm of the data, and the size of its key in bits. The compiler stops if
    // an algorithm has no `case` here.
    xmlSecTransformId data_transform = xmlSecTransformIdUnknown;
    xmlSecKeyDataId key_type = xmlSecKeyDataAesId;
    xmlSecSize key_bits = 0;
    switch (data_algorithm) {
    case DataEncryption::AES256_GCM:
        data_transform = xmlSecTransformAes256GcmId;
        key_bits = 256;
        break;
    case DataEncryption::AES128_GCM:
        data_transform = xmlSecTransformAes128GcmId;
        key_bits = 128;
        break;
    case DataEncryption::AES256_CBC:
        data_transform = xmlSecTransformAes256CbcId;
        key_bits = 256;
        break;
    case DataEncryption::AES128_CBC:
        data_transform = xmlSecTransformAes128CbcId;
        key_bits = 128;
        break;
    }
    if (data_transform == xmlSecTransformIdUnknown) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "the data algorithm is not known",
        };
    }

    // The SAML element that carries the encrypted data, in the place of the element.
    xmlNode *wrapper = xmlNewDocNode(element->doc, xml::namespace_in_scope(element, xml::NS_SAML),
                                     BAD_CAST wrapper_name, nullptr);
    if (wrapper == nullptr || xmlAddPrevSibling(element, wrapper) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OUT_OF_MEMORY,
            .message = "no memory for the message",
        };
    }
    xmlUnlinkNode(element);
    xmlAddChild(wrapper, element);
    // After the wrapper has its namespace: the encryption releases the element and its
    // declarations, so no node outside the element can use them.
    declare_namespaces_in_scope(element);

    // The key transport of the random key: the legacy RSA-OAEP with MGF1 and SHA-1, the
    // eIDAS form with SHA-256 and MGF1-SHA256, or the eIDAS ECDH-ES key agreement with an
    // AES key wrap that matches the size of the random key.
    xmlSecTransformId transport_transform = xmlSecTransformIdUnknown;
    switch (key_transport) {
    case KeyTransportAlgorithm::RSA_OAEP_MGF1P:
        transport_transform = xmlSecTransformRsaOaepId;
        break;
    case KeyTransportAlgorithm::RSA_OAEP_SHA256:
        transport_transform = xmlSecTransformRsaOaepEnc11Id;
        break;
    case KeyTransportAlgorithm::ECDH_ES:
        if (key_bits == 128) {
            transport_transform = xmlSecTransformKWAes128Id;
        } else if (key_bits == 256) {
            transport_transform = xmlSecTransformKWAes256Id;
        }
        break;
    }
    if (transport_transform == xmlSecTransformIdUnknown) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "the key transport is not known",
        };
    }

    // The template of the encrypted data: the data algorithm, and one encrypted key with
    // the key transport in its key information.
    xmlNode *data = xmlSecTmplEncDataCreate(element->doc, data_transform, nullptr,
                                            xmlSecTypeEncElement, nullptr, nullptr);
    if (data == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the encrypted data element",
        };
    }
    // The context below owns `data` only after the encryption: until then this function
    // releases it on an error.
    XmlNodeOwner data_owner(data);
    xmlNode *key_info = xmlSecTmplEncDataEnsureKeyInfo(data, nullptr);
    xmlNode *encrypted_key = nullptr;
    if (key_info != nullptr) {
        encrypted_key = xmlSecTmplKeyInfoAddEncryptedKey(key_info, transport_transform, nullptr,
                                                         nullptr, nullptr);
    }
    if (xmlSecTmplEncDataEnsureCipherValue(data) == nullptr || encrypted_key == nullptr ||
        xmlSecTmplEncDataEnsureCipherValue(encrypted_key) == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make the encrypted key element",
        };
    }
    if (key_transport == KeyTransportAlgorithm::RSA_OAEP_SHA256) {
        xmlNode *method = xmlSecTmplEncDataGetEncMethodNode(encrypted_key);
        if (method == nullptr ||
            xmlSecTmplTransformAddRsaDigest(method, BAD_CAST
                                            "http://www.w3.org/2001/04/xmlenc#sha256") < 0 ||
            xmlSecTmplTransformAddRsaMgf(method, BAD_CAST
                                         "http://www.w3.org/2009/xmlenc11#mgf1sha256") < 0) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::ENCRYPT,
                .message = "xmlsec cannot make the key transport parameters",
            };
        }
    }

    // The public key of the peer, in a keys manager, encrypts the new random key. The
    // certificate is for encryption, so it is not filtered as a signing certificate. An
    // ECDH-ES agreement needs the ephemeral private key beside the public key of the peer.
    Pkey ephemeral;
    KeysManager peer_manager;
    if (key_transport == KeyTransportAlgorithm::ECDH_ES) {
        Pkey recipient_key = certificate_public_key(certificate);
        if (recipient_key == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::ENCRYPT,
                .message = "OpenSSL cannot read the encryption certificate",
            };
        }
        ephemeral = generate_ephemeral_key(recipient_key.get());
        xmlNode *encrypted_key_info = xmlSecTmplEncDataEnsureKeyInfo(encrypted_key, nullptr);
        if (encrypted_key_info == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::ENCRYPT,
                .message = "xmlsec cannot make the key information",
            };
        }
        add_ecdh_agreement(encrypted_key_info, ephemeral.get(), certificate);
        peer_manager = ecdh_keys_manager(certificate, ephemeral);
    } else {
        peer_manager = key_manager_of(certificate);
    }
    EncContext context(xmlSecEncCtxCreate(peer_manager.get()));
    if (context == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make an encryption context",
        };
    }
    context->keyInfoWriteCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
    context->keyInfoReadCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
    if (key_transport == KeyTransportAlgorithm::ECDH_ES) {
        // The agreement is inside the key info of the xenc:EncryptedKey.
        context->keyInfoWriteCtx.maxEncryptedKeyLevel = 2;
        context->keyInfoReadCtx.maxEncryptedKeyLevel = 2;
    }
    context->encKey = xmlSecKeyGenerate(key_type, key_bits, xmlSecKeyDataTypeSession);
    if (context->encKey == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot make a random key",
        };
    }
    // xmlSecEncCtxXmlEncrypt puts `data` in the document, in the place of the element, and
    // releases the element.
    if (xmlSecEncCtxXmlEncrypt(context.get(), data, element) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::ENCRYPT,
            .message = "xmlsec cannot encrypt the element",
        };
    }
    if (key_transport == KeyTransportAlgorithm::ECDH_ES) {
        // The names were for the lookup of the two keys. The message has the public key and
        // the certificate instead.
        xml::Node encrypted_key_node(encrypted_key);
        std::optional<xml::Node> encrypted_key_info =
            encrypted_key_node.find_one_child(xml::DSIG.KeyInfo);
        if (encrypted_key_info.has_value()) {
            std::optional<xml::Node> agreement =
                encrypted_key_info.value().find_one_child(xml::XENC.AgreementMethod);
            if (agreement.has_value()) {
                std::optional<xml::Node> originator =
                    agreement.value().find_one_child(xml::XENC.OriginatorKeyInfo);
                std::optional<xml::Node> recipient =
                    agreement.value().find_one_child(xml::XENC.RecipientKeyInfo);
                if (originator.has_value()) {
                    remove_key_names(originator.value().raw);
                }
                if (recipient.has_value()) {
                    remove_key_names(recipient.value().raw);
                }
            }
        }
    }
    // The document owns `data` now. `(void)` tells that the returned pointer is not used.
    (void)data_owner.release();
}
