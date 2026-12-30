#include "signature.hpp"

#include <cstdint>
#include <libxml/c14n.h>
#include <libxml/valid.h>
#include <libxml/xmlIO.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <utility>
#include <xmlsec/crypto.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmlsec.h>

#include "algorithms.hpp"
#include "base64.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "refusal.hpp"
#include "text.hpp"
#include "xml/xml.hpp"

// The digest of a signature algorithm, for OpenSSL.
static const EVP_MD *digest_of(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::ECDSA_SHA1:
        return EVP_sha1();
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::ECDSA_SHA224:
        return EVP_sha224();
    case SignatureMethod::RSA_SHA256:
    case SignatureMethod::RSA_PSS_SHA256:
    case SignatureMethod::ECDSA_SHA256:
        return EVP_sha256();
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::ECDSA_SHA384:
        return EVP_sha384();
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::RSA_PSS_SHA512:
    case SignatureMethod::ECDSA_SHA512:
        return EVP_sha512();
    }
    return nullptr;
}

// An ECDSA signature of XML Signature is the two numbers r and s, one after the other, with
// the same length. OpenSSL reads the DER form. Returns the DER form, or "" for a signature
// of a wrong length.
static std::string ecdsa_der(const std::string &raw) {
    if (raw.empty() || raw.size() % 2 != 0 || raw.size() > 256) {
        return "";
    }
    size_t half = raw.size() / 2;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(raw.data());
    ECDSA_SIG *signature = ECDSA_SIG_new();
    if (signature == nullptr) {
        return "";
    }
    BIGNUM *r = BN_bin2bn(bytes, static_cast<int32_t>(half), nullptr);
    BIGNUM *s = BN_bin2bn(bytes + half, static_cast<int32_t>(half), nullptr);
    if (r == nullptr || s == nullptr || ECDSA_SIG_set0(signature, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(signature);
        return "";
    }
    // After ECDSA_SIG_set0 the signature owns r and s.
    uint8_t *der = nullptr;
    int32_t size = i2d_ECDSA_SIG(signature, &der);
    ECDSA_SIG_free(signature);
    if (size <= 0) {
        return "";
    }
    std::string result(reinterpret_cast<char *>(der), static_cast<size_t>(size));
    OPENSSL_free(der);
    return result;
}

bool signature_value_valid(const SignatureValue &signature, const Certificate &certificate) {
    bool elliptic = signature_method_is_elliptic(signature.method);
    const EVP_MD *digest = digest_of(signature.method);
    if (digest == nullptr) {
        return false;
    }

    const uint8_t *position = reinterpret_cast<const uint8_t *>(certificate.der.data());
    X509Certificate parsed(
        d2i_X509(nullptr, &position, static_cast<int64_t>(certificate.der.size())));
    if (parsed == nullptr) {
        return false;
    }
    Pkey key(X509_get_pubkey(parsed.get()));
    if (key == nullptr) {
        return false;
    }
    // The type of the key must be the type of the algorithm. The eIDAS cryptographic
    // profile needs a larger RSA key for RSA-PSS than the legacy algorithms need.
    int32_t type = EVP_PKEY_get_base_id(key.get());
    if ((elliptic && type != EVP_PKEY_EC) || (!elliptic && type != EVP_PKEY_RSA)) {
        return false;
    }
    if (!public_key_is_large_enough(key.get())) {
        return false;
    }
    if (signature_method_is_pss(signature.method) &&
        EVP_PKEY_get_bits(key.get()) < MIN_EIDAS_RSA_BITS) {
        return false;
    }

    std::string value = signature.value;
    if (elliptic) {
        value = ecdsa_der(signature.value);
        if (value.empty()) {
            return false;
        }
    }

    DigestContext context(EVP_MD_CTX_new());
    if (context == nullptr) {
        return false;
    }
    bool valid = EVP_DigestVerifyInit(context.get(), nullptr, digest, nullptr, key.get()) == 1;
    if (valid && signature_method_is_pss(signature.method)) {
        EVP_PKEY_CTX *padding = EVP_MD_CTX_pkey_ctx(context.get());
        valid = padding != nullptr &&
                EVP_PKEY_CTX_set_rsa_padding(padding, RSA_PKCS1_PSS_PADDING) == 1 &&
                EVP_PKEY_CTX_set_rsa_pss_saltlen(padding, RSA_PSS_SALTLEN_DIGEST) == 1 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(padding, digest) == 1;
    }
    valid =
        valid && EVP_DigestVerify(context.get(), reinterpret_cast<const uint8_t *>(value.data()),
                                  value.size(),
                                  reinterpret_cast<const uint8_t *>(signature.signed_bytes.data()),
                                  signature.signed_bytes.size()) == 1;
    return valid;
}

KeysManager key_manager_of(const Certificate &certificate) {
    KeysManager manager = make_keys_manager();
    if (manager == nullptr) {
        throw internal_error(ErrorDetail::KEYS_MANAGER, "xmlsec cannot make a keys manager");
    }
    // The key of the certificate, from its DER bytes. The manager owns the key after
    // adopt_key.
    XmlSecKey key(
        xmlSecCryptoAppKeyLoadMemory(reinterpret_cast<const xmlSecByte *>(certificate.der.data()),
                                     static_cast<xmlSecSize>(certificate.der.size()),
                                     xmlSecKeyDataFormatCertDer, nullptr, nullptr, nullptr));
    if (key == nullptr) {
        throw internal_error(ErrorDetail::CERTIFICATE,
                             "xmlsec cannot read a certificate of the metadata");
    }
    if (!adopt_key(manager.get(), key.get())) {
        throw internal_error(ErrorDetail::CERTIFICATE,
                             "xmlsec cannot use a certificate of the metadata");
    }
    (void)key.release();
    return manager;
}

SigningCertificates prepare_certificates(const std::vector<Certificate> &certificates) {
    SigningCertificates result;
    for (const Certificate &certificate : certificates) {
        if (!certificate.for_signing) {
            continue;
        }
        result.entries.push_back(
            {.certificate = certificate, .manager = key_manager_of(certificate)});
    }
    return result;
}

// The value of the Algorithm attribute of an element, or "".
static std::string algorithm_of(xml::Node element) {
    return element.attr("Algorithm").transform(copy_text).value_or("");
}

// True if the element has no child elements, or one ec:InclusiveNamespaces with a
// PrefixList with not more prefixes than the limit and nothing in it. A canonicalization
// method can have this list of namespace prefixes, and nothing more. Canonicalization looks
// for each prefix of the list at each element of the signed content, so a long list makes
// much work.
static bool only_inclusive_namespaces(xml::Node element, const Limits &limits) {
    if (element.count() == 0) {
        return true;
    }
    std::optional<xml::Node> inclusive = element.find_one_child(xml::EXC_C14N.InclusiveNamespaces);
    if (element.count() > 1 || !inclusive.has_value() || inclusive.value().count() > 0) {
        return false;
    }
    // The prefixes are words with white space between them.
    std::vector<std::string> prefixes =
        split_words(inclusive.value().attr("PrefixList").value_or(""));
    return static_cast<int64_t>(prefixes.size()) <= limits.inclusive_prefixes;
}

// The length of a digest in bytes.
static std::optional<int64_t> digest_bytes(DigestMethod digest) {
    switch (digest) {
    case DigestMethod::SHA1:
        return 20;
    case DigestMethod::SHA224:
        return 28;
    case DigestMethod::SHA256:
        return 32;
    case DigestMethod::SHA384:
        return 48;
    case DigestMethod::SHA512:
        return 64;
    }
    return std::nullopt;
}

// The presence of an Attribute with the name "Algorithm".
enum class AlgorithmAttribute : uint8_t { REQUIRED, OPTIONAL };

// True if the element has at most one Attribute, named "Algorithm", with the value
// `algorithm`. An absent Attribute is permitted only for OPTIONAL.
static bool algorithm_attribute_permitted(xml::Node element, std::string_view algorithm,
                                          AlgorithmAttribute presence) {
    std::vector<ElementAttribute> attributes = element.attributes();
    if (attributes.size() > 1) {
        return false;
    }
    if (attributes.empty()) {
        return presence == AlgorithmAttribute::OPTIONAL;
    }
    return !attributes[0].namespace_uri.has_value() && attributes[0].name == "Algorithm" &&
           attributes[0].value == algorithm;
}

// True if ds:MaskGenerationFunction has no child, or one ds:DigestMethod for the digest.
// RFC 9231: the mask generation function defaults to MGF1, and its digest defaults to the
// digest of the signature.
static bool mask_generation_permitted(xml::Node mask_generation, DigestMethod digest) {
    if (mask_generation.count() > 1 ||
        !algorithm_attribute_permitted(mask_generation,
                                       "http://www.w3.org/2007/05/xmldsig-more#MGF1",
                                       AlgorithmAttribute::OPTIONAL)) {
        return false;
    }
    if (mask_generation.count() == 0) {
        return true;
    }
    std::optional<xml::Node> digest_method = mask_generation.find_one_child(xml::DSIG.DigestMethod);
    return digest_method.has_value() && digest_method.value().count() == 0 &&
           algorithm_attribute_permitted(digest_method.value(), digest_method_uri(digest),
                                         AlgorithmAttribute::REQUIRED);
}

// True if the content of ds:SignatureMethod is permitted. A method that is not RSA-PSS has
// no child. RSA-PSS can have one pss:RSAPSSParams. Every parameter in it is optional in
// RFC 9231, but a parameter that is present must have the default that the algorithm URI
// means: the same digest, MGF1 with that digest, the salt length of the digest, and the
// trailer field 1. An absent parameter takes exactly that default.
static bool signature_method_content_permitted(xml::Node signature_method, SignatureMethod method,
                                               DigestMethod digest) {
    if (!signature_method_is_pss(method)) {
        return signature_method.count() == 0;
    }
    if (signature_method.count() == 0) {
        return true;
    }
    if (signature_method.count() != 1) {
        return false;
    }
    std::optional<xml::Node> params = signature_method.find_one_child(xml::PSS.RSAPSSParams);
    if (!params.has_value() || params.value().count() > 4 || !params.value().attributes().empty()) {
        return false;
    }
    std::optional<int64_t> salt_length = digest_bytes(digest);
    if (!salt_length.has_value()) {
        return false;
    }
    size_t digests = 0;
    size_t masks = 0;
    size_t salts = 0;
    size_t trailers = 0;
    for (xml::Node child : params.value().children()) {
        if (child.name() == xml::DSIG.DigestMethod) {
            digests = digests + 1;
            if (digests > 1 || child.count() > 0 ||
                !algorithm_attribute_permitted(child, digest_method_uri(digest),
                                               AlgorithmAttribute::REQUIRED)) {
                return false;
            }
        } else if (child.name() == xml::PSS.MaskGenerationFunction) {
            masks = masks + 1;
            if (masks > 1 || !mask_generation_permitted(child, digest)) {
                return false;
            }
        } else if (child.name() == xml::PSS.SaltLength) {
            salts = salts + 1;
            if (salts > 1 || child.count() > 0 ||
                trim(child.all_text()) != std::to_string(salt_length.value())) {
                return false;
            }
        } else if (child.name() == xml::PSS.TrailerField) {
            trailers = trailers + 1;
            if (trailers > 1 || child.count() > 0 || trim(child.all_text()) != "1") {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

// The parts of an examined signature that the rules accept. The final SignatureResult also
// has the certificate that verified the signature value.
struct ExaminedSignature {
    SignatureMethod method;
    DigestMethod digest;
    SignatureCoverage coverage;
};

using SignatureExamination = std::variant<InvalidSignature, ExaminedSignature>;

// The invalid examination result, or nullptr if the examination is valid.
static const InvalidSignature *invalid_examination(const SignatureExamination &examination) {
    return std::get_if<InvalidSignature>(&examination);
}

// The examined signature of a valid examination, or nullptr if it is invalid.
static const ExaminedSignature *examined_signature(const SignatureExamination &examination) {
    return std::get_if<ExaminedSignature>(&examination);
}

const InvalidSignature *invalid_signature(const SignatureResult &result) {
    return std::get_if<InvalidSignature>(&result);
}

const ValidSignature *valid_signature(const SignatureResult &result) {
    return std::get_if<ValidSignature>(&result);
}

bool is_valid_signature(const SignatureResult &result) {
    return std::holds_alternative<ValidSignature>(result);
}

ElementPosition position_of(xml::Node element, xml::Node root) {
    if (element == root) {
        return ElementPosition::ROOT;
    }
    return ElementPosition::CHILD;
}

// What the reference of a signature covers, or nothing if it is not to the signed element.
// `id` is the ID of the signed element: the URI is "#" and that ID. An empty URI is "the
// whole document", which is permitted only for the root. A URI with an XPointer expression
// can make xmlsec work for more than a minute.
static std::optional<SignatureTarget> reference_target(xml::Node reference, const std::string &id,
                                                       ElementPosition position) {
    std::string uri = reference.attr("URI").transform(copy_text).value_or("");
    if (uri.empty()) {
        if (position != ElementPosition::ROOT) {
            return std::nullopt;
        }
        return SignatureTarget::WHOLE_DOCUMENT;
    }
    if (id.empty() || uri != "#" + id) {
        return std::nullopt;
    }
    return SignatureTarget::ELEMENT;
}

// What the permitted transforms of a reference do.
struct ExaminedTransforms {
    // The last canonicalization, or nothing if the reference names none.
    std::optional<ReferenceTransform> canonicalization;
    // The PrefixList of that canonicalization.
    std::vector<std::string> value_prefixes;
};

// Examines the children of a ds:Transforms element. Returns nothing if one is not permitted.
// Only the transforms that keep all the content of the element are permitted: the enveloped
// signature transform and exclusive canonicalization, as SAML tells. A transform that
// selects a part of the element (XPath) makes a signature that is not for all of it.
static std::optional<ExaminedTransforms> examine_transforms(xml::Node transform_list,
                                                            const Limits &limits) {
    if (transform_list.count() > MAX_TRANSFORMS) {
        return std::nullopt;
    }
    ExaminedTransforms examined;
    for (xml::Node transform : transform_list.children()) {
        if (transform.name() != xml::DSIG.Transform) {
            return std::nullopt;
        }
        std::optional<ReferenceTransform> kind =
            reference_transform_from_uri(algorithm_of(transform));
        if (!kind.has_value()) {
            return std::nullopt;
        }
        switch (kind.value()) {
        case ReferenceTransform::ENVELOPED_SIGNATURE:
            // Enveloped-signature has no parameters. InclusiveNamespaces belongs only to
            // exclusive canonicalization.
            if (transform.count() != 0) {
                return std::nullopt;
            }
            break;
        case ReferenceTransform::EXCLUSIVE_CANONICALIZATION:
        case ReferenceTransform::EXCLUSIVE_CANONICALIZATION_WITH_COMMENTS:
            if (!only_inclusive_namespaces(transform, limits)) {
                return std::nullopt;
            }
            // The last canonicalization transform produces the bytes that the digest
            // covers. Only its PrefixList describes the declarations that it covers.
            examined.canonicalization = kind;
            examined.value_prefixes.clear();
            for (xml::Node inclusive : transform.children(xml::EXC_C14N.InclusiveNamespaces)) {
                for (const std::string &word :
                     split_words(inclusive.attr("PrefixList").value_or(""))) {
                    examined.value_prefixes.push_back(word);
                }
            }
            break;
        }
    }
    return examined;
}

// Examines a signature before xmlsec gets it, with the rules of SPECIFICATION.md, section
// 6.4.1. `id` is the ID of the signed element. An InvalidSignature is a rule that refuses
// the signature; an ExaminedSignature has passed every rule before xmlsec.
static SignatureExamination examine_signature(const SignatureCheck &check, const std::string &id) {
    const xml::Node signature = check.signature;
    const ElementPosition position = check.position;
    const profiles::Profile profile = check.profile;
    const Limits &limits = check.limits;
    // Exactly one ds:SignedInfo. Beside it only ds:SignatureValue and ds:KeyInfo: no
    // ds:Object, which can carry a manifest or data that no reader expects.
    std::optional<xml::Node> found_signed_info = signature.find_one_child(xml::DSIG.SignedInfo);
    if (!found_signed_info.has_value()) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    xml::Node signed_info = found_signed_info.value();
    for (xml::Node child : signature.children()) {
        if (child.name() != xml::DSIG.SignedInfo && child.name() != xml::DSIG.SignatureValue &&
            child.name() != xml::DSIG.KeyInfo) {
            return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
        }
    }

    // ds:SignedInfo has exactly one canonicalization method, one signature method and one
    // reference, and nothing more.
    std::optional<xml::Node> found_reference = signed_info.find_one_child(xml::DSIG.Reference);
    if (!found_reference.has_value()) {
        return InvalidSignature{.reason = SignatureReason::WRONG_REFERENCE};
    }
    std::optional<xml::Node> found_canonicalization =
        signed_info.find_one_child(xml::DSIG.CanonicalizationMethod);
    std::optional<xml::Node> found_signature_method =
        signed_info.find_one_child(xml::DSIG.SignatureMethod);
    if (!found_canonicalization.has_value() || !found_signature_method.has_value() ||
        signed_info.count() != 3) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    xml::Node canonicalization = found_canonicalization.value();
    xml::Node signature_method = found_signature_method.value();
    xml::Node reference = found_reference.value();

    // The canonicalization of ds:SignedInfo is exclusive: the time of inclusive
    // canonicalization increases with the namespace declarations in scope.
    if (!canonicalization_method_from_uri(algorithm_of(canonicalization)).has_value() ||
        !only_inclusive_namespaces(canonicalization, limits)) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    // The permitted signature algorithms have no parameters, except the default
    // parameters of RSA-PSS. That check needs the digest, so it is below.
    std::optional<SignatureMethod> method =
        signature_method_from_uri(algorithm_of(signature_method));
    if (!method.has_value() || signature_method.count() > 1) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }

    std::optional<SignatureTarget> target = reference_target(reference, id, position);
    if (!target.has_value()) {
        return InvalidSignature{.reason = SignatureReason::WRONG_REFERENCE};
    }

    // The reference has an optional ds:Transforms, one ds:DigestMethod and one
    // ds:DigestValue, and nothing more.
    size_t transform_lists = reference.count(xml::DSIG.Transforms);
    std::optional<xml::Node> digest_method = reference.find_one_child(xml::DSIG.DigestMethod);
    if (transform_lists > 1 || !digest_method.has_value() ||
        reference.count(xml::DSIG.DigestValue) != 1 || reference.count() != transform_lists + 2) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    std::optional<DigestMethod> digest =
        digest_method_from_uri(algorithm_of(digest_method.value()));
    if (!digest.has_value() || digest_method.value().count() > 0 ||
        !signature_method_content_permitted(signature_method, method.value(), digest.value()) ||
        !profiles::permits_signature_method(profile, method.value()) ||
        !profiles::permits_digest(profile, digest.value())) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    if (!restrictions_permit_signature(check.restrictions, method.value()) ||
        !restrictions_permit_digest(check.restrictions, digest.value())) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED,
                                .rule = ErrorRule::RESTRICTIONS_ALG_01};
    }

    // With no ds:Transforms, the list is MISSING, and the loop over it runs zero times.
    xml::Node transform_list = reference.find_child(xml::DSIG.Transforms).value_or(xml::MISSING);
    std::optional<ExaminedTransforms> transforms = examine_transforms(transform_list, limits);
    if (!transforms.has_value()) {
        return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
    }
    return ExaminedSignature{
        .method = method.value(),
        .digest = digest.value(),
        .coverage =
            {
                .target = target.value(),
                .canonicalization = transforms.value().canonicalization,
                .value_prefixes = std::move(transforms.value().value_prefixes),
            },
    };
}

// Tells xmlsec to use only the permitted transforms and algorithms for this signature.
// Returns false if xmlsec does not accept one of them.
static bool enable_permitted_transforms(xmlSecDSigCtx *context) {
    // For the reference: the two transforms and the digests.
    std::vector<xmlSecTransformId> reference_transforms = {
        // xmlsec resolves a barename "#ID" reference through XPointer, and 1.3.14
        // checks this internal transform against the enabled reference transforms.
        xmlSecTransformXPointerId,
        xmlSecTransformEnvelopedId,
        xmlSecTransformExclC14NId,
        xmlSecTransformExclC14NWithCommentsId,
        xmlSecTransformSha1Id,
        xmlSecTransformSha224Id,
        xmlSecTransformSha256Id,
        xmlSecTransformSha384Id,
        xmlSecTransformSha512Id,
    };
    for (xmlSecTransformId transform : reference_transforms) {
        if (transform == xmlSecTransformIdUnknown ||
            xmlSecDSigCtxEnableReferenceTransform(context, transform) < 0) {
            return false;
        }
    }
    // For ds:SignedInfo: exclusive canonicalization and the signature algorithms.
    if (xmlSecDSigCtxEnableSignatureTransform(context, xmlSecTransformExclC14NId) < 0 ||
        xmlSecDSigCtxEnableSignatureTransform(context, xmlSecTransformExclC14NWithCommentsId) < 0) {
        return false;
    }
    for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
        std::string uri = std::string(signature_method_uri(method));
        xmlSecTransformId transform = xmlSecTransformIdListFindByHref(
            xmlSecTransformIdsGet(), BAD_CAST uri.c_str(), xmlSecTransformUsageSignatureMethod);
        // An algorithm that this build of xmlsec does not have is not enabled.
        if (transform != xmlSecTransformIdUnknown &&
            xmlSecDSigCtxEnableSignatureTransform(context, transform) < 0) {
            return false;
        }
    }
    return true;
}

// The canonical form of ds:SignedInfo: the bytes that the signature value is for.
// Returns empty text if the element has no canonical form.
// examine_signature examined the element before this function: its canonicalization is
// exclusive, with a list of prefixes that is not longer than the limit.
static std::string canonical_signed_info(xml::Node signed_info) {
    xml::Node method =
        signed_info.find_child(xml::DSIG.CanonicalizationMethod).value_or(xml::MISSING);
    int32_t with_comments = 0;
    if (algorithm_of(method) == "http://www.w3.org/2001/10/xml-exc-c14n#WithComments") {
        with_comments = 1;
    }

    // The prefixes of ec:InclusiveNamespaces, as the list of C strings that libxml2 needs:
    // `words` owns the text, and `pointers` has one pointer for each word and nullptr at
    // its end.
    std::vector<std::string> words;
    for (xml::Node inclusive : method.children(xml::EXC_C14N.InclusiveNamespaces)) {
        for (const std::string &word : split_words(inclusive.attr("PrefixList").value_or(""))) {
            words.push_back(word);
        }
    }
    std::vector<xmlChar *> pointers;
    for (std::string &word : words) {
        pointers.push_back(BAD_CAST word.data());
    }
    pointers.push_back(nullptr);

    // libxml2 makes the canonical form of a document with a walk of all its nodes. Thus
    // the function makes the canonical form of a copy of ds:SignedInfo in a document of
    // its own, and the time does not increase with the size of the message. The copy gets
    // the namespace declarations that are in scope for ds:SignedInfo, the nearest first.
    // Exclusive canonicalization
    // writes only the declarations that are used or that the prefix list names.
    xml::Doc copy_document = xml::copy_to_own_document(signed_info);
    if (copy_document == nullptr) {
        throw internal_error(ErrorDetail::CANONICALIZATION, "no memory for the canonical form");
    }

    XmlOutputBuffer output(xmlAllocOutputBuffer(nullptr));
    if (output == nullptr) {
        throw internal_error(ErrorDetail::CANONICALIZATION, "no memory for the canonical form");
    }
    std::string canonical;
    int32_t status = xmlC14NExecute(copy_document.get(), nullptr, nullptr, XML_C14N_EXCLUSIVE_1_0,
                                    pointers.data(), with_comments, output.get());
    if (status >= 0) {
        xmlOutputBufferFlush(output.get());
        const uint8_t *content = xmlOutputBufferGetContent(output.get());
        if (content != nullptr) {
            canonical = std::string(reinterpret_cast<const char *>(content),
                                    xmlOutputBufferGetSize(output.get()));
        }
    }
    // If libxml2 cannot make the canonical form (a relative namespace URI, for example),
    // the text is empty, and no signature value is valid for it.
    return canonical;
}

// What xmlsec found for a signature with the key of one certificate.
struct XmlsecVerdict {
    // True if xmlsec says that the signature is valid.
    bool valid = false;
    // True if xmlsec used exactly one reference, to the signed element. Only for a valid
    // signature.
    bool reference_correct = false;
};

// Gives the signature to xmlsec with the key of one certificate.
static XmlsecVerdict verify_with(xmlSecKeysMngr *manager, xml::Node signature,
                                 const std::string &id, ElementPosition position) {
    DSigContext context(xmlSecDSigCtxCreate(manager));
    if (context == nullptr) {
        throw internal_error(ErrorDetail::SIGNATURE_CONTEXT,
                             "xmlsec cannot make a signature context");
    }

    // The key comes only from the keys manager, which has the key of the certificate of
    // the metadata. xmlsec is told to read only a "raw X.509 certificate" from ds:KeyInfo,
    // and with the lax key search it then uses the key of the manager: a key or a
    // certificate that the message carries is never used.
    xmlSecKeyDataId raw_certificate = xmlSecKeyDataIdListFindByName(
        xmlSecKeyDataIdsGet(), BAD_CAST "raw-x509-cert", xmlSecKeyDataUsageAny);
    if (raw_certificate == xmlSecKeyDataIdUnknown ||
        xmlSecPtrListAdd(&context->keyInfoReadCtx.enabledKeyData, (xmlSecPtr)raw_certificate) < 0 ||
        xmlSecPtrListAdd(&context->keyInfoWriteCtx.enabledKeyData, (xmlSecPtr)raw_certificate) <
            0) {
        throw internal_error(ErrorDetail::SIGNATURE_CONTEXT, "xmlsec cannot restrict the key data");
    }
    context->keyInfoReadCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
    context->keyInfoWriteCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
    // Only a reference to the same document. Manifests are not processed.
    context->enabledReferenceUris =
        xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument;
    context->flags |= XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS;
    if (!enable_permitted_transforms(context.get())) {
        throw internal_error(ErrorDetail::SIGNATURE_CONTEXT,
                             "xmlsec cannot enable the permitted algorithms");
    }

    int32_t status = xmlSecDSigCtxVerify(context.get(), signature.raw);
    if (status < 0 || context->status != xmlSecDSigStatusSucceeded) {
        return {.valid = false};
    }

    // xmlsec says valid. Check again what xmlsec used: one reference, to the element.
    XmlsecVerdict verdict = {.valid = true};
    if (xmlSecPtrListGetSize(&context->signedInfoReferences) == 1) {
        xmlSecDSigReferenceCtx *reference = static_cast<xmlSecDSigReferenceCtx *>(
            xmlSecPtrListGetItem(&context->signedInfoReferences, 0));
        if (reference != nullptr) {
            std::string uri;
            if (reference->uri != nullptr) {
                uri = reinterpret_cast<const char *>(reference->uri);
            }
            if (uri.empty()) {
                verdict.reference_correct = position == ElementPosition::ROOT;
            } else {
                verdict.reference_correct = uri == "#" + id;
            }
        }
    }
    return verdict;
}

// ds:KeyInfo is outside ds:SignedInfo: no signature covers it. The process uses only the
// certificate of the issuer, so remove it before xmlsec or the examination sees it. A
// certificate, a key value, a RetrievalMethod or a KeyInfoReference in the message must
// not influence the key choice, and must not make the process read a file or a URL.
// SPECIFICATION.md, section 6.4.2.
static void remove_key_info(xml::Node signature) {
    for (xml::Node child : signature.children()) {
        if (child.name() == xml::DSIG.KeyInfo) {
            xml::remove_node(child.raw);
        }
    }
}

SignatureResult verify_signature(const SignatureCheck &check) {
    const xml::Node element = check.element;
    const xml::Node signature = check.signature;
    const ElementPosition position = check.position;
    SigningCertificates &certificates = check.certificates;
    // Remove it before each return: an element with a signature that is not valid is
    // removed, and the KeyInfo must not be freed while its IDs are in the document's ID
    // table (or seen by xmlsec).
    remove_key_info(signature);
    std::string id = element.attr("ID").transform(copy_text).value_or("");
    if (id.empty()) {
        // A root can have a whole-document signature with an empty URI and no ID. Any
        // other element needs an ID for its reference.
        if (position != ElementPosition::ROOT) {
            return InvalidSignature{.reason = SignatureReason::NO_ID};
        }
    } else {
        if (id.size() > MAX_SIGNED_ID_BYTES) {
            return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
        }
        // The ID of a signed element is an xs:ID, an NCName. A value outside that lexical
        // space can be normalized by a URI resolver, so it is not permitted. The reference
        // URI is exactly "#" and this ID; see examine_signature.
        if (xmlValidateNCName(BAD_CAST id.c_str(), 0) != 0) {
            return InvalidSignature{.reason = SignatureReason::NOT_PERMITTED};
        }
        // The ID table must resolve this ID to the signed element itself. register_ids
        // registers the ID attributes and refuses duplicates; this is the libxml2
        // resolution check for the element the reference reaches.
        xmlAttr *attribute = xmlGetID(element.raw->doc, BAD_CAST id.c_str());
        if (attribute == nullptr || attribute->parent != element.raw) {
            return InvalidSignature{.reason = SignatureReason::WRONG_REFERENCE};
        }
    }
    SignatureExamination examination = examine_signature(check, id);
    const InvalidSignature *invalid = invalid_examination(examination);
    if (invalid != nullptr) {
        return *invalid;
    }
    const ExaminedSignature &examined = *examined_signature(examination);

    // Find the certificate whose key made the signature value. The value is for the
    // canonical form of ds:SignedInfo, which is small, so this is one fast public key
    // operation for each certificate. xmlsec then verifies all the signature one time, with
    // that certificate: the canonical form and the digest of the signed element, which can
    // be large, are made one time and not one time for each certificate.
    // No SignatureValue gives "": decode_base64 gives nothing for it.
    std::optional<std::string> signature_value = decode_base64(
        signature.find_one_child(xml::DSIG.SignatureValue).value_or(xml::MISSING).all_text());
    if (!signature_value.has_value()) {
        return InvalidSignature{.reason = SignatureReason::NOT_VERIFIED};
    }
    const SignatureValue examined_value = {
        .method = examined.method,
        .value = signature_value.value(),
        .signed_bytes = canonical_signed_info(
            signature.find_child(xml::DSIG.SignedInfo).value_or(xml::MISSING)),
    };
    for (const SigningCertificate &entry : certificates.entries) {
        if (!signature_value_valid(examined_value, entry.certificate)) {
            continue;
        }
        XmlsecVerdict verdict = verify_with(entry.manager.get(), signature, id, position);
        if (!verdict.valid) {
            // The signature value is of this key, and the digest is not that of the
            // element: the element was changed.
            break;
        }
        if (!verdict.reference_correct) {
            return InvalidSignature{.reason = SignatureReason::WRONG_REFERENCE};
        }
        return ValidSignature{
            .method = examined.method,
            .digest = examined.digest,
            .certificate_sha256 = entry.certificate.sha256,
            .coverage = examined.coverage,
        };
    }
    return InvalidSignature{.reason = SignatureReason::NOT_VERIFIED};
}
