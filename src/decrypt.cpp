#include "decrypt.hpp"

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <libxml/xmlerror.h>
#include <xmlsec/crypto.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/xmltree.h>

#include "algorithms.hpp"
#include "base64.hpp"
#include "decryption_keys.hpp"
#include "handles.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "refusal.hpp"

// Makes the keys manager of one private key, with the name `name`.
static KeysManager key_manager(const PrivateKey &key, const std::string &name) {
    KeysManager manager(xmlSecKeysMngrCreate());
    if (manager == nullptr || xmlSecCryptoAppDefaultKeysMngrInit(manager.get()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::KEYS_MANAGER,
            .message = "xmlsec cannot make a keys manager",
        };
    }
    XmlSecKey loaded = xmlsec_key(key.pkey);
    if (loaded == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::KEY,
            .message = "xmlsec cannot use a private key",
        };
    }
    if (xmlSecKeySetName(loaded.get(), BAD_CAST name.c_str()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::KEY,
            .message = "xmlsec cannot name a private key",
        };
    }
    if (xmlSecCryptoAppDefaultKeysMngrAdoptKey(manager.get(), loaded.get()) < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::KEY,
            .message = "xmlsec cannot use a private key",
        };
    }
    // The manager owns the key after this line.
    (void)loaded.release();
    return manager;
}

// Each key that has an encryption certificate in the descriptor, and each retired key.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
DecryptionKeys make_decryption_keys(const std::vector<PrivateKey> &private_keys,
                                    const std::vector<PrivateKey> &retired_keys,
                                    const RoleDescriptor &entity) {
    DecryptionKeys keys;
    for (const PrivateKey &key : private_keys) {
        bool for_encryption = false;
        for (const Certificate &certificate : entity.certificates) {
            if (certificate.for_encryption && key_matches_certificate(key, certificate)) {
                for_encryption = true;
            }
        }
        if (for_encryption) {
            std::string name = "key" + std::to_string(keys.keys.size());
            keys.keys.push_back(
                {.manager = key_manager(key, name), .name = name, .bits = key.bits});
        }
    }
    for (const PrivateKey &key : retired_keys) {
        std::string name = "key" + std::to_string(keys.keys.size());
        keys.keys.push_back({.manager = key_manager(key, name), .name = name, .bits = key.bits});
    }
    return keys;
}

bool is_encrypted_element(xml::Node element) {
    xml::Name name = element.name();
    return name == xml::SAML.EncryptedAssertion || name == xml::SAML.EncryptedID ||
           name == xml::SAML.EncryptedAttribute || name == xml::SAMLP.NewEncryptedID;
}

// The elements that an encrypted element can have, for encrypted data with an encrypted
// key. xenc:CipherReference and ds:Transforms are not in the list: they make xmlsec get
// data from a different place, with work that has no limit.
static const std::vector<xml::Name> PERMITTED_IN_ENCRYPTED = {
    xml::XENC.EncryptedData,     xml::XENC.EncryptedKey,
    xml::XENC.EncryptionMethod,  xml::XENC.CipherData,
    xml::XENC.CipherValue,       xml::XENC.KeySize,
    xml::XENC.OAEPparams,        xml::XENC.ReferenceList,
    xml::XENC.DataReference,     xml::XENC.KeyReference,
    xml::XENC.CarriedKeyName,    xml::XENC11.MGF,
    xml::XENC.AgreementMethod,   xml::XENC.OriginatorKeyInfo,
    xml::XENC.RecipientKeyInfo,  xml::XENC11.KeyDerivationMethod,
    xml::XENC11.ConcatKDFParams, xml::DSIG11.ECKeyValue,
    xml::DSIG11.NamedCurve,      xml::DSIG11.PublicKey,
    xml::DSIG.KeyInfo,           xml::DSIG.KeyName,
    xml::DSIG.X509Data,          xml::DSIG.X509Certificate,
    xml::DSIG.X509SubjectName,   xml::DSIG.X509IssuerSerial,
    xml::DSIG.X509IssuerName,    xml::DSIG.X509SerialNumber,
    xml::DSIG.X509SKI,           xml::DSIG.DigestMethod,
    xml::DSIG.KeyValue,          xml::DSIG.RSAKeyValue,
    xml::DSIG.Modulus,           xml::DSIG.Exponent,
    xml::DSIG.RetrievalMethod,
};

static bool digest_is_eidas(DigestMethod digest);

// The coordinate length in bytes of the named curves that the process permits for ECDH-ES:
// NIST P-256, P-384 and P-521. The eIDAS profile requires a named curve of 256 bits or
// more; these are the curves of its list that the process supports.
static std::optional<size_t> ec_coordinate_bytes(std::string_view uri) {
    if (uri == "urn:oid:1.2.840.10045.3.1.7") {
        return 32;
    }
    if (uri == "urn:oid:1.3.132.0.34") {
        return 48;
    }
    if (uri == "urn:oid:1.3.132.0.35") {
        // A P-521 coordinate is 66 bytes, not 65: 521 bits with padding.
        return 66;
    }
    return std::nullopt;
}

// True if `value` is a hexadecimal text of a byte string of not more than
// MAX_KDF_INFO_BYTES bytes.
static bool kdf_info_is_permitted(std::string_view value) {
    if (value.size() % 2 != 0 || value.size() / 2 > static_cast<size_t>(MAX_KDF_INFO_BYTES)) {
        return false;
    }
    for (char character : value) {
        bool digit = character >= '0' && character <= '9';
        bool lower = character >= 'a' && character <= 'f';
        bool upper = character >= 'A' && character <= 'F';
        if (!digit && !lower && !upper) {
            return false;
        }
    }
    return true;
}

// True if `node` is one element with the name `name` and no element children.
static bool one_child_with_name(xml::Node node, const xml::Name &name) {
    return node.count() == 1 && node.find_one_child(name).has_value();
}

// True if each Attribute of the element is one of `allowed`, without a namespace.
static bool only_attributes(xml::Node node, const std::vector<std::string_view> &allowed) {
    for (const ElementAttribute &attribute : node.attributes()) {
        if (attribute.namespace_uri.has_value()) {
            return false;
        }
        bool known = false;
        for (std::string_view name : allowed) {
            if (attribute.name == name) {
                known = true;
            }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}

// True if the content of xenc11:ConcatKDFParams is permitted: one SHA-2 digest of 256 bits
// or longer, and only the hexBinary inputs of the concatenation of the spec.
static bool concat_kdf_params_permitted(xml::Node params) {
    if (!one_child_with_name(params, xml::DSIG.DigestMethod) ||
        !only_attributes(
            params, {"AlgorithmID", "PartyUInfo", "PartyVInfo", "SuppPubInfo", "SuppPrivInfo"})) {
        return false;
    }
    for (const ElementAttribute &attribute : params.attributes()) {
        if (!kdf_info_is_permitted(attribute.value)) {
            return false;
        }
    }
    std::optional<xml::Node> digest_method = params.find_one_child(xml::DSIG.DigestMethod);
    if (!digest_method.has_value() || digest_method.value().count() > 0 ||
        digest_method.value().attributes().size() != 1 ||
        !only_attributes(digest_method.value(), {"Algorithm"})) {
        return false;
    }
    std::optional<DigestMethod> digest =
        digest_method_from_uri(digest_method.value().attr("Algorithm").value_or(""));
    return digest.has_value() && digest_is_eidas(digest.value());
}

// True if ds:KeyValue has one dsig11:ECKeyValue with the named curve and the public point
// of that curve. The point is the uncompressed form: 0x04 and the two coordinates.
static bool ec_key_value_permitted(xml::Node key_value) {
    if (!one_child_with_name(key_value, xml::DSIG11.ECKeyValue) ||
        !key_value.attributes().empty()) {
        return false;
    }
    std::optional<xml::Node> ec_value = key_value.find_child(xml::DSIG11.ECKeyValue);
    if (!ec_value.has_value()) {
        return false;
    }
    xml::Node ec = ec_value.value();
    if (ec.count() != 2 || !ec.attributes().empty()) {
        return false;
    }
    std::optional<xml::Node> curve = ec.find_one_child(xml::DSIG11.NamedCurve);
    std::optional<xml::Node> public_key = ec.find_one_child(xml::DSIG11.PublicKey);
    if (!curve.has_value() || !public_key.has_value() || curve.value().count() > 0 ||
        public_key.value().count() > 0 || curve.value().attributes().size() != 1 ||
        !only_attributes(curve.value(), {"URI"}) || !public_key.value().attributes().empty()) {
        return false;
    }
    std::optional<size_t> coordinate = ec_coordinate_bytes(curve.value().attr("URI").value_or(""));
    std::string public_text = public_key.value().all_text();
    if (public_text.size() > 256) {
        // The longest point of the profile (P-521) is 133 bytes, 180 characters of base64.
        return false;
    }
    std::optional<std::string> point = decode_base64(public_text);
    if (!coordinate.has_value() || !point.has_value() ||
        point.value().size() != 1 + 2 * coordinate.value() ||
        static_cast<uint8_t>(point.value()[0]) != 0x04) {
        return false;
    }
    return true;
}

// True if xenc:OriginatorKeyInfo has one EC public key, with an optional ds:KeyName.
static bool originator_key_info_permitted(xml::Node key_info) {
    if (!key_info.attributes().empty() || key_info.count() > 2 ||
        key_info.count(xml::DSIG.KeyName) > 1 || key_info.count(xml::DSIG.KeyValue) != 1) {
        return false;
    }
    std::optional<xml::Node> key_name = key_info.find_one_child(xml::DSIG.KeyName);
    if (key_name.has_value() &&
        (key_name.value().count() > 0 || !key_name.value().attributes().empty() ||
         key_name.value().all_text().size() > 256)) {
        return false;
    }
    for (xml::Node child : key_info.children()) {
        if (child.name() != xml::DSIG.KeyName && child.name() != xml::DSIG.KeyValue) {
            return false;
        }
    }
    std::optional<xml::Node> key_value = key_info.find_one_child(xml::DSIG.KeyValue);
    if (!key_value.has_value()) {
        return false;
    }
    return ec_key_value_permitted(key_value.value());
}

// True if xenc:RecipientKeyInfo has no child, one ds:KeyName, or one ds:X509Data with one
// certificate. The content is not used to select a key; it is removed before xmlsec.
static bool recipient_key_info_permitted(xml::Node key_info) {
    if (!key_info.attributes().empty() || key_info.count() > 1) {
        return false;
    }
    if (key_info.count() == 0) {
        return true;
    }
    std::optional<xml::Node> key_name = key_info.find_one_child(xml::DSIG.KeyName);
    if (key_name.has_value()) {
        return key_name.value().count() == 0 && key_name.value().attributes().empty() &&
               key_name.value().all_text().size() <= 256;
    }
    std::optional<xml::Node> x509 = key_info.find_one_child(xml::DSIG.X509Data);
    if (!x509.has_value() || x509.value().count() != 1 || !x509.value().attributes().empty() ||
        x509.value().count(xml::DSIG.X509Certificate) != 1) {
        return false;
    }
    std::optional<xml::Node> certificate = x509.value().find_one_child(xml::DSIG.X509Certificate);
    if (!certificate.has_value()) {
        return false;
    }
    return certificate.value().count() == 0 && certificate.value().attributes().empty() &&
           certificate.value().all_text().size() <= 16384 &&
           decode_base64(certificate.value().all_text()).has_value();
}

// True if the xenc:AgreementMethod of an ECDH-ES xenc:EncryptedKey has the shape of the
// eIDAS profile: one ConcatKDF with SHA-2 of 256 bits or longer, one originator EC public
// key of a named curve of the profile, and one recipient key information. A KA-Nonce is not
// supported, and it is refused instead of deriving a key that the sender did not derive.
static bool agreement_method_permitted(xml::Node agreement) {
    if (agreement.count() != 3 || agreement.attributes().size() != 1 ||
        !only_attributes(agreement, {"Algorithm"}) ||
        agreement.attr("Algorithm").value_or("") != "http://www.w3.org/2009/xmlenc11#ECDH-ES") {
        return false;
    }
    std::vector<xml::Node> children;
    for (xml::Node child : agreement.children()) {
        children.push_back(child);
    }
    if (children.size() != 3 || children[0].name() != xml::XENC11.KeyDerivationMethod ||
        children[1].name() != xml::XENC.OriginatorKeyInfo ||
        children[2].name() != xml::XENC.RecipientKeyInfo) {
        return false;
    }
    xml::Node derivation = children[0];
    if (derivation.count() != 1 || derivation.attributes().size() != 1 ||
        !only_attributes(derivation, {"Algorithm"}) ||
        derivation.attr("Algorithm").value_or("") != "http://www.w3.org/2009/xmlenc11#ConcatKDF") {
        return false;
    }
    std::optional<xml::Node> params = derivation.find_one_child(xml::XENC11.ConcatKDFParams);
    if (!params.has_value() || !concat_kdf_params_permitted(params.value())) {
        return false;
    }
    return originator_key_info_permitted(children[1]) && recipient_key_info_permitted(children[2]);
}

// True if an xenc:EncryptedKey with a key wrapping method has the ECDH-ES structure of
// xenc:KeyInfo, and no other part.
static bool ecdh_encrypted_key_permitted(xml::Node key) {
    if (key.count(xml::DSIG.KeyInfo) != 1) {
        return false;
    }
    std::optional<xml::Node> key_info = key.find_one_child(xml::DSIG.KeyInfo);
    if (!key_info.has_value()) {
        return false;
    }
    std::optional<xml::Node> agreement = key_info.value().find_one_child(xml::XENC.AgreementMethod);
    return key_info.value().count() == 1 && key_info.value().attributes().empty() &&
           agreement.has_value() && agreement_method_permitted(agreement.value());
}

// The size in bits of the key of a data encryption method.
static std::optional<int64_t> encryption_key_bits(EncryptionMethod method) {
    switch (method) {
    case EncryptionMethod::AES128_CBC:
    case EncryptionMethod::AES128_GCM:
        return 128;
    case EncryptionMethod::AES192_CBC:
    case EncryptionMethod::AES192_GCM:
        return 192;
    case EncryptionMethod::AES256_CBC:
    case EncryptionMethod::AES256_GCM:
        return 256;
    case EncryptionMethod::TRIPLE_DES_CBC:
        return 192;
    }
    return std::nullopt;
}

// The size in bits of a key wrapping method.
static std::optional<int64_t> key_wrap_bits(KeyWrapMethod method) {
    switch (method) {
    case KeyWrapMethod::AES128:
        return 128;
    case KeyWrapMethod::AES256:
        return 256;
    }
    return std::nullopt;
}

// True if the content of an eIDAS transport uses AES-GCM with 128 or 256 bits, as the
// eIDAS profile requires, and each ECDH key wrap matches the size of that key.
static bool eidas_content_permitted(xml::Node data, const std::vector<KeyWrapMethod> &key_wraps) {
    std::optional<xml::Node> method = data.find_one_child(xml::XENC.EncryptionMethod);
    if (!method.has_value()) {
        return false;
    }
    std::optional<EncryptionMethod> encryption =
        encryption_method_from_uri(method.value().attr("Algorithm").value_or(""));
    if (!encryption.has_value() || (encryption.value() != EncryptionMethod::AES128_GCM &&
                                    encryption.value() != EncryptionMethod::AES256_GCM)) {
        return false;
    }
    std::optional<int64_t> content_bits = encryption_key_bits(encryption.value());
    if (!content_bits.has_value()) {
        return false;
    }
    for (KeyWrapMethod wrap : key_wraps) {
        std::optional<int64_t> wrap_bits = key_wrap_bits(wrap);
        if (!wrap_bits.has_value() || wrap_bits.value() != content_bits.value()) {
            return false;
        }
    }
    return true;
}

// True if ds:DigestMethod is in the ConcatKDF parameters of an ECDH-ES agreement.
static bool digest_method_in_concat_kdf(xml::Node parent) {
    xml::Node derivation = parent.parent();
    xml::Node agreement = derivation.parent();
    xml::Node key_info = agreement.parent();
    xml::Node key = key_info.parent();
    return parent.name() == xml::XENC11.ConcatKDFParams &&
           derivation.name() == xml::XENC11.KeyDerivationMethod &&
           agreement.name() == xml::XENC.AgreementMethod && key_info.name() == xml::DSIG.KeyInfo &&
           key.name() == xml::XENC.EncryptedKey;
}

// True if `name` is in `names`.
static bool has_name(const std::vector<xml::Name> &names, const xml::Name &name) {
    for (const xml::Name &item : names) {
        if (item == name) {
            return true;
        }
    }
    return false;
}

// True if `digest` is an eIDAS hash: SHA-256 or a longer SHA-2 hash. SHA-1 and SHA-224 are
// not in the eIDAS profile.
static bool digest_is_eidas(DigestMethod digest) {
    switch (digest) {
    case DigestMethod::SHA256:
    case DigestMethod::SHA384:
    case DigestMethod::SHA512:
        return true;
    case DigestMethod::SHA1:
    case DigestMethod::SHA224:
        return false;
    }
    return false;
}

// The digest that an MGF1 mask generation uses, or nothing for an unknown algorithm.
static std::optional<DigestMethod> digest_of_mgf(MGFMethod method) {
    switch (method) {
    case MGFMethod::SHA1:
        return DigestMethod::SHA1;
    case MGFMethod::SHA224:
        return DigestMethod::SHA224;
    case MGFMethod::SHA256:
        return DigestMethod::SHA256;
    case MGFMethod::SHA384:
        return DigestMethod::SHA384;
    case MGFMethod::SHA512:
        return DigestMethod::SHA512;
    }
    return std::nullopt;
}

// True if the content of the xenc:EncryptionMethod of an xenc:EncryptedKey is permitted for
// `algorithm`. The eIDAS form of RSA-OAEP names its digest and its MGF, and both are
// SHA-256 or a longer SHA-2 hash; the two must agree. The legacy forms carry no such
// parameters.
static bool key_encryption_method_permitted(xml::Node method, const std::string &algorithm,
                                            profiles::Profile profile) {
    std::optional<KeyTransportMethod> transport = key_transport_method_from_uri(algorithm);
    if (!transport.has_value() || !profiles::permits_key_transport(profile, transport.value())) {
        return false;
    }
    switch (transport.value()) {
    case KeyTransportMethod::RSA_OAEP: {
        if (method.count() != 2) {
            return false;
        }
        std::optional<xml::Node> digest_method = method.find_one_child(xml::DSIG.DigestMethod);
        std::optional<xml::Node> mgf = method.find_one_child(xml::XENC11.MGF);
        if (!digest_method.has_value() || !mgf.has_value() || digest_method.value().count() > 0 ||
            mgf.value().count() > 0) {
            return false;
        }
        std::optional<DigestMethod> digest =
            digest_method_from_uri(digest_method.value().attr("Algorithm").value_or(""));
        std::optional<MGFMethod> mask =
            mgf_method_from_uri(mgf.value().attr("Algorithm").value_or(""));
        if (!digest.has_value() || !mask.has_value() || !digest_is_eidas(digest.value())) {
            return false;
        }
        return digest_of_mgf(mask.value()) == digest;
    }
    case KeyTransportMethod::RSA_OAEP_MGF1P: {
        // The optional label of OAEP is the only child that this form has.
        if (method.count() > 1) {
            return false;
        }
        std::optional<xml::Node> params = method.find_one_child(xml::XENC.OAEPparams);
        return method.count() == 0 || (params.has_value() && params.value().count() == 0);
    }
    case KeyTransportMethod::RSA_1_5:
        return method.count() == 0;
    }
    return false;
}

// What examine_tree found in an encrypted element.
struct EncryptedParts {
    int64_t encrypted_keys = 0;
    // True if an xenc:EncryptedKey agrees a key with ECDH-ES instead of transporting it
    // with RSA.
    bool key_agreement = false;
    // True if an xenc:EncryptedKey uses an eIDAS key transport or key agreement: the
    // xmlenc11#rsa-oaep form, or an ECDH-ES key wrap.
    bool eidas_transport = false;
    // True if an xenc:EncryptedKey uses the xmlenc11#rsa-oaep form, whose RSA key has a
    // minimum size.
    bool eidas_rsa_oaep = false;
    // The key wrapping method of each ECDH-ES encrypted key. The content key size must
    // match each one.
    std::vector<KeyWrapMethod> key_wraps;
    // The Id values of the xenc:EncryptedKey and the xenc:EncryptedData elements.
    std::set<std::string> key_ids;
    std::set<std::string> data_ids;
    // The elements with a reference, which are examined when all the Ids are known.
    std::vector<xml::Node> references;
};

// Examines the elements in `parent`. Returns false if one of them is not permitted. The
// function calls itself for each level: the depth of the document has a limit.
static bool examine_tree(xml::Node parent, EncryptedParts &parts, profiles::Profile profile) {
    for (xml::Node child : parent.children()) {
        xml::Name name = child.name();
        if (!has_name(PERMITTED_IN_ENCRYPTED, name)) {
            return false;
        }

        if (name == xml::XENC.EncryptedKey) {
            parts.encrypted_keys = parts.encrypted_keys + 1;
            if (parts.encrypted_keys > MAX_ENCRYPTED_KEYS ||
                child.count(xml::XENC.EncryptionMethod) != 1) {
                return false;
            }
            std::optional<xml::Node> found_method =
                child.find_one_child(xml::XENC.EncryptionMethod);
            if (!found_method.has_value()) {
                return false;
            }
            xml::Node method = found_method.value();
            std::string key_algorithm = method.attr("Algorithm").transform(copy_text).value_or("");
            std::optional<KeyWrapMethod> key_wrap = key_wrap_method_from_uri(key_algorithm);
            if (key_wrap.has_value()) {
                if (!profiles::permits_key_agreement(profile)) {
                    return false;
                }
                parts.key_agreement = true;
                parts.eidas_transport = true;
                parts.key_wraps.push_back(key_wrap.value());
                if (!ecdh_encrypted_key_permitted(child)) {
                    return false;
                }
            } else if (key_transport_method_from_uri(key_algorithm) ==
                       KeyTransportMethod::RSA_OAEP) {
                parts.eidas_transport = true;
                parts.eidas_rsa_oaep = true;
            }
            parts.key_ids.insert(child.attr("Id").transform(copy_text).value_or(""));
        }
        if (name == xml::XENC.EncryptedData) {
            parts.data_ids.insert(child.attr("Id").transform(copy_text).value_or(""));
        }

        // The algorithm of the data, and the algorithm of the key.
        std::string algorithm = child.attr("Algorithm").transform(copy_text).value_or("");
        if (name == xml::XENC.EncryptionMethod) {
            bool in_key = parent.name() == xml::XENC.EncryptedKey;
            if (in_key && key_wrap_method_from_uri(algorithm).has_value()) {
                // A key wrapping algorithm has no parameters; the parameters are in the
                // AgreementMethod.
                if (child.count() != 0) {
                    return false;
                }
            } else if (in_key && !key_encryption_method_permitted(child, algorithm, profile)) {
                return false;
            }
            if (!in_key) {
                std::optional<EncryptionMethod> encryption = encryption_method_from_uri(algorithm);
                if (!encryption.has_value() ||
                    !profiles::permits_encryption_method(profile, encryption.value())) {
                    return false;
                }
            }
        }
        // The parameters of a key transport are not parameters of the data algorithm, and
        // not of any other element. The digest of an ECDH-ES agreement is in its
        // ConcatKDFParams.
        bool transport_parameters = parent.name() == xml::XENC.EncryptionMethod &&
                                    parent.parent().name() == xml::XENC.EncryptedKey;
        if (name == xml::DSIG.DigestMethod && !transport_parameters &&
            !digest_method_in_concat_kdf(parent)) {
            return false;
        }
        if ((name == xml::XENC11.MGF || name == xml::XENC.OAEPparams) && !transport_parameters) {
            return false;
        }
        if (name == xml::DSIG.RetrievalMethod || name == xml::XENC.DataReference ||
            name == xml::XENC.KeyReference) {
            parts.references.push_back(child);
        }

        if (!examine_tree(child, parts, profile)) {
            return false;
        }
    }
    return true;
}

// True if a reference element has no children and a URI that is "#" and one of `ids`.
static bool reference_permitted(xml::Node reference, const std::set<std::string> &ids) {
    if (reference.count() > 0) {
        return false;
    }
    std::string uri = reference.attr("URI").transform(copy_text).value_or("");
    if (uri.size() < 2 || uri[0] != '#') {
        return false;
    }
    std::string id = uri.substr(1);
    for (char character : id) {
        bool letter =
            (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z');
        bool digit = character >= '0' && character <= '9';
        if (!letter && !digit && character != '_' && character != '-' && character != '.') {
            return false;
        }
    }
    return ids.count(id) > 0;
}

// The shape of an encrypted element: the number of keys and the key transport properties.
struct EncryptedShape {
    int64_t encrypted_keys = 0;
    bool key_agreement = false;
    bool eidas_transport = false;
    bool eidas_rsa_oaep = false;
};

// Examines an encrypted element before xmlsec gets it. Returns true if the element has the
// shape that SAML uses: one xenc:EncryptedData, with encrypted keys that are in the same
// element. Fills `shape` with the number of encrypted keys and the transport properties.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static bool encrypted_permitted(xml::Node element, xml::Node data, profiles::Profile profile,
                                EncryptedShape &shape) {
    // The children of the element: one xenc:EncryptedData, and encrypted keys.
    for (xml::Node child : element.children()) {
        if (child != data && child.name() != xml::XENC.EncryptedKey) {
            return false;
        }
    }

    EncryptedParts parts;
    if (!examine_tree(element, parts, profile)) {
        return false;
    }
    shape.encrypted_keys = parts.encrypted_keys;
    shape.key_agreement = parts.key_agreement;
    shape.eidas_transport = parts.eidas_transport;
    shape.eidas_rsa_oaep = parts.eidas_rsa_oaep;
    // Data with no encrypted key is not for this process.
    if (shape.encrypted_keys == 0) {
        return false;
    }
    // An eIDAS key transport or key agreement follows the eIDAS content encryption
    // rules: AES-GCM with 128 or 256 bits.
    if (shape.eidas_transport && !eidas_content_permitted(data, parts.key_wraps)) {
        return false;
    }

    // Each reference is to an element that is in this encrypted element: xmlsec must not
    // look for a key or for data in a different part of the document.
    for (xml::Node reference : parts.references) {
        if (reference.name() == xml::XENC.DataReference) {
            if (!reference_permitted(reference, parts.data_ids)) {
                return false;
            }
        } else if (!reference_permitted(reference, parts.key_ids)) {
            return false;
        }
    }

    // The ds:KeyInfo of the encrypted data tells where the key is: encrypted keys, or one
    // reference to an encrypted key. A key name or a key value there is not used.
    if (data.count(xml::DSIG.KeyInfo) > 1) {
        return false;
    }
    // With no ds:KeyInfo, the loop runs zero times.
    xml::Node key_info = data.find_child(xml::DSIG.KeyInfo).value_or(xml::MISSING);
    int64_t retrieval_methods = 0;
    for (xml::Node child : key_info.children()) {
        if (child.name() == xml::DSIG.RetrievalMethod) {
            retrieval_methods = retrieval_methods + 1;
        } else if (child.name() != xml::XENC.EncryptedKey) {
            return false;
        }
    }
    return retrieval_methods <= 1;
}

// Removes the ds:KeyInfo of each xenc:EncryptedKey that transports a key with RSA. The key
// comes from the local keys manager; a certificate, key value or reference in the message
// must not select it. The key info is outside the ciphertext, so removing it does not
// change the decryption.
//
// Each xenc:EncryptedKey of the encrypted element, in document order, wherever the message
// put it: beside the data (the Shibboleth form) or in its ds:KeyInfo.
static void collect_encrypted_keys(xml::Node parent, std::vector<xml::Node> &keys) {
    for (xml::Node child : parent.children()) {
        if (child.name() == xml::XENC.EncryptedKey) {
            keys.push_back(child);
        }
        collect_encrypted_keys(child, keys);
    }
}

// An ECDH-ES key needs the xenc:AgreementMethod of its key info: the OriginatorKeyInfo
// there carries the ephemeral public key. The function keeps only that agreement and
// removes the sender's names and certificates. The decryption loop then adds a ds:KeyName
// for the local key that it tries.
static void remove_encrypted_key_key_info(const std::vector<xml::Node> &keys) {
    for (xml::Node key : keys) {
        std::optional<xml::Node> method = key.find_one_child(xml::XENC.EncryptionMethod);
        std::string algorithm =
            method.has_value() ? method.value().attr("Algorithm").transform(copy_text).value_or("")
                               : "";
        if (key_wrap_method_from_uri(algorithm).has_value()) {
            std::optional<xml::Node> key_info = key.find_one_child(xml::DSIG.KeyInfo);
            if (!key_info.has_value()) {
                continue;
            }
            // Only the agreement stays in the key info. Collect the nodes before the
            // removal so the walk sees the original children.
            std::vector<xml::Node> removed;
            for (xml::Node child : key_info.value().children()) {
                if (child.name() != xml::XENC.AgreementMethod) {
                    removed.push_back(child);
                }
            }
            for (xml::Node child : removed) {
                xml::remove_node(child.raw);
            }
            xml::Node agreement = key_info.value().find_child(xml::XENC.AgreementMethod).value();
            // The originator key must come from its ds:KeyValue, not from a name that the
            // sender chose.
            std::optional<xml::Node> originator =
                agreement.find_one_child(xml::XENC.OriginatorKeyInfo);
            if (originator.has_value()) {
                std::vector<xml::Node> names;
                for (xml::Node name : originator.value().children(xml::DSIG.KeyName)) {
                    names.push_back(name);
                }
                for (xml::Node name : names) {
                    xml::remove_node(name.raw);
                }
            }
            // The recipient key comes only from the local keys manager.
            std::optional<xml::Node> recipient =
                agreement.find_one_child(xml::XENC.RecipientKeyInfo);
            if (recipient.has_value()) {
                std::vector<xml::Node> children;
                for (xml::Node child : recipient.value().children()) {
                    children.push_back(child);
                }
                for (xml::Node child : children) {
                    xml::remove_node(child.raw);
                }
            }
            continue;
        }
        while (std::optional<xml::Node> key_info = key.find_child(xml::DSIG.KeyInfo)) {
            xml::remove_node(key_info.value().raw);
        }
    }
}

// Sets the ds:KeyName of each xenc:RecipientKeyInfo to `name`: the local key that the
// process tries. The message has one agreement for each ECDH-ES encrypted key.
static void name_recipient_keys(const std::vector<xml::Node> &keys, const std::string &name) {
    for (xml::Node key : keys) {
        std::optional<xml::Node> key_info = key.find_one_child(xml::DSIG.KeyInfo);
        if (!key_info.has_value()) {
            continue;
        }
        std::optional<xml::Node> agreement =
            key_info.value().find_one_child(xml::XENC.AgreementMethod);
        if (!agreement.has_value()) {
            continue;
        }
        std::optional<xml::Node> recipient =
            agreement.value().find_one_child(xml::XENC.RecipientKeyInfo);
        if (!recipient.has_value()) {
            continue;
        }
        std::vector<xml::Node> children;
        for (xml::Node child : recipient.value().children()) {
            children.push_back(child);
        }
        for (xml::Node child : children) {
            xml::remove_node(child.raw);
        }
        XmlNodeOwner key_name_owner(xmlNewDocNode(recipient.value().raw->doc, nullptr,
                                                  BAD_CAST "KeyName", BAD_CAST name.c_str()));
        if (key_name_owner == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::DECRYPTION,
                .message = "no memory for the recipient key name",
            };
        }
        xmlNode *key_name = key_name_owner.get();
        xmlNs *namespace_uri = xmlSearchNsByHref(recipient.value().raw->doc, recipient.value().raw,
                                                 BAD_CAST xml::NS_DSIG);
        if (namespace_uri == nullptr) {
            namespace_uri = xmlNewNs(key_name, BAD_CAST xml::NS_DSIG, nullptr);
        }
        if (namespace_uri == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::DECRYPTION,
                .message = "no memory for the recipient key name",
            };
        }
        xmlSetNs(key_name, namespace_uri);
        xmlAddChild(recipient.value().raw, key_name_owner.release());
    }
}

// Puts each encrypted key of an encrypted element in the ds:KeyInfo of its encrypted data,
// which is the form that pysaml2 makes. Shibboleth makes a different form: the encrypted
// key is beside the encrypted data, and the ds:KeyInfo has a ds:RetrievalMethod that names
// it. The process changes that form to the first one, so that xmlsec does not follow a
// reference to find a key. encrypted_permitted examined the element before this function.
//
// The change stays if no key decrypts the data. An element that stays encrypted is never
// read again, so the change has no effect on a result.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static void move_keys_into_key_info(xml::Node element, xml::Node data) {
    std::optional<xml::Node> key_info = data.find_one_child(xml::DSIG.KeyInfo);
    if (element.count(xml::XENC.EncryptedKey) == 0 || !key_info.has_value()) {
        return;
    }
    for (xml::Node retrieval : key_info.value().children(xml::DSIG.RetrievalMethod)) {
        xml::remove_node(retrieval.raw);
    }
    for (xml::Node key : element.children(xml::XENC.EncryptedKey)) {
        xmlUnlinkNode(key.raw);
        xmlAddChild(key_info.value().raw, key.raw);
    }
}

// The element that an encrypted element must have after decryption.
static xml::Name decrypted_name(xml::Node element) {
    xml::Name name = element.name();
    if (name == xml::SAML.EncryptedAssertion) {
        return xml::SAML.Assertion;
    }
    if (name == xml::SAML.EncryptedAttribute) {
        return xml::SAML.Attribute;
    }
    if (name == xml::SAMLP.NewEncryptedID) {
        return xml::SAMLP.NewID;
    }
    return xml::SAML.NameID;
}

// True if the element nodes of the list are one element with the name `expected`: the
// element that the encrypted element is for, in its SAML namespace.
static bool is_one_element(xmlNode *first, const xml::Name &expected) {
    std::vector<xml::Node> elements;
    for (xmlNode *node = first; node != nullptr; node = node->next) {
        if (node->type == XML_ELEMENT_NODE) {
            elements.push_back(xml::Node(node));
        }
    }
    return elements.size() == 1 && elements[0].name() == expected;
}

bool decrypt_element(xml::Node element, xml::Counts &counts, int64_t &key_operations,
                     const DecryptionKeys &keys, const Limits &limits, profiles::Profile profile) {
    std::optional<xml::Node> found_data = element.find_one_child(xml::XENC.EncryptedData);
    if (!found_data.has_value()) {
        return false;
    }
    xml::Node data = found_data.value();

    // The element is examined one time, before xmlsec gets it.
    EncryptedShape shape;
    if (!encrypted_permitted(element, data, profile, shape)) {
        return false;
    }

    // Work on a copy of the encrypted element. A failed decryption must leave the element
    // in the document as it was, and the sanitizing below moves and removes nodes. The
    // copy has its own document, with the namespace declarations that are in scope in the
    // original tree, so xmlsec examines the same names and references.
    xml::Doc working_document(xmlNewDoc(BAD_CAST "1.0"));
    if (working_document == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DECRYPTION,
            .message = "no memory for the copy of an encrypted element",
        };
    }
    xmlNode *working_root = xmlDocCopyNode(element.raw, working_document.get(), 1);
    if (working_root == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DECRYPTION,
            .message = "no memory for the copy of an encrypted element",
        };
    }
    xmlDocSetRootElement(working_document.get(), working_root);
    xml::Node working(working_root);
    xml::declare_namespaces_in_scope(element, working);
    xml::register_ids(working_document.get());
    std::optional<xml::Node> working_data = working.find_one_child(xml::XENC.EncryptedData);
    if (!working_data.has_value()) {
        return false;
    }

    // Move keys that the message put beside the data into its KeyInfo, then sanitize each
    // key wherever it is. The collect is after the move, so a moved key is included.
    move_keys_into_key_info(working, working_data.value());
    std::vector<xml::Node> encrypted_key_nodes;
    collect_encrypted_keys(working, encrypted_key_nodes);
    remove_encrypted_key_key_info(encrypted_key_nodes);

    size_t count = keys.keys.size();
    xml::Name expected = decrypted_name(element);
    xml::DetachedNodes content;
    for (size_t tried = 0; tried < count && content == nullptr; tried++) {
        size_t index = (keys.last_used + tried) % count;
        if (shape.eidas_rsa_oaep && keys.keys[index].bits < MIN_EIDAS_RSA_BITS) {
            // The eIDAS xmlenc11#rsa-oaep transport needs a 3072-bit RSA key. A smaller key
            // is not tried, and it does not use a private key operation.
            continue;
        }

        // xmlsec can try the key with each encrypted key of the element: each one is a
        // private key operation, which takes much more time than other work.
        key_operations = key_operations + shape.encrypted_keys;
        if (key_operations > MAX_KEY_OPERATIONS) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::KEY_OPERATIONS,
                .message = "the message needs too many private key operations",
            };
        }

        if (shape.key_agreement) {
            name_recipient_keys(encrypted_key_nodes, keys.keys[index].name);
        }
        EncContext context(xmlSecEncCtxCreate(keys.keys[index].manager.get()));
        if (context == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::ENCRYPTION_CONTEXT,
                .message = "xmlsec cannot make an encryption context",
            };
        }
        context->keyInfoReadCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
        context->keyInfoWriteCtx.flags |= XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH;
        if (shape.key_agreement) {
            // The agreement is inside the xenc:EncryptedKey inside the key info of the
            // data. Only the key data of that structure is enabled.
            context->keyInfoReadCtx.maxEncryptedKeyLevel = 2;
            context->keyInfoWriteCtx.maxEncryptedKeyLevel = 2;
            for (const char *name :
                 {"enc-key", "agreement-method", "key-value", "key-name", "ec"}) {
                xmlSecKeyDataId key_data = xmlSecKeyDataIdListFindByName(
                    xmlSecKeyDataIdsGet(), BAD_CAST name, xmlSecKeyDataUsageAny);
                if (key_data == xmlSecKeyDataIdUnknown ||
                    xmlSecPtrListAdd(&context->keyInfoReadCtx.enabledKeyData, (xmlSecPtr)key_data) <
                        0 ||
                    xmlSecPtrListAdd(&context->keyInfoWriteCtx.enabledKeyData,
                                     (xmlSecPtr)key_data) < 0) {
                    throw Refusal{
                        .reason = ErrorReason::INTERNAL_ERROR,
                        .detail = ErrorDetail::ENCRYPTION_CONTEXT,
                        .message = "xmlsec cannot restrict the key data",
                    };
                }
            }
        }

        // The decrypted data goes to a buffer and not to the document, so that the limits
        // apply before the XML parser reads it. The context owns the buffer.
        xmlSecBuffer *buffer =
            xmlSecEncCtxDecryptToBuffer(context.get(), working_data.value().raw);
        if (buffer == nullptr || context->type == nullptr) {
            continue;
        }
        // Only an element or the content of an element can be put in the document.
        if (xmlStrEqual(context->type, xmlSecTypeEncElement) != 1 &&
            xmlStrEqual(context->type, xmlSecTypeEncContent) != 1) {
            continue;
        }
        // A view of the buffer: a copy would stay in the memory. The context clears the buffer
        // when it is released, also for a key that is not the correct one.
        std::string_view plain = "";
        if (xmlSecBufferGetData(buffer) != nullptr) {
            plain = std::string_view(reinterpret_cast<const char *>(xmlSecBufferGetData(buffer)),
                                     xmlSecBufferGetSize(buffer));
        }

        // Each cause of a failed decryption has the same answer: the element stays
        // encrypted. A key that is not the correct one and changed encrypted data give data
        // that is not XML. If the answer for data that is XML were different, an attacker
        // could find the plain text from many changed messages (SPECIFICATION.md, section
        // 6.7). Thus the data is parsed and examined before it goes into the document, and
        // each refusal here is the same as no key.
        xml::Counts with_plain = counts;
        try {
            xml::DetachedNodes parsed =
                xml::parse_added_content(element.raw, plain, with_plain, limits);
            if (!is_one_element(parsed.get(), expected)) {
                continue;
            }
            content = std::move(parsed);
        } catch (const Refusal &refusal) {
            // A defect of the process is not a cause of the message.
            if (refusal.reason == ErrorReason::INTERNAL_ERROR) {
                throw;
            }
            continue;
        }
        counts = with_plain;
        keys.last_used = index;
    }
    if (content == nullptr) {
        return false;
    }
    // The insertion is part of the same answer as the decryption: replace_with_content
    // registers the IDs before it changes the tree, so a refusal leaves the element as it
    // was. The encrypted keys that were beside the data go with it.
    try {
        xml::replace_with_content(data.raw, std::move(content));
    } catch (const Refusal &refusal) {
        if (refusal.reason == ErrorReason::INTERNAL_ERROR) {
            throw;
        }
        return false;
    }
    std::vector<xml::Node> sibling_keys;
    for (xml::Node key : element.children(xml::XENC.EncryptedKey)) {
        sibling_keys.push_back(key);
    }
    for (xml::Node key : sibling_keys) {
        xml::remove_node(key.raw);
    }
    return true;
}
