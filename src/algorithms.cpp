#include "algorithms.hpp"

const std::vector<SignatureMethod> ALL_SIGNATURE_METHODS = {
    SignatureMethod::RSA_SHA1,       SignatureMethod::RSA_SHA224,
    SignatureMethod::RSA_SHA256,     SignatureMethod::RSA_SHA384,
    SignatureMethod::RSA_SHA512,     SignatureMethod::RSA_PSS_SHA256,
    SignatureMethod::RSA_PSS_SHA384, SignatureMethod::RSA_PSS_SHA512,
    SignatureMethod::ECDSA_SHA1,     SignatureMethod::ECDSA_SHA224,
    SignatureMethod::ECDSA_SHA256,   SignatureMethod::ECDSA_SHA384,
    SignatureMethod::ECDSA_SHA512,
};

std::string_view signature_method_uri(SignatureMethod method) {
    // The compiler stops if an algorithm has no `case` here.
    switch (method) {
    case SignatureMethod::RSA_SHA1:
        return "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    case SignatureMethod::RSA_SHA224:
        return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224";
    case SignatureMethod::RSA_SHA256:
        return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    case SignatureMethod::RSA_SHA384:
        return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    case SignatureMethod::RSA_SHA512:
        return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    case SignatureMethod::RSA_PSS_SHA256:
        return "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
    case SignatureMethod::RSA_PSS_SHA384:
        return "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
    case SignatureMethod::RSA_PSS_SHA512:
        return "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";
    case SignatureMethod::ECDSA_SHA1:
        return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1";
    case SignatureMethod::ECDSA_SHA224:
        return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224";
    case SignatureMethod::ECDSA_SHA256:
        return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    case SignatureMethod::ECDSA_SHA384:
        return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    case SignatureMethod::ECDSA_SHA512:
        return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
    }
    return "";
}

std::optional<SignatureMethod> signature_method_from_uri(std::string_view uri) {
    // An algorithm that is not in ALL_SIGNATURE_METHODS is not found: a mistake in that
    // list refuses a correct algorithm, and never permits a different one.
    for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
        if (uri == signature_method_uri(method)) {
            return method;
        }
    }
    return std::nullopt;
}

std::string_view signature_method_word(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_SHA1:
        return "rsa-sha1";
    case SignatureMethod::RSA_SHA224:
        return "rsa-sha224";
    case SignatureMethod::RSA_SHA256:
        return "rsa-sha256";
    case SignatureMethod::RSA_SHA384:
        return "rsa-sha384";
    case SignatureMethod::RSA_SHA512:
        return "rsa-sha512";
    case SignatureMethod::RSA_PSS_SHA256:
        return "rsa-pss-sha256";
    case SignatureMethod::RSA_PSS_SHA384:
        return "rsa-pss-sha384";
    case SignatureMethod::RSA_PSS_SHA512:
        return "rsa-pss-sha512";
    case SignatureMethod::ECDSA_SHA1:
        return "ecdsa-sha1";
    case SignatureMethod::ECDSA_SHA224:
        return "ecdsa-sha224";
    case SignatureMethod::ECDSA_SHA256:
        return "ecdsa-sha256";
    case SignatureMethod::ECDSA_SHA384:
        return "ecdsa-sha384";
    case SignatureMethod::ECDSA_SHA512:
        return "ecdsa-sha512";
    }
    return "";
}

std::optional<SignatureMethod> signature_method_from_word(std::string_view word) {
    for (SignatureMethod method : ALL_SIGNATURE_METHODS) {
        if (word == signature_method_word(method)) {
            return method;
        }
    }
    return std::nullopt;
}

bool signature_method_is_elliptic(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::RSA_SHA256:
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::RSA_PSS_SHA256:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::RSA_PSS_SHA512:
        return false;
    case SignatureMethod::ECDSA_SHA1:
    case SignatureMethod::ECDSA_SHA224:
    case SignatureMethod::ECDSA_SHA256:
    case SignatureMethod::ECDSA_SHA384:
    case SignatureMethod::ECDSA_SHA512:
        return true;
    }
    return false;
}

bool signature_method_is_pss(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_PSS_SHA256:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::RSA_PSS_SHA512:
        return true;
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::RSA_SHA256:
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::ECDSA_SHA1:
    case SignatureMethod::ECDSA_SHA224:
    case SignatureMethod::ECDSA_SHA256:
    case SignatureMethod::ECDSA_SHA384:
    case SignatureMethod::ECDSA_SHA512:
        return false;
    }
    return false;
}

const std::vector<DigestMethod> ALL_DIGEST_METHODS = {
    DigestMethod::SHA1,   DigestMethod::SHA224, DigestMethod::SHA256,
    DigestMethod::SHA384, DigestMethod::SHA512,
};

std::string_view digest_method_uri(DigestMethod method) {
    switch (method) {
    case DigestMethod::SHA1:
        return "http://www.w3.org/2000/09/xmldsig#sha1";
    case DigestMethod::SHA224:
        return "http://www.w3.org/2001/04/xmldsig-more#sha224";
    case DigestMethod::SHA256:
        return "http://www.w3.org/2001/04/xmlenc#sha256";
    case DigestMethod::SHA384:
        return "http://www.w3.org/2001/04/xmldsig-more#sha384";
    case DigestMethod::SHA512:
        return "http://www.w3.org/2001/04/xmlenc#sha512";
    }
    return "";
}

std::optional<DigestMethod> digest_method_from_uri(std::string_view uri) {
    for (DigestMethod method : ALL_DIGEST_METHODS) {
        if (uri == digest_method_uri(method)) {
            return method;
        }
    }
    return std::nullopt;
}

std::string_view digest_method_word(DigestMethod method) {
    switch (method) {
    case DigestMethod::SHA1:
        return "sha1";
    case DigestMethod::SHA224:
        return "sha224";
    case DigestMethod::SHA256:
        return "sha256";
    case DigestMethod::SHA384:
        return "sha384";
    case DigestMethod::SHA512:
        return "sha512";
    }
    return "";
}

std::optional<DigestMethod> digest_method_from_word(std::string_view word) {
    for (DigestMethod method : ALL_DIGEST_METHODS) {
        if (word == digest_method_word(method)) {
            return method;
        }
    }
    return std::nullopt;
}

std::optional<CanonicalizationMethod> canonicalization_method_from_uri(std::string_view uri) {
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#") {
        return CanonicalizationMethod::EXCLUSIVE;
    }
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#WithComments") {
        return CanonicalizationMethod::EXCLUSIVE_WITH_COMMENTS;
    }
    return std::nullopt;
}

std::optional<ReferenceTransform> reference_transform_from_uri(std::string_view uri) {
    if (uri == "http://www.w3.org/2000/09/xmldsig#enveloped-signature") {
        return ReferenceTransform::ENVELOPED_SIGNATURE;
    }
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#") {
        return ReferenceTransform::EXCLUSIVE_CANONICALIZATION;
    }
    if (uri == "http://www.w3.org/2001/10/xml-exc-c14n#WithComments") {
        return ReferenceTransform::EXCLUSIVE_CANONICALIZATION_WITH_COMMENTS;
    }
    return std::nullopt;
}

const std::vector<EncryptionMethod> ALL_ENCRYPTION_METHODS = {
    EncryptionMethod::AES128_CBC,     EncryptionMethod::AES192_CBC, EncryptionMethod::AES256_CBC,
    EncryptionMethod::AES128_GCM,     EncryptionMethod::AES192_GCM, EncryptionMethod::AES256_GCM,
    EncryptionMethod::TRIPLE_DES_CBC,
};

std::string_view encryption_method_uri(EncryptionMethod method) {
    switch (method) {
    case EncryptionMethod::AES128_CBC:
        return "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
    case EncryptionMethod::AES192_CBC:
        return "http://www.w3.org/2001/04/xmlenc#aes192-cbc";
    case EncryptionMethod::AES256_CBC:
        return "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
    case EncryptionMethod::AES128_GCM:
        return "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    case EncryptionMethod::AES192_GCM:
        return "http://www.w3.org/2009/xmlenc11#aes192-gcm";
    case EncryptionMethod::AES256_GCM:
        return "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    case EncryptionMethod::TRIPLE_DES_CBC:
        return "http://www.w3.org/2001/04/xmlenc#tripledes-cbc";
    }
    return "";
}

std::optional<EncryptionMethod> encryption_method_from_uri(std::string_view uri) {
    for (EncryptionMethod method : ALL_ENCRYPTION_METHODS) {
        if (uri == encryption_method_uri(method)) {
            return method;
        }
    }
    return std::nullopt;
}

std::string_view encryption_method_word(EncryptionMethod method) {
    switch (method) {
    case EncryptionMethod::AES128_CBC:
        return "aes128-cbc";
    case EncryptionMethod::AES192_CBC:
        return "aes192-cbc";
    case EncryptionMethod::AES256_CBC:
        return "aes256-cbc";
    case EncryptionMethod::AES128_GCM:
        return "aes128-gcm";
    case EncryptionMethod::AES192_GCM:
        return "aes192-gcm";
    case EncryptionMethod::AES256_GCM:
        return "aes256-gcm";
    case EncryptionMethod::TRIPLE_DES_CBC:
        return "tripledes-cbc";
    }
    return "";
}

std::optional<EncryptionMethod> encryption_method_from_word(std::string_view word) {
    for (EncryptionMethod method : ALL_ENCRYPTION_METHODS) {
        if (word == encryption_method_word(method)) {
            return method;
        }
    }
    return std::nullopt;
}

std::optional<KeyTransportMethod> key_transport_method_from_uri(std::string_view uri) {
    if (uri == "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p") {
        return KeyTransportMethod::RSA_OAEP_MGF1P;
    }
    if (uri == "http://www.w3.org/2009/xmlenc11#rsa-oaep") {
        return KeyTransportMethod::RSA_OAEP;
    }
    if (uri == "http://www.w3.org/2001/04/xmlenc#rsa-1_5") {
        return KeyTransportMethod::RSA_1_5;
    }
    return std::nullopt;
}

std::optional<KeyWrapMethod> key_wrap_method_from_uri(std::string_view uri) {
    if (uri == "http://www.w3.org/2001/04/xmlenc#kw-aes128") {
        return KeyWrapMethod::AES128;
    }
    if (uri == "http://www.w3.org/2001/04/xmlenc#kw-aes256") {
        return KeyWrapMethod::AES256;
    }
    return std::nullopt;
}

const std::vector<MGFMethod> ALL_MGF_METHODS = {
    MGFMethod::SHA1, MGFMethod::SHA224, MGFMethod::SHA256, MGFMethod::SHA384, MGFMethod::SHA512,
};

std::string_view mgf_method_uri(MGFMethod method) {
    switch (method) {
    case MGFMethod::SHA1:
        return "http://www.w3.org/2009/xmlenc11#mgf1sha1";
    case MGFMethod::SHA224:
        return "http://www.w3.org/2009/xmlenc11#mgf1sha224";
    case MGFMethod::SHA256:
        return "http://www.w3.org/2009/xmlenc11#mgf1sha256";
    case MGFMethod::SHA384:
        return "http://www.w3.org/2009/xmlenc11#mgf1sha384";
    case MGFMethod::SHA512:
        return "http://www.w3.org/2009/xmlenc11#mgf1sha512";
    }
    return "";
}

std::optional<MGFMethod> mgf_method_from_uri(std::string_view uri) {
    for (MGFMethod method : ALL_MGF_METHODS) {
        if (uri == mgf_method_uri(method)) {
            return method;
        }
    }
    return std::nullopt;
}

bool has_text(const std::vector<std::string> &list, const std::string &value) {
    for (const std::string &item : list) {
        if (item == value) {
            return true;
        }
    }
    return false;
}
