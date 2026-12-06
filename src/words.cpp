#include "words.hpp"

std::string_view role_text(Role role) {
    // The compiler stops if a role has no `case` here.
    switch (role) {
    case Role::SP:
        return "sp";
    case Role::IDP:
        return "idp";
    }
    return "";
}

std::optional<Role> role_from_text(std::string_view text) {
    if (text == "sp") {
        return Role::SP;
    }
    if (text == "idp") {
        return Role::IDP;
    }
    return std::nullopt;
}

std::string_view metadata_trust_text(MetadataTrust trust) {
    switch (trust) {
    case MetadataTrust::SIGNED:
        return "signed";
    case MetadataTrust::SOURCE:
        return "source";
    }
    return "";
}

std::optional<MetadataTrust> metadata_trust_from_text(std::string_view text) {
    if (text == "signed") {
        return MetadataTrust::SIGNED;
    }
    if (text == "source") {
        return MetadataTrust::SOURCE;
    }
    return std::nullopt;
}

std::string_view endpoint_kind_text(EndpointKind kind) {
    switch (kind) {
    case EndpointKind::ASSERTION_CONSUMER_SERVICE:
        return "assertion_consumer_service";
    case EndpointKind::SINGLE_SIGN_ON_SERVICE:
        return "single_sign_on_service";
    case EndpointKind::SINGLE_LOGOUT_SERVICE:
        return "single_logout_service";
    }
    return "";
}

std::string_view response_signing_text(ResponseSign sign) {
    switch (sign) {
    case ResponseSign::BOTH:
        return "both";
    case ResponseSign::ASSERTIONS:
        return "assertions";
    }
    return "";
}

std::optional<ResponseSign> response_signing_from_text(std::string_view text) {
    if (text == "both") {
        return ResponseSign::BOTH;
    }
    if (text == "assertions") {
        return ResponseSign::ASSERTIONS;
    }
    return std::nullopt;
}

std::optional<SignaturePolicy> verification_signature_policy_from_text(std::string_view text) {
    if (text == "response") {
        return SignaturePolicy::RESPONSE;
    }
    if (text == "assertions") {
        return SignaturePolicy::ASSERTIONS;
    }
    if (text == "either") {
        return SignaturePolicy::EITHER;
    }
    if (text == "optional") {
        return SignaturePolicy::OPTIONAL;
    }
    if (text == "both") {
        return SignaturePolicy::BOTH;
    }
    return std::nullopt;
}

std::string_view rsa_padding_text(RsaPadding padding) {
    switch (padding) {
    case RsaPadding::PKCS1:
        return "pkcs1";
    case RsaPadding::PSS:
        return "pss";
    }
    return "";
}

std::optional<RsaPadding> rsa_padding_from_text(std::string_view text) {
    if (text == "pkcs1") {
        return RsaPadding::PKCS1;
    }
    if (text == "pss") {
        return RsaPadding::PSS;
    }
    return std::nullopt;
}

std::string_view signature_policy_text(SignaturePolicy policy) {
    switch (policy) {
    case SignaturePolicy::RESPONSE:
        return "response";
    case SignaturePolicy::ASSERTIONS:
        return "assertions";
    case SignaturePolicy::EITHER:
        return "either";
    case SignaturePolicy::OPTIONAL:
        return "optional";
    case SignaturePolicy::BOTH:
        return "both";
    }
    return "";
}

std::string_view response_encryption_text(EncryptAssertions encryption) {
    switch (encryption) {
    case EncryptAssertions::REQUIRED:
        return "required";
    case EncryptAssertions::IF_SUPPORTED:
        return "if_supported";
    case EncryptAssertions::NEVER:
        return "never";
    }
    return "";
}

std::optional<EncryptAssertions> response_encryption_from_text(std::string_view text) {
    if (text == "required") {
        return EncryptAssertions::REQUIRED;
    }
    if (text == "if_supported") {
        return EncryptAssertions::IF_SUPPORTED;
    }
    if (text == "never") {
        return EncryptAssertions::NEVER;
    }
    return std::nullopt;
}

std::string_view key_transport_text(KeyTransportAlgorithm transport) {
    switch (transport) {
    case KeyTransportAlgorithm::RSA_OAEP_MGF1P:
        return "rsa-oaep-mgf1p";
    case KeyTransportAlgorithm::RSA_OAEP_SHA256:
        return "rsa-oaep-sha256";
    case KeyTransportAlgorithm::ECDH_ES:
        return "ecdh-es";
    }
    return "";
}

std::optional<KeyTransportAlgorithm> key_transport_from_text(std::string_view text) {
    if (text == "rsa-oaep-mgf1p") {
        return KeyTransportAlgorithm::RSA_OAEP_MGF1P;
    }
    if (text == "rsa-oaep-sha256") {
        return KeyTransportAlgorithm::RSA_OAEP_SHA256;
    }
    if (text == "ecdh-es") {
        return KeyTransportAlgorithm::ECDH_ES;
    }
    return std::nullopt;
}

std::string_view encryption_algorithm_text(DataEncryption encryption) {
    switch (encryption) {
    case DataEncryption::AES256_GCM:
        return "aes256-gcm";
    case DataEncryption::AES128_GCM:
        return "aes128-gcm";
    case DataEncryption::AES256_CBC:
        return "aes256-cbc";
    case DataEncryption::AES128_CBC:
        return "aes128-cbc";
    }
    return "";
}

std::optional<DataEncryption> encryption_algorithm_from_text(std::string_view text) {
    if (text == "aes256-gcm") {
        return DataEncryption::AES256_GCM;
    }
    if (text == "aes128-gcm") {
        return DataEncryption::AES128_GCM;
    }
    if (text == "aes256-cbc") {
        return DataEncryption::AES256_CBC;
    }
    if (text == "aes128-cbc") {
        return DataEncryption::AES128_CBC;
    }
    return std::nullopt;
}

std::string_view binding_uri(Binding binding) {
    switch (binding) {
    case Binding::POST:
        return "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    case Binding::REDIRECT:
        return "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    }
    return "";
}

std::optional<Binding> binding_from_uri(std::string_view uri) {
    if (uri == binding_uri(Binding::POST)) {
        return Binding::POST;
    }
    if (uri == binding_uri(Binding::REDIRECT)) {
        return Binding::REDIRECT;
    }
    return std::nullopt;
}

std::string_view binding_text(Binding binding) {
    switch (binding) {
    case Binding::POST:
        return "post";
    case Binding::REDIRECT:
        return "redirect";
    }
    return "";
}

std::optional<Binding> binding_from_text(std::string_view text) {
    if (text == "post") {
        return Binding::POST;
    }
    if (text == "redirect") {
        return Binding::REDIRECT;
    }
    return std::nullopt;
}

std::string_view sp_type_text(SpType type) {
    switch (type) {
    case SpType::PUBLIC:
        return "public";
    case SpType::PRIVATE:
        return "private";
    }
    return "";
}

std::optional<SpType> sp_type_from_text(std::string_view text) {
    if (text == "public") {
        return SpType::PUBLIC;
    }
    if (text == "private") {
        return SpType::PRIVATE;
    }
    return std::nullopt;
}

std::string_view signature_reason_text(SignatureReason reason) {
    switch (reason) {
    case SignatureReason::NOT_VERIFIED:
        return "not_verified";
    case SignatureReason::WRONG_REFERENCE:
        return "wrong_reference";
    case SignatureReason::NO_ID:
        return "no_id";
    case SignatureReason::TWO_SIGNATURES:
        return "two_signatures";
    case SignatureReason::NOT_PERMITTED:
        return "not_permitted";
    case SignatureReason::NOT_SIGNED:
        return "not_signed";
    }
    return "";
}

std::string_view covered_by_text(CoveredBy covered_by) {
    switch (covered_by) {
    case CoveredBy::OWN_SIGNATURE:
        return "own_signature";
    case CoveredBy::RESPONSE_SIGNATURE:
        return "response_signature";
    case CoveredBy::ENCLOSING_ASSERTION:
        return "enclosing_assertion";
    }
    return "";
}

std::string_view comparison_text(Comparison comparison) {
    switch (comparison) {
    case Comparison::EXACT:
        return "exact";
    case Comparison::MINIMUM:
        return "minimum";
    case Comparison::MAXIMUM:
        return "maximum";
    case Comparison::BETTER:
        return "better";
    }
    return "";
}

std::optional<Comparison> comparison_from_text(std::string_view text) {
    if (text == "exact") {
        return Comparison::EXACT;
    }
    if (text == "minimum") {
        return Comparison::MINIMUM;
    }
    if (text == "maximum") {
        return Comparison::MAXIMUM;
    }
    if (text == "better") {
        return Comparison::BETTER;
    }
    return std::nullopt;
}

std::string_view contact_type_text(ContactType type) {
    switch (type) {
    case ContactType::TECHNICAL:
        return "technical";
    case ContactType::SUPPORT:
        return "support";
    case ContactType::ADMINISTRATIVE:
        return "administrative";
    case ContactType::BILLING:
        return "billing";
    case ContactType::OTHER:
        return "other";
    }
    return "";
}

std::optional<ContactType> contact_type_from_text(std::string_view text) {
    for (ContactType type :
         {ContactType::TECHNICAL, ContactType::SUPPORT, ContactType::ADMINISTRATIVE,
          ContactType::BILLING, ContactType::OTHER}) {
        if (text == contact_type_text(type)) {
            return type;
        }
    }
    return std::nullopt;
}

std::string_view xsi_type_name(XsiType type) {
    switch (type) {
    case XsiType::STRING:
        return "string";
    case XsiType::ANY_URI:
        return "anyURI";
    }
    return "";
}

std::optional<XsiType> xsi_type_from_name(std::string_view name) {
    if (name == "string") {
        return XsiType::STRING;
    }
    if (name == "anyURI") {
        return XsiType::ANY_URI;
    }
    return std::nullopt;
}
