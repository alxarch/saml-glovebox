// The restrictions of the settings: the lists of a peer and their contradictions.
#include <doctest/doctest.h>

#include "../restrictions.hpp"
#include "../xml/names.hpp"

TEST_CASE("the restrictions of a peer") {
    RestrictionSelection selection;
    selection.default_restrictions.signature_algorithms = {SignatureMethod::RSA_SHA256};
    selection.default_restrictions.digest_algorithms = {DigestMethod::SHA256};
    selection.peers["https://old.example.org"].signature_algorithms = {SignatureMethod::RSA_SHA1};

    const Restrictions &other = restrictions_for_peer(selection, "https://other.example.org");
    CHECK(restrictions_permit_signature(other, SignatureMethod::RSA_SHA256));
    CHECK_FALSE(restrictions_permit_signature(other, SignatureMethod::RSA_SHA1));
    CHECK_FALSE(restrictions_permit_digest(other, DigestMethod::SHA1));
    // An absent list does not restrict.
    CHECK(restrictions_permit_encryption(other, EncryptionMethod::AES128_CBC));
    CHECK(restrictions_permit_key_transport(other, KeyTransportMethod::RSA_1_5));
    CHECK(restrictions_permit_key_agreement(other));

    // The entry replaces all of the default: the digest list does not stay.
    const Restrictions &old = restrictions_for_peer(selection, "https://old.example.org");
    CHECK(restrictions_permit_signature(old, SignatureMethod::RSA_SHA1));
    CHECK_FALSE(restrictions_permit_signature(old, SignatureMethod::RSA_SHA256));
    CHECK(restrictions_permit_digest(old, DigestMethod::SHA1));
}

TEST_CASE("the restrictions add to the signature policy of a message") {
    struct Row {
        const char *name;
        Restrictions restrictions;
        xml::Name root_name;
        SignaturePolicy policy;
        SignaturePolicy result;
    };
    const Restrictions response = {.signature_policy = SignaturePolicy::RESPONSE};
    const Restrictions assertions = {.signature_policy = SignaturePolicy::ASSERTIONS};
    const Restrictions both = {.signature_policy = SignaturePolicy::BOTH};
    const Restrictions signed_requests = {.require = {RequiredProperty::SIGNED_AUTHN_REQUESTS}};
    const std::vector<Row> rows = {
        {"no rule", {}, xml::SAMLP.Response, SignaturePolicy::EITHER, SignaturePolicy::EITHER},
        {"a stricter rule", response, xml::SAMLP.Response, SignaturePolicy::EITHER,
         SignaturePolicy::RESPONSE},
        {"the same rule", response, xml::SAMLP.Response, SignaturePolicy::RESPONSE,
         SignaturePolicy::RESPONSE},
        {"the two rules together", assertions, xml::SAMLP.Response, SignaturePolicy::RESPONSE,
         SignaturePolicy::BOTH},
        {"the two rules in the other order", response, xml::SAMLP.Response,
         SignaturePolicy::ASSERTIONS, SignaturePolicy::BOTH},
        {"both", both, xml::SAMLP.Response, SignaturePolicy::EITHER, SignaturePolicy::BOTH},
        {"a weaker rule", response, xml::SAMLP.Response, SignaturePolicy::BOTH,
         SignaturePolicy::BOTH},
        {"a logout message", both, xml::SAMLP.LogoutRequest, SignaturePolicy::RESPONSE,
         SignaturePolicy::RESPONSE},
        {"a request with no rule", both, xml::SAMLP.AuthnRequest, SignaturePolicy::OPTIONAL,
         SignaturePolicy::OPTIONAL},
        {"a request that must be signed", signed_requests, xml::SAMLP.AuthnRequest,
         SignaturePolicy::OPTIONAL, SignaturePolicy::RESPONSE},
        {"the rule of a request is not for a response", signed_requests, xml::SAMLP.Response,
         SignaturePolicy::EITHER, SignaturePolicy::EITHER},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        CHECK_EQ(restricted_signature_policy(row.restrictions, row.root_name, row.policy),
                 row.result);
    }
}

TEST_CASE("the rules of another mode") {
    struct Row {
        const char *name;
        Restrictions restrictions;
        std::optional<std::string_view> in_sp;
        std::optional<std::string_view> in_idp;
    };
    const std::vector<Row> rows = {
        {"no rule", {}, std::nullopt, std::nullopt},
        {"a list is for the two modes",
         {.digest_algorithms = {{DigestMethod::SHA256}}},
         std::nullopt,
         std::nullopt},
        {"the signature policy",
         {.signature_policy = SignaturePolicy::RESPONSE},
         std::nullopt,
         "signature_policy"},
        {"the encrypted assertions",
         {.require = {RequiredProperty::ENCRYPTED_ASSERTIONS}},
         std::nullopt,
         "encrypted_assertions"},
        {"the unsolicited responses",
         {.require = {RequiredProperty::SOLICITED_RESPONSES}},
         std::nullopt,
         "solicited_responses"},
        {"the signed requests",
         {.require = {RequiredProperty::SIGNED_AUTHN_REQUESTS}},
         "signed_authn_requests",
         std::nullopt},
        {"a property of each mode",
         {.require = {RequiredProperty::ENCRYPTED_ASSERTIONS,
                      RequiredProperty::SIGNED_AUTHN_REQUESTS}},
         "signed_authn_requests",
         "encrypted_assertions"},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        CHECK_EQ(rule_of_another_mode(row.restrictions, Mode::SP), row.in_sp);
        CHECK_EQ(rule_of_another_mode(row.restrictions, Mode::IDP), row.in_idp);
    }
}

TEST_CASE("the word of each key encryption") {
    for (KeyEncryption value : ALL_KEY_ENCRYPTIONS) {
        CHECK_EQ(key_encryption_from_word(key_encryption_word(value)), value);
    }
    CHECK_FALSE(key_encryption_from_word("rsa").has_value());
}

TEST_CASE("the word of each required property") {
    for (RequiredProperty value : ALL_REQUIRED_PROPERTIES) {
        CHECK_EQ(required_property_from_word(required_property_word(value)), value);
    }
    CHECK_FALSE(required_property_from_word("encrypted").has_value());
}

TEST_CASE("the lists that permit nothing with a profile") {
    struct Row {
        const char *name;
        Restrictions restrictions;
        profiles::Profile profile;
        std::optional<std::string_view> list;
    };
    const std::vector<Row> rows = {
        {"no list", {}, profiles::EIDAS, std::nullopt},
        {"web_sso permits SHA-1",
         {.signature_algorithms = {{SignatureMethod::RSA_SHA1}}},
         profiles::WEB_SSO,
         std::nullopt},
        {"saml2int does not permit SHA-1",
         {.signature_algorithms = {{SignatureMethod::RSA_SHA1}}},
         profiles::SAML2INT,
         "signature_algorithms"},
        {"the digest",
         {.digest_algorithms = {{DigestMethod::SHA1}}},
         profiles::EIDAS,
         "digest_algorithms"},
        {"the data algorithm",
         {.encryption_algorithms = {{EncryptionMethod::AES256_CBC}}},
         profiles::EIDAS,
         "encryption_algorithms"},
        {"the key transport",
         {.key_transport_algorithms = {{KeyEncryption::RSA_1_5}}},
         profiles::EIDAS,
         "key_transport_algorithms"},
        {"ecdh-es with no AES-GCM",
         {.encryption_algorithms = {{EncryptionMethod::AES256_CBC}},
          .key_transport_algorithms = {{KeyEncryption::ECDH_ES}}},
         profiles::WEB_SSO,
         "key_transport_algorithms"},
        {"ecdh-es with AES-GCM",
         {.encryption_algorithms = {{EncryptionMethod::AES256_GCM}},
          .key_transport_algorithms = {{KeyEncryption::ECDH_ES}}},
         profiles::WEB_SSO,
         std::nullopt},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        CHECK_EQ(list_that_excludes_profile(row.restrictions, row.profile), row.list);
    }
}
