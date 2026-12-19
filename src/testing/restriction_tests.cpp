// The restrictions of the settings: the lists of a peer and their contradictions.
#include <doctest/doctest.h>

#include "../restrictions.hpp"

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

TEST_CASE("the word of each key encryption") {
    for (KeyEncryption value : ALL_KEY_ENCRYPTIONS) {
        CHECK_EQ(key_encryption_from_word(key_encryption_word(value)), value);
    }
    CHECK_FALSE(key_encryption_from_word("rsa").has_value());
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
