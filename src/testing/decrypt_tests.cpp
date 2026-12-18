// The C++ tests of the decryption contract and of the atomic replacement of decrypted
// content: a failed decryption, or an insertion that cannot register its IDs, leaves the
// document as it was.
#include <doctest/doctest.h>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

#include "../build.hpp"
#include "../decrypt.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../xml/names.hpp"
#include "../xml/xml.hpp"
#include "signature_support.hpp"

TEST_CASE("decryption contract") {
    static const char failed_encrypted_assertion[] = {
#embed "fixtures/decrypt/failed_encrypted_assertion.xml" suffix(, '\0')
    };
    static const char nested_encrypted_key[] = {
#embed "fixtures/decrypt/nested_encrypted_key.xml" suffix(, '\0')
    };
    prepare_signature_environment();
    start_process(fixture_settings(), Mode::SP);

    SUBCASE("a failed decryption leaves the encrypted element as it was") {
        xml::Doc document = xml::parse(failed_encrypted_assertion, MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> encrypted = root.find_child(xml::SAML.EncryptedAssertion);
        CHECK(encrypted.has_value());
        if (!encrypted.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xml::Counts counts;
        int64_t key_operations = 0;
        const bool decrypted = decrypt_element(encrypted.value(), counts, key_operations,
                                               process_state().decryption, {.limits = Limits{}});
        CHECK(!decrypted);
        CHECK_EQ(serialize(document.get()), before);
    }

    SUBCASE("an encrypted key in an encrypted key is refused before the sanitizing") {
        // The sanitizing removes the ds:KeyInfo of the outer key, and the inner key with
        // it: the examination must refuse the element first.
        xml::Doc document = xml::parse(nested_encrypted_key, MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> encrypted = root.find_child(xml::SAML.EncryptedAssertion);
        CHECK(encrypted.has_value());
        if (!encrypted.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xml::Counts counts;
        int64_t key_operations = 0;
        const bool decrypted = decrypt_element(encrypted.value(), counts, key_operations,
                                               process_state().decryption, {.limits = Limits{}});
        CHECK(!decrypted);
        CHECK_EQ(key_operations, 0);
        CHECK_EQ(serialize(document.get()), before);
    }

    SUBCASE("a replacement with a duplicate ID leaves the tree as it was") {
        xml::Doc document =
            xml::parse("<root ID=\"_x\"><target/></root>", MAX_MESSAGE_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> target = root.find_child({"target"});
        CHECK(target.has_value());
        if (!target.has_value()) {
            return;
        }
        const std::string before = serialize(document.get());
        xmlNode *replacement =
            xmlNewDocNode(document.get(), nullptr, BAD_CAST "replacement", nullptr);
        if (replacement == nullptr) {
            throw std::runtime_error("cannot make the replacement element");
        }
        if (xmlNewProp(replacement, BAD_CAST "ID", BAD_CAST "_x") == nullptr) {
            xmlFreeNode(replacement);
            throw std::runtime_error("cannot make the replacement ID");
        }
        xml::DetachedNodes content(replacement);
        bool refused = false;
        try {
            xml::replace_with_content(target.value().raw, std::move(content));
        } catch (const Refusal &refusal) {
            refused = true;
            CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
            CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), "duplicate_id");
        }
        CHECK(refused);
        CHECK_EQ(serialize(document.get()), before);
    }
}
