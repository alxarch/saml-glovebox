// The C++ tests of the descriptor structs and their JSON form. They call the functions of
// the executable directly, not through JSON-RPC or the command line.
#include <doctest/doctest.h>

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../descriptor_forms.hpp"
#include "../descriptor_model.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../process.hpp"
#include "../profiles/profiles.hpp"
#include "descriptor_fixtures.hpp"
#include "descriptor_test_support.hpp"

TEST_CASE("descriptor JSON and XML") {
    const std::vector<ValidFixture> valid_fixtures = {
        {"web_sso sp", VALID_SP_WEB_SSO_JSON, {profiles::WEB_SSO}},
        {"web_sso idp", VALID_IDP_WEB_SSO_JSON, {profiles::WEB_SSO}},
        {"saml2int sp", VALID_SP_SAML2INT_JSON, {profiles::SAML2INT}},
        {"saml2int idp", VALID_IDP_SAML2INT_JSON, {profiles::SAML2INT}},
        {"eidas sp", VALID_SP_EIDAS_JSON, {profiles::EIDAS}},
        {"eidas idp", VALID_IDP_EIDAS_JSON, {profiles::EIDAS}},
        {"saml2int and eidas sp",
         VALID_SP_SAML2INT_EIDAS_JSON,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"saml2int and eidas idp",
         VALID_IDP_SAML2INT_EIDAS_JSON,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"round-trip sp all members", ROUNDTRIP_SP_ALL_MEMBERS_JSON, {profiles::WEB_SSO}},
    };

    SUBCASE("descriptor JSON decode and encode round trip") {
        for (const ValidFixture &fixture : valid_fixtures) {
            const Descriptor descriptor = json::decode_descriptor(fixture.json);
            const SamlDescriptor saml = saml_of(descriptor);
            const std::string encoded = json::encode_descriptor(descriptor);
            const SamlDescriptor again = saml_of(json::decode_descriptor(encoded));
            CHECK(again == saml);
            CHECK_EQ(json::encode_descriptor(Descriptor{again}), encoded);
            CHECK(descriptor_rule_problems(saml).empty());
            CHECK(descriptor_profile_problems(saml).empty());
        }
        const Descriptor descriptor = json::decode_descriptor(ROUNDTRIP_IDP_ALL_MEMBERS_JSON);
        const std::string encoded = json::encode_descriptor(descriptor);
        CHECK(saml_of(json::decode_descriptor(encoded)) == saml_of(descriptor));
    }

    SUBCASE("descriptor JSON refuses malformed documents") {
        const std::string base = VALID_SP_WEB_SSO_JSON;
        std::string long_entity = "https://example.org/";
        for (int number = 0; number < 600; number++) {
            long_entity += "\xC3\xA9";
        }
        const std::string fffe = "\xEF\xBF\xBE";
        const std::vector<std::pair<std::string, std::string>> invalid_json = {
            {"trailing data", base + "{}"},
            {"a comment", replace_once(base, "{", "{/* a comment */")},
            {"a byte order mark", "\xEF\xBB\xBF" + base},
            {"a member two times", replace_once(base, "\"document\": \"saml-glovebox-descriptor\",",
                                                "\"document\": \"saml-glovebox-descriptor\",\n"
                                                "  \"document\": \"saml-glovebox-descriptor\",")},
            {"a decimal version", replace_once(base, "\"version\": 1", "\"version\": 1.0")},
            {"a decimal default index",
             replace_once(base, "\"default_index\": 0", "\"default_index\": 0e0")},
            {"an unknown member", replace_once(base, "\"role\": \"sp\",",
                                               "\"role\": \"sp\",\n"
                                               "  \"unknown_member\": 1,")},
            {"an entity id over 1024 bytes",
             replace_once(base, "\"entity_id\": \"https://sp.example.org/metadata\"",
                          "\"entity_id\": \"" + long_entity + "\"")},
            {"a character that XML cannot have",
             replace_once(base, "\"text\": \"Example University\"", "\"text\": \"" + fffe + "\"")},
        };
        for (const auto &[name, text] : invalid_json) {
            const std::string code =
                name == "an entity id over 1024 bytes"
                    ? "descriptor-ID-01"
                    : (name == "a character that XML cannot have"
                           ? "descriptor-TEXT-02"
                           : (name == "a decimal version" || name == "a decimal default index" ||
                                      name == "an unknown member"
                                  ? "descriptor-JSON-02"
                                  : "descriptor-JSON-01"));
            const std::string case_name = "descriptor JSON refuses " + name;
            SUBCASE(case_name.c_str()) {
                expect_decode_error(text, code);
            }
        }
    }

    SUBCASE("descriptor rule default index is in the list") {
        expect_rule_problem(
            replace_once(VALID_SP_WEB_SSO_JSON, "\"default_index\": 0", "\"default_index\": 7"),
            "descriptor-INDEX-02");
    }

    SUBCASE("descriptor JSON refuses an extension value with a writer prefix") {
        std::vector<std::string> prefixes;
        for (const WriterNamespace &item : descriptor_root_namespaces()) {
            prefixes.push_back(std::string(item.prefix));
        }
        for (std::string_view other : {"samlp", "xenc", "xml", "xmlns", "x9"}) {
            prefixes.push_back(std::string(other));
        }
        for (const std::string &prefix : prefixes) {
            for (const std::string &value : {prefix + ":Name", " " + prefix + ":Name "}) {
                const std::string text =
                    replace_once(ROUNDTRIP_SP_ALL_MEMBERS_JSON, "\"text\": \"level 1 text\"",
                                 "\"text\": \"" + value + "\"");
                expect_decode_error(text, "descriptor-JSON-02");
            }
        }
    }

    SUBCASE("descriptor JSON and XML accept colon-containing values that are not QNames") {
        const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
        for (const std::string &value :
             {"urn:example:value", "otherprefix:Name", "md: Name", "md:", "http://example.org/a"}) {
            const std::string text =
                replace_once(ROUNDTRIP_SP_ALL_MEMBERS_JSON, "\"text\": \"level 1 text\"",
                             "\"text\": \"" + value + "\"");
            const SamlDescriptor descriptor = saml_of(json::decode_descriptor(text));
            const SamlDescriptor resolved = resolve_descriptor(descriptor, ".");
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, {profiles::WEB_SSO});
            CHECK(read.descriptor == resolved);
        }
    }

    SUBCASE("descriptor XML round-trip examples are valid") {
        const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
        for (const ValidFixture &fixture : valid_fixtures) {
            const SamlDescriptor descriptor = saml_of(json::decode_descriptor(fixture.json));
            const SamlDescriptor resolved = resolve_descriptor(descriptor, ".");
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, fixture.profiles);
            CHECK(read.descriptor == resolved);
            CHECK_EQ(read.issuance.valid_until, issuance.valid_until);
            CHECK(!read.issuance.signed_root);
            CHECK(!descriptor_self_problem(xml, resolved, issuance).has_value());
            CHECK_EQ(written_xml(resolved, issuance), xml);
        }
    }
}
