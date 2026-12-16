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
#include "descriptor_test_support.hpp"

static std::string replace_once(std::string text, const std::string &from, const std::string &to) {
    const size_t position = text.find(from);
    if (position != std::string::npos) {
        text.replace(position, from.size(), to);
    }
    return text;
}

static std::string decode_pointer(const std::string &text) {
    try {
        (void)json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        return error.problem.pointer;
    } catch (...) {
        return std::string();
    }
    return std::string();
}

TEST_CASE("descriptor JSON and XML") {
    static const char valid_sp_web_sso_json[] = {
#embed "fixtures/descriptor_web_sso_sp.json" suffix(, '\0')
    };
    static const char valid_idp_web_sso_json[] = {
#embed "fixtures/descriptor_web_sso_idp.json" suffix(, '\0')
    };
    static const char valid_sp_saml2int_json[] = {
#embed "fixtures/descriptor_saml2int_sp.json" suffix(, '\0')
    };
    static const char valid_idp_saml2int_json[] = {
#embed "fixtures/descriptor_saml2int_idp.json" suffix(, '\0')
    };
    static const char valid_sp_eidas_json[] = {
#embed "fixtures/descriptor_eidas_sp.json" suffix(, '\0')
    };
    static const char valid_idp_eidas_json[] = {
#embed "fixtures/descriptor_eidas_idp.json" suffix(, '\0')
    };
    static const char valid_sp_saml2int_eidas_json[] = {
#embed "fixtures/descriptor_saml2int_eidas_sp.json" suffix(, '\0')
    };
    static const char valid_idp_saml2int_eidas_json[] = {
#embed "fixtures/descriptor_saml2int_eidas_idp.json" suffix(, '\0')
    };
    static const char roundtrip_sp_all_members_json[] = {
#embed "fixtures/descriptor_roundtrip_sp_all_members.json" suffix(, '\0')
    };
    static const char roundtrip_idp_all_members_json[] = {
#embed "fixtures/descriptor_roundtrip_idp_all_members.json" suffix(, '\0')
    };
    const std::vector<ValidFixture> valid_fixtures = {
        {"web_sso sp", valid_sp_web_sso_json, {profiles::WEB_SSO}},
        {"web_sso idp", valid_idp_web_sso_json, {profiles::WEB_SSO}},
        {"saml2int sp", valid_sp_saml2int_json, {profiles::SAML2INT}},
        {"saml2int idp", valid_idp_saml2int_json, {profiles::SAML2INT}},
        {"eidas sp", valid_sp_eidas_json, {profiles::EIDAS}},
        {"eidas idp", valid_idp_eidas_json, {profiles::EIDAS}},
        {"saml2int and eidas sp",
         valid_sp_saml2int_eidas_json,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"saml2int and eidas idp",
         valid_idp_saml2int_eidas_json,
         {profiles::SAML2INT, profiles::EIDAS}},
        {"round-trip sp all members", roundtrip_sp_all_members_json, {profiles::WEB_SSO}},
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
        const Descriptor descriptor = json::decode_descriptor(roundtrip_idp_all_members_json);
        const std::string encoded = json::encode_descriptor(descriptor);
        CHECK(saml_of(json::decode_descriptor(encoded)) == saml_of(descriptor));
    }

    SUBCASE("descriptor JSON refuses malformed documents") {
        const std::string base = valid_sp_web_sso_json;
        std::string long_entity = "https://example.org/";
        for (int number = 0; number < 600; number++) {
            long_entity += "\xC3\xA9";
        }
        const std::string fffe = "\xEF\xBF\xBE";
        struct InvalidJsonCase {
            std::string name;
            std::string text;
            std::string code;
        };
        const std::vector<InvalidJsonCase> invalid_json = {
            {"trailing data", base + "{}", "descriptor-JSON-01"},
            {"a comment", replace_once(base, "{", "{/* a comment */"), "descriptor-JSON-01"},
            {"a byte order mark", "\xEF\xBB\xBF" + base, "descriptor-JSON-01"},
            {"a member two times",
             replace_once(base, "\"document\": \"saml-glovebox-descriptor\",",
                          "\"document\": \"saml-glovebox-descriptor\",\n"
                          "  \"document\": \"saml-glovebox-descriptor\","),
             "descriptor-JSON-01"},
            {"a decimal version", replace_once(base, "\"version\": 1", "\"version\": 1.0"),
             "descriptor-JSON-02"},
            {"a decimal default index",
             replace_once(base, "\"default_index\": 0", "\"default_index\": 0e0"),
             "descriptor-JSON-02"},
            {"an unknown member",
             replace_once(base, "\"role\": \"sp\",",
                          "\"role\": \"sp\",\n"
                          "  \"unknown_member\": 1,"),
             "descriptor-JSON-02"},
            {"an entity id over 1024 bytes",
             replace_once(base, "\"entity_id\": \"https://sp.example.org/metadata\"",
                          "\"entity_id\": \"" + long_entity + "\""),
             "descriptor-ID-01"},
            {"a character that XML cannot have",
             replace_once(base, "\"text\": \"Example University\"", "\"text\": \"" + fffe + "\""),
             "descriptor-TEXT-02"},
        };
        for (const InvalidJsonCase &row : invalid_json) {
            const std::string case_name = "descriptor JSON refuses " + row.name;
            SUBCASE(case_name.c_str()) {
                expect_decode_error(row.text, row.code);
            }
        }
    }

    SUBCASE("descriptor rule default index is in the list") {
        expect_rule_problem(
            replace_once(valid_sp_web_sso_json, "\"default_index\": 0", "\"default_index\": 7"),
            "descriptor-INDEX-02");
    }

    SUBCASE("descriptor JSON error pointer names the array item and the field") {
        const std::string base = valid_sp_web_sso_json;
        const std::string text = replace_once(
            base, "\"binding\": \"post\",\n        \"location\": \"https://sp.example.org/acs/2\"",
            "\"binding\": \"other\",\n        \"location\": \"https://sp.example.org/acs/2\"");
        CHECK(text != base);
        CHECK_EQ(decode_pointer(text),
                 std::string("/assertion_consumer_services/endpoints/1/binding"));
    }

    SUBCASE("descriptor JSON error pointer names the item of a union tag") {
        const std::string base = valid_sp_web_sso_json;
        const std::string text =
            replace_once(base, "\"use\": \"signing_and_encryption\"", "\"use\": \"other\"");
        CHECK(text != base);
        CHECK_EQ(decode_pointer(text), std::string("/keys/0"));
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
                    replace_once(roundtrip_sp_all_members_json, "\"text\": \"level 1 text\"",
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
                replace_once(roundtrip_sp_all_members_json, "\"text\": \"level 1 text\"",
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
