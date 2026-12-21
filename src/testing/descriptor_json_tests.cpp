// The C++ tests of the descriptor structs and their JSON form. They call the functions of
// the executable directly, not through JSON-RPC or the command line.
#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <yyjson.h>

#include "../descriptor_forms.hpp"
#include "../descriptor_model.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../json/yy.hpp"
#include "../process.hpp"
#include "../profiles/profiles.hpp"
#include "../publish_common.hpp"
#include "../text.hpp"
#include "descriptor_test_support.hpp"

namespace {

struct DocumentDeleter {
    void operator()(yyjson_doc *document) const {
        yyjson_doc_free(document);
    }
};
using Document = std::unique_ptr<yyjson_doc, DocumentDeleter>;

struct MutableDocumentDeleter {
    void operator()(yyjson_mut_doc *document) const {
        yyjson_mut_doc_free(document);
    }
};
using MutableDocument = std::unique_ptr<yyjson_mut_doc, MutableDocumentDeleter>;

enum class PatchAction {
    ADD,
    REPLACE,
};

// One RFC 6902 patch operation. The path is a JSON pointer. The value is text, an integer,
// or a real number.
struct PatchOperation {
    PatchAction action;
    std::string path;
    std::variant<std::string, int, double> value;
};

// The JSON Patch text of the operations.
std::string patch_text_of(const std::vector<PatchOperation> &patch) {
    MutableDocument document(yyjson_mut_doc_new(nullptr));
    if (document == nullptr) {
        throw std::runtime_error("cannot make a JSON Patch document");
    }
    yyjson_mut_val *operations = yyjson_mut_arr(document.get());
    if (operations == nullptr) {
        throw std::runtime_error("cannot make a JSON Patch document");
    }
    for (const PatchOperation &operation : patch) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(document.get(), operations);
        if (item == nullptr) {
            throw std::runtime_error("cannot make a JSON Patch operation");
        }
        const char *action = operation.action == PatchAction::ADD ? "add" : "replace";
        if (!yyjson_mut_obj_add_str(document.get(), item, "op", action) ||
            !yyjson_mut_obj_add_strncpy(document.get(), item, "path", operation.path.data(),
                                        operation.path.size())) {
            throw std::runtime_error("cannot fill a JSON Patch operation");
        }
        if (const std::string *text = std::get_if<std::string>(&operation.value)) {
            if (!yyjson_mut_obj_add_strncpy(document.get(), item, "value", text->data(),
                                            text->size())) {
                throw std::runtime_error("cannot set a JSON Patch text value");
            }
        } else if (const int *number = std::get_if<int>(&operation.value)) {
            if (!yyjson_mut_obj_add_sint(document.get(), item, "value", *number)) {
                throw std::runtime_error("cannot set a JSON Patch integer value");
            }
        } else {
            const double real = std::get<double>(operation.value);
            if (!yyjson_mut_obj_add_real(document.get(), item, "value", real)) {
                throw std::runtime_error("cannot set a JSON Patch number value");
            }
        }
    }
    yyjson_mut_doc_set_root(document.get(), operations);
    char *written = yyjson_mut_write(document.get(), 0, nullptr);
    if (written == nullptr) {
        throw std::runtime_error("cannot write a JSON Patch");
    }
    std::string text(written);
    std::free(written);
    return text;
}

// The JSON from `json` with `patch` (RFC 6902). A patch that does not apply fails the test.
std::string apply_test_patch(std::string_view json, const std::vector<PatchOperation> &patch) {
    Document source(yyjson_read(json.data(), json.size(), 0));
    if (source == nullptr) {
        throw std::runtime_error("the base JSON is not JSON");
    }
    const std::string patch_text = patch_text_of(patch);
    Document operations(yyjson_read(patch_text.data(), patch_text.size(), 0));
    if (operations == nullptr) {
        throw std::runtime_error("the JSON Patch is not JSON");
    }
    MutableDocument document(yyjson_mut_doc_new(nullptr));
    if (document == nullptr) {
        throw std::runtime_error("cannot make a JSON document");
    }
    yyjson_patch_err error{};
    yyjson_mut_val *result = yyjson_patch(document.get(), yyjson_doc_get_root(source.get()),
                                          yyjson_doc_get_root(operations.get()), &error);
    if (result == nullptr) {
        throw std::runtime_error(std::format("the JSON Patch does not apply: {}",
                                             error.msg == nullptr ? "unknown" : error.msg));
    }
    yyjson_mut_doc_set_root(document.get(), result);
    char *written = yyjson_mut_write(document.get(), 0, nullptr);
    if (written == nullptr) {
        throw std::runtime_error("cannot write the patched JSON");
    }
    std::string text(written);
    std::free(written);
    return text;
}

} // namespace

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
        struct InvalidTextCase {
            std::string name;
            std::string text;
            std::string code;
        };
        const std::vector<InvalidTextCase> invalid_text = {
            {"trailing data", base + "{}", "descriptor-JSON-01"},
            {"a comment", R"JSON({/* a comment */})JSON", "descriptor-JSON-01"},
            {"a byte order mark", "\xEF\xBB\xBF" + base, "descriptor-JSON-01"},
            {"a member two times",
             R"JSON({"document": "saml-glovebox-descriptor", "document": "saml-glovebox-descriptor"})JSON",
             "descriptor-JSON-01"},
        };
        for (const InvalidTextCase &row : invalid_text) {
            const std::string case_name = std::format("descriptor JSON refuses {}", row.name);
            SUBCASE(case_name.c_str()) {
                CHECK_EQ(decode_error_code(row.text), row.code);
            }
        }
        struct InvalidPatchCase {
            std::string name;
            std::vector<PatchOperation> patch;
            std::string code;
        };
        const std::vector<InvalidPatchCase> invalid_patch = {
            {"a decimal version",
             {{.action = PatchAction::REPLACE, .path = "/version", .value = 1.0}},
             "descriptor-JSON-02"},
            {"a decimal default index",
             {{.action = PatchAction::REPLACE,
               .path = "/assertion_consumer_services/default_index",
               .value = 0.0}},
             "descriptor-JSON-02"},
            {"an unknown member",
             {{.action = PatchAction::ADD, .path = "/unknown_member", .value = 1}},
             "descriptor-JSON-02"},
            {"an entity id over 1024 bytes",
             {{.action = PatchAction::REPLACE, .path = "/entity_id", .value = long_entity}},
             "descriptor-ID-01"},
            {"a character that XML cannot have",
             {{.action = PatchAction::REPLACE,
               .path = "/organization/names/0/text",
               .value = fffe}},
             "descriptor-TEXT-02"},
        };
        for (const InvalidPatchCase &row : invalid_patch) {
            const std::string case_name = std::format("descriptor JSON refuses {}", row.name);
            SUBCASE(case_name.c_str()) {
                CHECK_EQ(decode_error_code(apply_test_patch(base, row.patch)), row.code);
            }
        }
    }

    SUBCASE("descriptor rule default index is in the list") {
        const std::vector<PatchOperation> patch = {
            {.action = PatchAction::REPLACE,
             .path = "/assertion_consumer_services/default_index",
             .value = 7},
        };
        const std::vector<std::string> codes =
            rule_problem_codes(apply_test_patch(valid_sp_web_sso_json, patch));
        CHECK(std::ranges::find(codes, "descriptor-INDEX-02") != codes.end());
    }

    SUBCASE("descriptor JSON refuses a number above the integers of 64 bits") {
        const std::vector<PatchOperation> patch = {
            {.action = PatchAction::REPLACE,
             .path = "/assertion_consumer_services/default_index",
             .value = 987654321},
        };
        std::string text = apply_test_patch(valid_sp_web_sso_json, patch);
        const size_t position = text.find("987654321");
        REQUIRE(position != std::string::npos);
        text.replace(position, 9, "18446744073709551615");
        std::string message;
        try {
            (void)json::decode_descriptor(text);
        } catch (const DescriptorError &error) {
            CHECK_EQ(error.problem.code, "descriptor-JSON-02");
            message = error.problem.message;
        }
        // Not a negative number, which yyjson gives for it.
        CHECK(message.contains("the number is out of range"));
    }

    SUBCASE("descriptor JSON error pointer names the array item and the field") {
        const std::vector<PatchOperation> patch = {
            {.action = PatchAction::REPLACE,
             .path = "/assertion_consumer_services/endpoints/1/binding",
             .value = "other"},
        };
        CHECK_EQ(decode_pointer(apply_test_patch(valid_sp_web_sso_json, patch)),
                 std::string("/assertion_consumer_services/endpoints/1/binding"));
    }

    SUBCASE("descriptor JSON error pointer names the item of a union tag") {
        const std::vector<PatchOperation> patch = {
            {.action = PatchAction::REPLACE, .path = "/keys/0/use", .value = "other"},
        };
        CHECK_EQ(decode_pointer(apply_test_patch(valid_sp_web_sso_json, patch)),
                 std::string("/keys/0"));
    }

    SUBCASE("descriptor JSON error pointer does not come from the text of the document") {
        struct PointerCase {
            const char *name;
            const char *json;
            std::vector<PatchOperation> patch;
            const char *pointer;
        };
        const PatchAction add = PatchAction::ADD;
        const PatchAction replace = PatchAction::REPLACE;
        const std::string attributes = "/role_extensions/1/attributes";
        const std::vector<PointerCase> cases = {
            {"a value that names a field",
             valid_sp_web_sso_json,
             {{replace, "/entity_id", "field 'keys': x"}},
             "/entity_id"},
            {"a value that names an unused member",
             valid_sp_web_sso_json,
             {{replace, "/entity_id", "Value named 'keys' not"}},
             "/entity_id"},
            {"a value that names an item",
             valid_sp_web_sso_json,
             {{replace, "/entity_id", "Array item 7: x"}},
             "/entity_id"},
            {"a role that names a field",
             valid_idp_web_sso_json,
             {{replace, "/role", "field 'keys': Array item 0: "}},
             "/role"},
            {"a union word that names a field",
             valid_sp_web_sso_json,
             {{replace, "/keys/0/use", "field 'certificate': "}},
             "/keys/0"},
            {"a union tag that is not a text",
             valid_sp_web_sso_json,
             {{replace, "/keys/0/use", 7}},
             "/keys/0/use"},
            {"an unknown member that names a field",
             valid_sp_web_sso_json,
             {{add, "/field 'keys", "x"}},
             "/field 'keys"},
            {"an unknown member with a quote, a slash and a tilde",
             valid_sp_web_sso_json,
             {{add, "/keys/0/a'b~1c~0d", "x"}},
             "/keys/0/a'b~1c~0d"},
            {"an attribute name that names a field",
             roundtrip_sp_all_members_json,
             {{add, attributes + "/field 'content'", 7}},
             "/role_extensions/1/attributes/field 'content'"},
            {"two attributes with a problem",
             roundtrip_sp_all_members_json,
             {{add, attributes + "/one", 7}, {add, attributes + "/two", 7}},
             "/role_extensions/1/attributes"},
        };
        for (const PointerCase &row : cases) {
            SUBCASE(row.name) {
                CHECK_EQ(decode_pointer(apply_test_patch(row.json, row.patch)),
                         std::string(row.pointer));
            }
        }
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
                const std::vector<PatchOperation> patch = {
                    {.action = PatchAction::REPLACE,
                     .path = "/role_extensions/2/text",
                     .value = value},
                };
                CHECK_EQ(decode_error_code(apply_test_patch(roundtrip_sp_all_members_json, patch)),
                         "descriptor-JSON-02");
            }
        }
    }

    SUBCASE("descriptor JSON and XML accept colon-containing values that are not QNames") {
        const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
        for (const std::string &value :
             {"urn:example:value", "otherprefix:Name", "md: Name", "md:", "http://example.org/a"}) {
            const std::vector<PatchOperation> patch = {
                {.action = PatchAction::REPLACE, .path = "/role_extensions/2/text", .value = value},
            };
            const std::string text = apply_test_patch(roundtrip_sp_all_members_json, patch);
            const SamlDescriptor descriptor = saml_of(json::decode_descriptor(text));
            const SamlDescriptor resolved =
                resolve_descriptor(descriptor, {.path = ".", .name = "the folder"});
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, {profiles::WEB_SSO});
            CHECK(read.descriptor == resolved);
        }
    }

    SUBCASE("descriptor XML round-trip examples are valid") {
        const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
        for (const ValidFixture &fixture : valid_fixtures) {
            const SamlDescriptor descriptor = saml_of(json::decode_descriptor(fixture.json));
            const SamlDescriptor resolved =
                resolve_descriptor(descriptor, {.path = ".", .name = "the folder"});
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

TEST_CASE("the value of an xs:boolean") {
    struct Row {
        const char *text;
        std::optional<bool> value;
    };
    for (const Row &row : std::vector<Row>{{"true", true},
                                           {"1", true},
                                           {" \t\r\ntrue\n", true},
                                           {"false", false},
                                           {" 0 ", false},
                                           {"", std::nullopt},
                                           {"TRUE", std::nullopt},
                                           {"01", std::nullopt},
                                           {"true false", std::nullopt}}) {
        CAPTURE(row.text);
        CHECK(boolean_of(row.text) == row.value);
    }
}

TEST_CASE("a JSON integer") {
    struct Row {
        const char *text;
        std::optional<int64_t> value;
    };
    for (const Row &row : std::vector<Row>{{"0", 0},
                                           {"-1", -1},
                                           {"9223372036854775807", INT64_MAX},
                                           {"-9223372036854775808", INT64_MIN},
                                           {"9223372036854775808", std::nullopt},
                                           {"18446744073709551615", std::nullopt},
                                           {"1.0", std::nullopt},
                                           {"\"1\"", std::nullopt}}) {
        CAPTURE(row.text);
        json::Doc document = json::read_document(row.text);
        CHECK(json::integer_of(yyjson_doc_get_root(document.get())) == row.value);
    }
}

TEST_CASE("the entity ID that a profile permits") {
    const std::string longest = "https://" + std::string(248, 'a');
    struct Row {
        std::string entity_id;
        bool saml2int;
        bool eidas;
    };
    for (const Row &row : std::vector<Row>{{"https://sp.example.org/sp", true, true},
                                           {longest, true, true},
                                           {longest + "a", false, true},
                                           {"urn:example:sp", true, false},
                                           {"http://sp.example.org/sp", true, false},
                                           {"sp.example.org", false, false}}) {
        CAPTURE(row.entity_id);
        CHECK(profiles::permits_entity_id(profiles::WEB_SSO, row.entity_id));
        CHECK_EQ(profiles::permits_entity_id(profiles::SAML2INT, row.entity_id), row.saml2int);
        CHECK_EQ(profiles::permits_entity_id(profiles::EIDAS, row.entity_id), row.eidas);
    }
}

// The two rules of a logo are different: is_logo_url is the pattern of the descriptor, and
// logo_path_text is for the image that the host of a publication converts.
TEST_CASE("the logo of a descriptor and the logo of a publication") {
    struct Row {
        const char *text;
        bool descriptor;
        bool publication;
    };
    for (const Row &row : std::vector<Row>{{"https://example.org/logo.svg", true, true},
                                           {"data:image/png;base64,QUJD", true, true},
                                           {"data:image/svg+xml;base64,QUJD", false, true},
                                           {"data:image/png;base64,QU JD", false, true},
                                           {"data:image/png,QUJD", true, false},
                                           {"ftp://example.org/logo.png", false, false}}) {
        CAPTURE(row.text);
        CHECK_EQ(is_logo_url(row.text), row.descriptor);
        CHECK_EQ(logo_path_text(row.text).has_value(), row.publication);
    }
}
