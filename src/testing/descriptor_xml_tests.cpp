// The C++ tests of the descriptor XML form and its rules. They call the functions of the
// executable directly, not through JSON-RPC or the command line.
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../descriptor_model.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../profiles/profiles.hpp"
#include "descriptor_fixtures.hpp"
#include "descriptor_test_support.hpp"
#include "descriptor_xml_fixtures.hpp"
#include "unit_tests.hpp"
#include "xml_test_support.hpp"

namespace {
struct DescriptorXmlSubcase {
    std::string_view name;
    std::vector<XmlMutation> mutations;
    // Empty for an accepted document; otherwise the code of the refusal.
    std::string_view error;
};

struct DescriptorXmlCase {
    std::string_view name;
    std::string_view base;
    std::vector<DescriptorXmlSubcase> subcases;
};

const std::vector<DescriptorXmlCase> CASES = {
    {"SP with all members",
     DESCRIPTOR_SP_ALL_MEMBERS,
     {
         {"as written", {}, {}},
         {"unknown element",
          {xpath_insert_before("/md:EntityDescriptor/md:SPSSODescriptor/md:NameIDFormat",
                               DESCRIPTOR_FRAGMENT_MANAGE_NAME_ID_SERVICE)},
          "descriptor-XML-01"},
         {"unknown attribute",
          {xpath_set_attribute("/md:EntityDescriptor/md:SPSSODescriptor", "errorURL",
                               "https://e/")},
          "descriptor-XML-01"},
         {"text in element content",
          {xpath_append_text("/md:EntityDescriptor/md:Organization", "text")},
          "descriptor-XML-01"},
         {"another root",
          {xpath_set_local_name("/md:EntityDescriptor", "EntitiesDescriptor")},
          "descriptor-XML-02"},
         {"two roles",
          {xpath_duplicate("/md:EntityDescriptor/md:SPSSODescriptor")},
          "descriptor-XML-03"},
         {"another role descriptor",
          {xpath_insert_after("/md:EntityDescriptor/md:SPSSODescriptor",
                              DESCRIPTOR_FRAGMENT_ATTRIBUTE_AUTHORITY_DESCRIPTOR)},
          "descriptor-XML-03"},
         {"another protocol",
          {xpath_set_attribute("/md:EntityDescriptor/md:SPSSODescriptor",
                               "protocolSupportEnumeration",
                               "urn:oasis:names:tc:SAML:2.0:protocol "
                               "urn:oasis:names:tc:SAML:1.1:protocol")},
          "descriptor-XML-03"},
         {"a SOAP endpoint",
          {xpath_set_attribute("(//md:SingleLogoutService)[1]", "Binding",
                               "urn:oasis:names:tc:SAML:2.0:bindings:SOAP")},
          "descriptor-XML-04"},
         {"a key name",
          {xpath_append_fragment("//md:KeyDescriptor/ds:KeyInfo", DESCRIPTOR_FRAGMENT_KEY_NAME)},
          "descriptor-XML-05"},
         {"white space around a name",
          {xpath_set_text(R"(//md:ServiceName[@xml:lang='en'])", " Example service")},
          "descriptor-XML-06"},
         {"a boolean that is not one",
          {xpath_set_attribute("/md:EntityDescriptor/md:SPSSODescriptor", "AuthnRequestsSigned",
                               "yes")},
          "descriptor-XML-07"},
         {"a number with a sign",
          {xpath_set_attribute("(//md:AssertionConsumerService)[2]", "index", "+1")},
          "descriptor-XML-07"},
         {"a time with a fraction",
          {xpath_set_attribute("/md:EntityDescriptor", "validUntil", "2030-01-01T00:00:00.5Z")},
          "descriptor-XML-07"},
         {"no xml:lang",
          {xpath_remove_attribute("//md:ServiceName", "xml:lang")},
          "descriptor-XML-08"},
         {"xml:space",
          {xpath_set_attribute("/md:EntityDescriptor/md:Organization", "xml:space", "preserve")},
          "descriptor-XML-08"},
         {"two defaults",
          {xpath_set_attribute("(//md:AssertionConsumerService)[2]", "isDefault", "true")},
          "descriptor-XML-09"},
         {"a QName in a value",
          {xpath_set_text("(//ext:L4Text)[1]", "md:Name")},
          "descriptor-XML-12"},
         {"an empty md:Extensions of the entity",
          {xpath_clear_children("/md:EntityDescriptor/md:Extensions")},
          "descriptor-XML-01"},
         {"an empty md:Extensions of the role",
          {xpath_clear_children("/md:EntityDescriptor/md:SPSSODescriptor/md:Extensions")},
          "descriptor-XML-01"},
         {"a processing instruction",
          {xpath_insert_before("/md:EntityDescriptor/md:Organization/md:OrganizationName",
                               DESCRIPTOR_FRAGMENT_PROCESSING_INSTRUCTION)},
          "descriptor-XML-14"},
         {"xsi:nil",
          {xpath_set_attribute("(//saml:AttributeValue)[1]", "xsi:nil", "true")},
          "descriptor-XML-15"},
         {"a rule with a code",
          {xpath_set_attribute("(//md:AssertionConsumerService)[2]", "index", "0")},
          "descriptor-XML-16"},
         {"value forms",
          {xpath_set_attribute("/md:EntityDescriptor/md:SPSSODescriptor", "AuthnRequestsSigned",
                               " 1 "),
           xpath_set_attribute("(//md:AssertionConsumerService)[2]", "index", " 1 "),
           xpath_set_attribute("(//md:AssertionConsumerService)[2]", "Location",
                               " https://sp.example.org/acs/2 ")},
          {}},
         {"isDefault",
          {xpath_set_attribute("(//md:AssertionConsumerService)[2]", "isDefault", "false")},
          {}},
         {"keywords",
          {xpath_set_text(R"(//mdui:Keywords[@xml:lang='en'])", " example\n\tresearch+data ")},
          {}},
     }},
    {"namespace prefixes", DESCRIPTOR_ACCEPT_PREFIXES, {{"as written", {}, {}}}},
    {"attribute order", DESCRIPTOR_ACCEPT_ATTRIBUTE_ORDER, {{"as written", {}, {}}}},
    {"white space and comments", DESCRIPTOR_ACCEPT_WHITESPACE, {{"as written", {}, {}}}},
    {"empty element", DESCRIPTOR_ACCEPT_EMPTY_ELEMENT, {{"as written", {}, {}}}},
    {"CDATA and references", DESCRIPTOR_ACCEPT_CDATA, {{"as written", {}, {}}}},
};
} // namespace

void run_descriptor_xml_tests() {
    DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
    const std::vector<profiles::Profile> conforms_to = {profiles::WEB_SSO};

    run_test("descriptor XML law 1 for the examples", [&] {
        const std::vector<ValidFixture> examples = {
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
        };
        for (const ValidFixture &example : examples) {
            const SamlDescriptor resolved =
                resolve_descriptor(saml_of(json::decode_descriptor(example.json)), ".");
            const std::string xml = written_xml(resolved, issuance);
            const ReadDescriptor read = read_xml(xml, example.profiles);
            CHECK(read.descriptor == resolved);
            CHECK_EQ(read.issuance.valid_until, issuance.valid_until);
            CHECK(!read.issuance.signed_root);
        }
    });

    const SamlDescriptor canonical_descriptor =
        resolve_descriptor(saml_of(json::decode_descriptor(ROUNDTRIP_SP_ALL_MEMBERS_JSON)), ".");
    const std::string canonical = written_xml(canonical_descriptor, issuance);
    for (const DescriptorXmlCase &test_case : CASES) {
        for (const DescriptorXmlSubcase &subcase : test_case.subcases) {
            run_test(std::string(test_case.name) + " / " + std::string(subcase.name), [&] {
                const std::string xml = mutate_test_xml(test_case.base, subcase.mutations);
                if (!subcase.error.empty()) {
                    expect_xml_error(xml, std::string(subcase.error), conforms_to);
                    return;
                }
                const ReadDescriptor read = read_xml(xml, conforms_to);
                const std::string written = written_xml(read.descriptor, read.issuance);
                CHECK_EQ(written, canonical);
            });
        }
    }
}
