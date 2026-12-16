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
using Action = XmlMutation::Action;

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
          {{
              .action = Action::INSERT_BEFORE_FRAGMENT,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor/md:NameIDFormat",
              .fragment = R"XML(
                  <md:ManageNameIDService
                      Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                      Location="https://sp.example.org/m"/>
              )XML",
          }},
          "descriptor-XML-01"},
         {"unknown attribute",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
              .name = "errorURL",
              .value = "https://e/",
          }},
          "descriptor-XML-01"},
         {"text in element content",
          {{
              .action = Action::APPEND_TEXT,
              .xpath = "/md:EntityDescriptor/md:Organization",
              .value = "text",
          }},
          "descriptor-XML-01"},
         {"another root",
          {{
              .action = Action::SET_LOCAL_NAME,
              .xpath = "/md:EntityDescriptor",
              .name = "EntitiesDescriptor",
          }},
          "descriptor-XML-02"},
         {"two roles",
          {{
              .action = Action::DUPLICATE,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
          }},
          "descriptor-XML-03"},
         {"another role descriptor",
          {{
              .action = Action::INSERT_AFTER_FRAGMENT,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
              .fragment = R"XML(
                  <md:AttributeAuthorityDescriptor
                      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
              )XML",
          }},
          "descriptor-XML-03"},
         {"another protocol",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
              .name = "protocolSupportEnumeration",
              .value = "urn:oasis:names:tc:SAML:2.0:protocol "
                       "urn:oasis:names:tc:SAML:1.1:protocol",
          }},
          "descriptor-XML-03"},
         {"a SOAP endpoint",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//md:SingleLogoutService)[1]",
              .name = "Binding",
              .value = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP",
          }},
          "descriptor-XML-04"},
         {"a key name",
          {{
              .action = Action::APPEND_FRAGMENT,
              .xpath = "//md:KeyDescriptor/ds:KeyInfo",
              .fragment = R"XML(<ds:KeyName>a</ds:KeyName>)XML",
          }},
          "descriptor-XML-05"},
         {"white space around a name",
          {{
              .action = Action::SET_TEXT,
              .xpath = R"(//md:ServiceName[@xml:lang='en'])",
              .value = " Example service",
          }},
          "descriptor-XML-06"},
         {"a boolean that is not one",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
              .name = "AuthnRequestsSigned",
              .value = "yes",
          }},
          "descriptor-XML-07"},
         {"a number with a sign",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//md:AssertionConsumerService)[2]",
              .name = "index",
              .value = "+1",
          }},
          "descriptor-XML-07"},
         {"a time with a fraction",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "/md:EntityDescriptor",
              .name = "validUntil",
              .value = "2030-01-01T00:00:00.5Z",
          }},
          "descriptor-XML-07"},
         {"no xml:lang",
          {{
              .action = Action::REMOVE_ATTRIBUTE,
              .xpath = "//md:ServiceName",
              .name = "xml:lang",
          }},
          "descriptor-XML-08"},
         {"xml:space",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "/md:EntityDescriptor/md:Organization",
              .name = "xml:space",
              .value = "preserve",
          }},
          "descriptor-XML-08"},
         {"two defaults",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//md:AssertionConsumerService)[2]",
              .name = "isDefault",
              .value = "true",
          }},
          "descriptor-XML-09"},
         {"a QName in a value",
          {{
              .action = Action::SET_TEXT,
              .xpath = "(//ext:L4Text)[1]",
              .value = "md:Name",
          }},
          "descriptor-XML-12"},
         {"an empty md:Extensions of the entity",
          {{
              .action = Action::CLEAR_CHILDREN,
              .xpath = "/md:EntityDescriptor/md:Extensions",
          }},
          "descriptor-XML-01"},
         {"an empty md:Extensions of the role",
          {{
              .action = Action::CLEAR_CHILDREN,
              .xpath = "/md:EntityDescriptor/md:SPSSODescriptor/md:Extensions",
          }},
          "descriptor-XML-01"},
         {"a processing instruction",
          {{
              .action = Action::INSERT_PROCESSING_INSTRUCTION_BEFORE,
              .xpath = "/md:EntityDescriptor/md:Organization/md:OrganizationName",
              .name = "target",
              .value = "data",
          }},
          "descriptor-XML-14"},
         {"xsi:nil",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//saml:AttributeValue)[1]",
              .name = "xsi:nil",
              .value = "true",
          }},
          "descriptor-XML-15"},
         {"a rule with a code",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//md:AssertionConsumerService)[2]",
              .name = "index",
              .value = "0",
          }},
          "descriptor-XML-16"},
         {"value forms",
          {{
               .action = Action::SET_ATTRIBUTE,
               .xpath = "/md:EntityDescriptor/md:SPSSODescriptor",
               .name = "AuthnRequestsSigned",
               .value = " 1 ",
           },
           {
               .action = Action::SET_ATTRIBUTE,
               .xpath = "(//md:AssertionConsumerService)[2]",
               .name = "index",
               .value = " 1 ",
           },
           {
               .action = Action::SET_ATTRIBUTE,
               .xpath = "(//md:AssertionConsumerService)[2]",
               .name = "Location",
               .value = " https://sp.example.org/acs/2 ",
           }},
          {}},
         {"isDefault",
          {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = "(//md:AssertionConsumerService)[2]",
              .name = "isDefault",
              .value = "false",
          }},
          {}},
         {"keywords",
          {{
              .action = Action::SET_TEXT,
              .xpath = R"(//mdui:Keywords[@xml:lang='en'])",
              .value = " example\n\tresearch+data ",
          }},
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
