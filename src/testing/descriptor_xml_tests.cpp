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
#include "../process.hpp"
#include "../profiles/profiles.hpp"
#include "descriptor_fixtures.hpp"
#include "descriptor_test_support.hpp"
#include "unit_tests.hpp"

void run_descriptor_xml_tests() {
    use_default_limits();
    DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
    const SamlDescriptor descriptor =
        resolve_descriptor(saml_of(json::decode_descriptor(ROUNDTRIP_SP_ALL_MEMBERS_JSON)), ".");
    const std::string base = written_xml(descriptor, issuance);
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

    const std::string prefixes =
        replace_once(replace_once(replace_all(base, "md:", "m:"), "xmlns:md=", "xmlns:m="),
                     "<m:SPSSODescriptor ",
                     "<m:SPSSODescriptor xmlns:other=\"urn:oasis:names:tc:SAML:2.0:metadata\" ");
    const std::string attribute_order =
        replace_once(base,
                     "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                     "AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"true\"",
                     "WantAssertionsSigned=\"true\" AuthnRequestsSigned=\"true\" "
                     "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"");
    const std::string whitespace =
        replace_once(replace_all(base, "><md:", ">\n  <md:"), "</md:Organization>",
                     "<!-- a comment --></md:Organization>");
    const std::string value_forms = replace_once(
        replace_once(
            replace_once(base, "AuthnRequestsSigned=\"true\"", "AuthnRequestsSigned=\" 1 \""),
            "index=\"1\"", "index=\" 1 \""),
        "Location=\"https://sp.example.org/acs/2\"", "Location=\" https://sp.example.org/acs/2 \"");
    const std::string is_default =
        replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                     "Location=\"https://sp.example.org/acs/2\" index=\"1\" isDefault=\"false\"");
    const std::string keywords =
        replace_once(base, "example research+data", " example\n\tresearch+data ");
    const std::string empty_element =
        replace_once(base, "<x1:Flag xmlns:x1=\"https://extension.example.org/ns\"/>",
                     "<x1:Flag xmlns:x1=\"https://extension.example.org/ns\"></x1:Flag>");
    const std::string cdata =
        replace_once(base, "<md:ServiceName xml:lang=\"en\">Example service",
                     "<md:ServiceName xml:lang=\"en\"><![CDATA[Example ]]>&#115;ervice");
    struct Law2Case {
        std::string_view name;
        std::string xml;
    };
    const std::vector<Law2Case> law2 = {
        {"prefixes", prefixes},
        {"attribute order", attribute_order},
        {"white space and comments", whitespace},
        {"value forms", value_forms},
        {"isDefault", is_default},
        {"keywords", keywords},
        {"empty element", empty_element},
        {"CDATA and references", cdata},
    };
    for (const Law2Case &row : law2) {
        run_test("descriptor XML accepts " + std::string(row.name), [&] {
            CHECK(row.xml != base);
            const ReadDescriptor read = read_xml(row.xml, conforms_to);
            const std::string written = written_xml(read.descriptor, read.issuance);
            CHECK_EQ(written, base);
        });
    }

    const size_t role_start = base.find("<md:SPSSODescriptor");
    const size_t role_end =
        base.find("</md:SPSSODescriptor>") + std::string("</md:SPSSODescriptor>").size();
    const std::string role = base.substr(role_start, role_end - role_start);
    const std::string two_roles = base.substr(0, role_end) + role + base.substr(role_end);
    const auto empty_extensions = [&](size_t start) {
        const size_t begin = base.find("<md:Extensions>", start);
        const size_t end = base.find("</md:Extensions>", begin) +
                           std::string("</md:Extensions>").size();
        return base.substr(0, begin) + "<md:Extensions/>" + base.substr(end);
    };
    struct XmlErrorCase {
        std::string_view name;
        std::string xml;
        std::string code;
    };
    const std::vector<XmlErrorCase> cases = {
        {"an unknown element",
         replace_once(base, "<md:NameIDFormat>",
                      "<md:ManageNameIDService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:"
                      "HTTP-POST\" Location=\"https://sp.example.org/m\"/><md:NameIDFormat>"),
         "descriptor-XML-01"},
        {"an unknown attribute",
         replace_once(base, "<md:SPSSODescriptor ", "<md:SPSSODescriptor errorURL=\"https://e/\" "),
         "descriptor-XML-01"},
        {"text in element content",
         replace_once(base, "</md:Organization>", "text</md:Organization>"), "descriptor-XML-01"},
        {"another root", replace_all(base, "md:EntityDescriptor", "md:EntitiesDescriptor"),
         "descriptor-XML-02"},
        {"two roles", two_roles, "descriptor-XML-03"},
        {"another role descriptor",
         replace_once(base, "</md:SPSSODescriptor>",
                      "</md:SPSSODescriptor><md:AttributeAuthorityDescriptor "
                      "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>"),
         "descriptor-XML-03"},
        {"another protocol",
         replace_once(base, "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
                      "protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol "
                      "urn:oasis:names:tc:SAML:1.1:protocol\""),
         "descriptor-XML-03"},
        {"a SOAP endpoint",
         replace_once(base, "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
                      "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"),
         "descriptor-XML-04"},
        {"a key name", replace_once(base, "<ds:KeyInfo>", "<ds:KeyInfo><ds:KeyName>a</ds:KeyName>"),
         "descriptor-XML-05"},
        {"white space around a name",
         replace_once(base, "<md:ServiceName xml:lang=\"en\">Example service",
                      "<md:ServiceName xml:lang=\"en\"> Example service"),
         "descriptor-XML-06"},
        {"a boolean that is not one",
         replace_once(base, "AuthnRequestsSigned=\"true\"", "AuthnRequestsSigned=\"yes\""),
         "descriptor-XML-07"},
        {"a number with a sign",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"+1\""),
         "descriptor-XML-07"},
        {"a time with a fraction",
         replace_once(base, "2030-01-01T00:00:00Z", "2030-01-01T00:00:00.5Z"), "descriptor-XML-07"},
        {"no xml:lang", replace_once(base, "<md:ServiceName xml:lang=\"en\">", "<md:ServiceName>"),
         "descriptor-XML-08"},
        {"xml:space",
         replace_once(base, "<md:Organization>", "<md:Organization xml:space=\"preserve\">"),
         "descriptor-XML-08"},
        {"two defaults",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"1\" isDefault=\"true\""),
         "descriptor-XML-09"},
        {"a QName in a value", replace_once(base, ">four<", ">md:Name<"), "descriptor-XML-12"},
        {"an empty md:Extensions of the entity", empty_extensions(0), "descriptor-XML-01"},
        {"an empty md:Extensions of the role", empty_extensions(role_start),
         "descriptor-XML-01"},
        {"a processing instruction",
         replace_once(base, "<md:Organization>", "<md:Organization><?target data?>"),
         "descriptor-XML-14"},
        {"xsi:nil",
         replace_once(base, "<saml:AttributeValue>", "<saml:AttributeValue xsi:nil=\"true\">"),
         "descriptor-XML-15"},
        {"a rule with a code",
         replace_once(base, "Location=\"https://sp.example.org/acs/2\" index=\"1\"",
                      "Location=\"https://sp.example.org/acs/2\" index=\"0\""),
         "descriptor-XML-16"},
    };
    for (const XmlErrorCase &row : cases) {
        run_test("descriptor XML refuses " + std::string(row.name), [&] {
            CHECK(row.xml != base);
            expect_xml_error(row.xml, row.code, conforms_to);
        });
    }
}
