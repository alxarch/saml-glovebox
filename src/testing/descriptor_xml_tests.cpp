// The C++ tests of the descriptor XML form and its rules. They call the functions of the
// executable directly, not through JSON-RPC or the command line.
#include <doctest/doctest.h>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../descriptor_model.hpp"
#include "../descriptor_rules.hpp"
#include "../descriptor_xml.hpp"
#include "../json/descriptor.hpp"
#include "../profiles/profiles.hpp"
#include "descriptor_test_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("descriptor XML law 1 for the examples") {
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
    const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
    const std::vector<ValidFixture> examples = {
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
    };
    for (const ValidFixture &example : examples) {
        const SamlDescriptor resolved = resolve_descriptor(
            saml_of(json::decode_descriptor(example.json)), {.path = ".", .name = "the folder"});
        const std::string xml = written_xml(resolved, issuance);
        const ReadDescriptor read = read_xml(xml, example.profiles);
        CHECK(read.descriptor == resolved);
        CHECK_EQ(read.issuance.valid_until, issuance.valid_until);
        CHECK(!read.issuance.signed_root);
    }
}

TEST_CASE("descriptor XML cases") {
    static const char roundtrip_sp_all_members_json[] = {
#embed "fixtures/descriptor_roundtrip_sp_all_members.json" suffix(, '\0')
    };
    static const char descriptor_sp_all_members[] = {
#embed "fixtures/descriptor_xml/sp_all_members.xml" suffix(, '\0')
    };
    static const char descriptor_accept_prefixes[] = {
#embed "fixtures/descriptor_xml/accept_prefixes.xml" suffix(, '\0')
    };
    static const char descriptor_accept_attribute_order[] = {
#embed "fixtures/descriptor_xml/accept_attribute_order.xml" suffix(, '\0')
    };
    static const char descriptor_accept_whitespace[] = {
#embed "fixtures/descriptor_xml/accept_whitespace.xml" suffix(, '\0')
    };
    static const char descriptor_accept_empty_element[] = {
#embed "fixtures/descriptor_xml/accept_empty_element.xml" suffix(, '\0')
    };
    static const char descriptor_accept_cdata[] = {
#embed "fixtures/descriptor_xml/accept_cdata.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    struct DescriptorXmlExpectation {
        // No error: the document is accepted. Otherwise the code of the refusal.
        std::optional<std::string_view> error;
    };

    struct DescriptorXmlCase {
        const char *name;
        std::string_view base;
        std::vector<XmlMutation> mutations;
        DescriptorXmlExpectation expectation;
    };

    static const std::vector<DescriptorXmlCase> cases = {
        {"SP with all members / as written", descriptor_sp_all_members, {}, {}},
        {"SP with all members / unknown element",
         descriptor_sp_all_members,
         {{
             .action = Action::INSERT_BEFORE_FRAGMENT,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor/md:NameIDFormat"},
             .fragment = R"XML(
             <md:ManageNameIDService
                 Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                 Location="https://sp.example.org/m"/>
         )XML",
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / unknown attribute",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
             .name = "errorURL",
             .value = "https://e/",
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / text in element content",
         descriptor_sp_all_members,
         {{
             .action = Action::APPEND_TEXT,
             .xpath = {"/md:EntityDescriptor/md:Organization"},
             .value = "text",
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / another root",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_LOCAL_NAME,
             .xpath = {"/md:EntityDescriptor"},
             .name = "EntitiesDescriptor",
         }},
         {.error = "descriptor-XML-02"}},
        {"SP with all members / two roles",
         descriptor_sp_all_members,
         {{
             .action = Action::DUPLICATE,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
         }},
         {.error = "descriptor-XML-03"}},
        {"SP with all members / another role descriptor",
         descriptor_sp_all_members,
         {{
             .action = Action::INSERT_AFTER_FRAGMENT,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
             .fragment = R"XML(
             <md:AttributeAuthorityDescriptor
                 protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
         )XML",
         }},
         {.error = "descriptor-XML-03"}},
        {"SP with all members / another protocol",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
             .name = "protocolSupportEnumeration",
             .value = "urn:oasis:names:tc:SAML:2.0:protocol "
                      "urn:oasis:names:tc:SAML:1.1:protocol",
         }},
         {.error = "descriptor-XML-03"}},
        {"SP with all members / a SOAP endpoint",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//md:SingleLogoutService)[1]"},
             .name = "Binding",
             .value = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP",
         }},
         {.error = "descriptor-XML-04"}},
        {"SP with all members / a key name",
         descriptor_sp_all_members,
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = {"//md:KeyDescriptor/ds:KeyInfo"},
             .fragment = R"XML(<ds:KeyName>a</ds:KeyName>)XML",
         }},
         {.error = "descriptor-XML-05"}},
        {"SP with all members / white space around a name",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_TEXT,
             .xpath = {R"(//md:ServiceName[@xml:lang='en'])"},
             .value = " Example service",
         }},
         {.error = "descriptor-XML-06"}},
        {"SP with all members / a boolean that is not one",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
             .name = "AuthnRequestsSigned",
             .value = "yes",
         }},
         {.error = "descriptor-XML-07"}},
        {"SP with all members / a number with a sign",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//md:AssertionConsumerService)[2]"},
             .name = "index",
             .value = "+1",
         }},
         {.error = "descriptor-XML-07"}},
        {"SP with all members / a time with a fraction",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor"},
             .name = "validUntil",
             .value = "2030-01-01T00:00:00.5Z",
         }},
         {.error = "descriptor-XML-07"}},
        {"SP with all members / no xml:lang",
         descriptor_sp_all_members,
         {{
             .action = Action::REMOVE_ATTRIBUTE,
             .xpath = {"//md:ServiceName"},
             .name = "xml:lang",
         }},
         {.error = "descriptor-XML-08"}},
        {"SP with all members / xml:space",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor/md:Organization"},
             .name = "xml:space",
             .value = "preserve",
         }},
         {.error = "descriptor-XML-08"}},
        {"SP with all members / two defaults",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//md:AssertionConsumerService)[2]"},
             .name = "isDefault",
             .value = "true",
         }},
         {.error = "descriptor-XML-09"}},
        {"SP with all members / a reserved namespace in an extension",
         descriptor_sp_all_members,
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = {"/md:EntityDescriptor/md:Extensions/ext:Flag"},
             .fragment = R"XML(<md:Company>a</md:Company>)XML",
         }},
         {.error = "descriptor-XML-10"}},
        {"SP with all members / an attribute of a reserved namespace in an extension",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor/md:Extensions/ext:Flag"},
             .name = "md:kind",
             .value = "a",
         }},
         {.error = "descriptor-XML-10"}},
        {"SP with all members / text and elements together in an extension",
         descriptor_sp_all_members,
         {{
             .action = Action::APPEND_TEXT,
             .xpath = {"/md:EntityDescriptor/md:Extensions/ext:Group"},
             .value = "text",
         }},
         {.error = "descriptor-XML-11"}},
        {"SP with all members / an extension of five levels",
         descriptor_sp_all_members,
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = {"/md:EntityDescriptor/md:Extensions/ext:Flag"},
             .fragment = R"XML(<x1:B><x1:C><x1:D><x1:E/></x1:D></x1:C></x1:B>)XML",
         }},
         {.error = "descriptor-XML-13"}},
        {"SP with all members / a long value in an extension",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_TEXT,
             .xpath = {"/md:EntityDescriptor/md:Extensions/ext:Note"},
             .value = std::string(4097, 'a'),
         }},
         {.error = "descriptor-XML-13"}},
        {"SP with all members / a QName in a value",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_TEXT,
             .xpath = {"(//ext:L4Text)[1]"},
             .value = "md:Name",
         }},
         {.error = "descriptor-XML-12"}},
        {"SP with all members / an empty md:Extensions of the entity",
         descriptor_sp_all_members,
         {{
             .action = Action::CLEAR_CHILDREN,
             .xpath = {"/md:EntityDescriptor/md:Extensions"},
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / an empty md:Extensions of the role",
         descriptor_sp_all_members,
         {{
             .action = Action::CLEAR_CHILDREN,
             .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor/md:Extensions"},
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / an empty mdattr:EntityAttributes",
         descriptor_sp_all_members,
         {{
             .action = Action::CLEAR_CHILDREN,
             .xpath = {"//mdattr:EntityAttributes"},
         }},
         {.error = "descriptor-XML-01"}},
        {"SP with all members / a processing instruction",
         descriptor_sp_all_members,
         {{
             .action = Action::INSERT_PROCESSING_INSTRUCTION_BEFORE,
             .xpath = {"/md:EntityDescriptor/md:Organization/md:OrganizationName"},
             .name = "target",
             .value = "data",
         }},
         {.error = "descriptor-XML-14"}},
        {"SP with all members / xsi:nil",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//saml:AttributeValue)[1]"},
             .name = "xsi:nil",
             .value = "true",
         }},
         {.error = "descriptor-XML-15"}},
        {"SP with all members / a rule with a code",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//md:AssertionConsumerService)[2]"},
             .name = "index",
             .value = "0",
         }},
         {.error = "descriptor-XML-16"}},
        {"SP with all members / value forms",
         descriptor_sp_all_members,
         {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor"},
              .name = "AuthnRequestsSigned",
              .value = " 1 ",
          },
          {
              .action = Action::SET_ATTRIBUTE,
              .xpath = {"(//md:AssertionConsumerService)[2]"},
              .name = "index",
              .value = " 1 ",
          },
          {
              .action = Action::SET_ATTRIBUTE,
              .xpath = {"(//md:AssertionConsumerService)[2]"},
              .name = "Location",
              .value = " https://sp.example.org/acs/2 ",
          }},
         {}},
        {"SP with all members / isDefault",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"(//md:AssertionConsumerService)[2]"},
             .name = "isDefault",
             .value = "false",
         }},
         {}},
        {"SP with all members / keywords",
         descriptor_sp_all_members,
         {{
             .action = Action::SET_TEXT,
             .xpath = {R"(//mdui:Keywords[@xml:lang='en'])"},
             .value = " example\n\tresearch+data ",
         }},
         {}},
        {"namespace prefixes / as written", descriptor_accept_prefixes, {}, {}},
        {"attribute order / as written", descriptor_accept_attribute_order, {}, {}},
        {"white space and comments / as written", descriptor_accept_whitespace, {}, {}},
        {"empty element / as written", descriptor_accept_empty_element, {}, {}},
        {"CDATA and references / as written", descriptor_accept_cdata, {}, {}},
    };

    const DescriptorIssuance issuance = {.valid_until = "2030-01-01T00:00:00Z"};
    const std::vector<profiles::Profile> conforms_to = {profiles::WEB_SSO};
    const SamlDescriptor canonical_descriptor =
        resolve_descriptor(saml_of(json::decode_descriptor(roundtrip_sp_all_members_json)),
                           {.path = ".", .name = "the folder"});
    const std::string canonical = written_xml(canonical_descriptor, issuance);

    for (const DescriptorXmlCase &test_case : cases) {
        SUBCASE(test_case.name) {
            const std::string xml = mutate_test_xml(test_case.base, test_case.mutations);
            if (test_case.expectation.error.has_value()) {
                CHECK_EQ(xml_error_code(xml, conforms_to), *test_case.expectation.error);
            } else {
                const ReadDescriptor read = read_xml(xml, conforms_to);
                const std::string written = written_xml(read.descriptor, read.issuance);
                CHECK_EQ(written, canonical);
            }
        }
    }
}

TEST_CASE("descriptor XML errors keep the XML path and the wrapped rule") {
    static const char descriptor_sp_all_members[] = {
#embed "fixtures/descriptor_xml/sp_all_members.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    const std::vector<profiles::Profile> conforms_to = {profiles::WEB_SSO};

    const XmlMutation unknown_element = {
        .action = Action::INSERT_BEFORE_FRAGMENT,
        .xpath = {"/md:EntityDescriptor/md:SPSSODescriptor/md:NameIDFormat"},
        .fragment = R"XML(
            <md:ManageNameIDService
                Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                Location="https://sp.example.org/m"/>
        )XML",
    };
    const std::string unknown = mutate_test_xml(descriptor_sp_all_members, {unknown_element});
    bool refused = false;
    try {
        (void)read_xml(unknown, conforms_to);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, "descriptor-XML-01");
        CHECK(error.problem.xml_path.has_value());
        if (error.problem.xml_path.has_value()) {
            CHECK_EQ(error.problem.xml_path.value(),
                     "/{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor"
                     "/{urn:oasis:names:tc:SAML:2.0:metadata}SPSSODescriptor");
        }
    }
    CHECK(refused);

    // The reader has the two children of the method at the same time. The position is that of
    // the child with the fault, and not that of the last one.
    const XmlMutation wrong_digest = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"(//md:KeyDescriptor)[1]"},
        .fragment = R"XML(
            <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
                <ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Other="a"
                    Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
                    Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>
            </md:EncryptionMethod>
        )XML",
    };
    const std::string digest = mutate_test_xml(descriptor_sp_all_members, {wrong_digest});
    refused = false;
    try {
        (void)read_xml(digest, conforms_to);
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.code, "descriptor-XML-01");
        CHECK_EQ(error.problem.xml_path.value_or(""),
                 "/{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor"
                 "/{urn:oasis:names:tc:SAML:2.0:metadata}SPSSODescriptor"
                 "/{urn:oasis:names:tc:SAML:2.0:metadata}KeyDescriptor"
                 "/{urn:oasis:names:tc:SAML:2.0:metadata}EncryptionMethod"
                 "/{http://www.w3.org/2000/09/xmldsig#}DigestMethod");
    }
    CHECK(refused);

    const XmlMutation duplicate_index = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = {"(//md:AssertionConsumerService)[2]"},
        .name = "index",
        .value = "0",
    };
    const std::string rule = mutate_test_xml(descriptor_sp_all_members, {duplicate_index});
    bool refused_rule = false;
    try {
        (void)read_xml(rule, conforms_to);
    } catch (const DescriptorError &error) {
        refused_rule = true;
        CHECK_EQ(error.problem.code, "descriptor-XML-16");
        CHECK(error.problem.origin_code.has_value());
        if (error.problem.origin_code.has_value()) {
            CHECK_EQ(error.problem.origin_code.value(), "descriptor-INDEX-01");
        }
        CHECK(!error.problem.pointer.empty());
    }
    CHECK(refused_rule);
}

TEST_CASE("descriptor XML errors name the attribute or the element of the value") {
    static const char descriptor_sp_all_members[] = {
#embed "fixtures/descriptor_xml/sp_all_members.xml" suffix(, '\0')
    };
    struct Row {
        std::string name;
        std::string xpath;
        std::string attribute;
        std::string value;
        std::string code;
        std::string message;
    };
    const std::vector<Row> rows = {
        {.name = "number",
         .xpath = "(//md:AssertionConsumerService)[2]",
         .attribute = "index",
         .value = "x",
         .code = "descriptor-XML-07",
         .message =
             "the value of index of {urn:oasis:names:tc:SAML:2.0:metadata}AssertionConsumerService "
             "is not a number"},
        {.name = "boolean",
         .xpath = "//md:SPSSODescriptor",
         .attribute = "WantAssertionsSigned",
         .value = "yes",
         .code = "descriptor-XML-07",
         .message = "the value of WantAssertionsSigned of "
                    "{urn:oasis:names:tc:SAML:2.0:metadata}SPSSODescriptor is not true, false, "
                    "1 or 0"},
        {.name = "time",
         .xpath = "/md:EntityDescriptor",
         .attribute = "validUntil",
         .value = "tomorrow",
         .code = "descriptor-XML-07",
         .message = "the time of validUntil of "
                    "{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor does not have the form "
                    "2026-12-06T10:00:00Z"},
        {.name = "collapsed",
         .xpath = "/md:EntityDescriptor",
         .attribute = "entityID",
         .value = " ",
         .code = "descriptor-XML-06",
         .message = "the value of entityID of "
                    "{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor is empty"},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        const XmlMutation mutation = {
            .action = XmlMutation::Action::SET_ATTRIBUTE,
            .xpath = {row.xpath},
            .name = row.attribute,
            .value = row.value,
        };
        const std::string text = mutate_test_xml(descriptor_sp_all_members, {mutation});
        bool refused = false;
        try {
            (void)read_xml(text, {profiles::WEB_SSO});
        } catch (const DescriptorError &error) {
            refused = true;
            CHECK_EQ(error.problem.code, row.code);
            CHECK_EQ(error.problem.message, row.message);
        }
        CHECK(refused);
    }

    // The message for the text of an element names the element.
    const XmlMutation empty_format = {
        .action = XmlMutation::Action::INSERT_BEFORE_FRAGMENT,
        .xpath = {"(/md:EntityDescriptor/md:SPSSODescriptor/md:NameIDFormat)[1]"},
        .fragment = "<md:NameIDFormat> </md:NameIDFormat>",
    };
    bool refused = false;
    try {
        (void)read_xml(mutate_test_xml(descriptor_sp_all_members, {empty_format}),
                       {profiles::WEB_SSO});
    } catch (const DescriptorError &error) {
        refused = true;
        CHECK_EQ(error.problem.message,
                 "the value of {urn:oasis:names:tc:SAML:2.0:metadata}NameIDFormat is empty");
    }
    CHECK(refused);
}
