// The C++ tests of the exact worst-message boundaries and of the removed-element reasons
// that cannot be observed through response.verify.
#include <doctest/doctest.h>

#include <cstdint>
#include <string>
#include <vector>

#include "../base64.hpp"
#include "../limits.hpp"
#include "../metadata.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

// Appends content to the minimal response fixture.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static std::string append_response_content(const std::string &response,
                                           const std::string &content) {
    const XmlMutation mutation = {
        .action = XmlMutation::Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = content,
    };
    return mutate_test_xml(response, {mutation});
}

TEST_CASE_FIXTURE(SignatureFixture, "worst message limits") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    prepare_signature_environment();
    Settings settings = fixture_settings();
    settings.metadata_max_age_seconds = 0;
    start_process(settings, Mode::SP);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    SUBCASE("message size") {
        const std::string small_content =
            xml_element_fragment({.name = {"a", ""}, .text = std::string(2090000, 'x')});
        expect_verify_ok(encode_base64(append_response_content(response_minimal, small_content)));
        const std::string large_content =
            xml_element_fragment({.name = {"a", ""}, .text = std::string(2097152, 'x')});
        expect_verify_refused(
            encode_base64(append_response_content(response_minimal, large_content)), CODE_LIMIT,
            "message_too_large");
    }

    SUBCASE("parser elements") {
        const std::string element = xml_element_fragment({.name = {"a", ""}});
        std::string content;
        for (int number = 0; number < 9990; number++) {
            content += element;
        }
        expect_verify_ok(encode_base64(append_response_content(response_minimal, content)));
        for (int number = 0; number < 10000; number++) {
            content += element;
        }
        expect_verify_refused(encode_base64(append_response_content(response_minimal, content)),
                              CODE_LIMIT, "too_many_elements");
    }

    SUBCASE("parser attributes") {
        std::vector<std::string> attribute_names;
        for (int number = 0; number < 64; number++) {
            attribute_names.push_back("a" + std::to_string(number));
        }
        xml::Element one_element = {.name = {"a", ""}};
        for (int number = 0; number < 64; number++) {
            one_element.attributes.push_back({{attribute_names[static_cast<size_t>(number)]}, "x"});
        }
        expect_verify_ok(encode_base64(
            append_response_content(response_minimal, xml_element_fragment(one_element))));
        xml::Element many_element = {.name = {"a", ""}};
        for (int attribute = 0; attribute < 60; attribute++) {
            many_element.attributes.push_back(
                {{attribute_names[static_cast<size_t>(attribute)]}, "x"});
        }
        const std::string attribute_element = xml_element_fragment(many_element);
        std::string content;
        for (int number = 0; number < 450; number++) {
            content += attribute_element;
        }
        expect_verify_refused(encode_base64(append_response_content(response_minimal, content)),
                              CODE_LIMIT, "too_many_attributes");
    }

    SUBCASE("parser depth") {
        std::string nested;
        for (int level = 0; level < 62; level++) {
            nested += "<a>";
        }
        nested += std::string(2000000, 'x');
        for (int level = 0; level < 62; level++) {
            nested += "</a>";
        }
        expect_verify_ok(encode_base64(append_response_content(response_minimal, nested)));

        std::string deep;
        for (int level = 0; level < 64; level++) {
            deep += "<a>";
        }
        for (int level = 0; level < 64; level++) {
            deep += "</a>";
        }
        expect_verify_refused(encode_base64(append_response_content(response_minimal, deep)),
                              CODE_LIMIT, "too_deep");
    }

    SUBCASE("parser namespaces") {
        std::vector<xml::Namespace> namespaces;
        for (int number = 0; number < 44; number++) {
            const std::string name = "n" + std::to_string(number);
            namespaces.push_back({name, "urn:" + name});
        }
        const std::string many_namespaces =
            xml_element_fragment({.name = {"a", ""}, .namespaces = namespaces});
        expect_verify_refused(
            encode_base64(append_response_content(response_minimal, many_namespaces)), CODE_LIMIT,
            "too_many_namespaces");
        const xml::Element long_namespace = {
            .name = {"a", ""},
            .namespaces = {{"p", "urn:" + std::string(1000000, 'u')}},
        };
        expect_verify_refused(encode_base64(append_response_content(
                                  response_minimal, xml_element_fragment(long_namespace))),
                              CODE_LIMIT, "namespace_too_long");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "worst signed element removal reasons") {
    static const char signed_extension[] = {
#embed "fixtures/response_signed_extension.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    prepare_signature_environment();
    Settings settings = fixture_settings();
    settings.metadata_max_age_seconds = 0;
    start_process(settings, Mode::SP);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    const std::string long_id(1000000, 'x');
    const std::string reference = R"XML(
        <ds:Reference URI="#_s0">
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue>AAAA</ds:DigestValue>
        </ds:Reference>
    )XML";
    std::string two_hundred_transforms;
    for (int number = 0; number < 200; number++) {
        two_hundred_transforms += R"XML(
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        )XML";
    }
    std::string two_hundred_references;
    for (int number = 0; number < 200; number++) {
        two_hundred_references += reference;
    }
    std::string one_hundred_ninety_nine_references;
    for (int number = 0; number < 199; number++) {
        one_hundred_ninety_nine_references += reference;
    }
    const std::string manifest =
        "<ds:Object><ds:Manifest>" + two_hundred_references + "</ds:Manifest></ds:Object>";

    struct RemovalCase {
        const char *name;
        std::vector<XmlMutation> mutations;
        SignatureReason reason;
        size_t count;
    };
    const std::vector<RemovalCase> cases = {
        {"signed element with a long ID",
         {{
              .action = Action::SET_ATTRIBUTE,
              .xpath = {"//Signed"},
              .name = "ID",
              .value = long_id,
          },
          {
              .action = Action::SET_ATTRIBUTE,
              .xpath = {"//ds:Reference"},
              .name = "URI",
              .value = "#" + long_id,
          }},
         SignatureReason::NOT_PERMITTED,
         1},
        {"XPointer expression",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"//ds:Reference"},
             .name = "URI",
             .value = "#xpointer(//*[count(//*)&gt;0])",
         }},
         SignatureReason::WRONG_REFERENCE,
         1},
        {"200 transforms",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = {"//ds:Transforms"},
             .fragment = two_hundred_transforms,
         }},
         SignatureReason::NOT_PERMITTED,
         1},
        {"manifest with 200 references",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = {"//ds:Signature"},
             .fragment = manifest,
         }},
         SignatureReason::NOT_PERMITTED,
         1},
        {"200 references in a signature",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = {"//ds:Signature/ds:SignedInfo"},
             .fragment = one_hundred_ninety_nine_references,
         }},
         SignatureReason::WRONG_REFERENCE,
         1},
    };
    for (const RemovalCase &row : cases) {
        SUBCASE(row.name) {
            const std::string document = mutate_test_xml(signed_extension, row.mutations);
            VerifiedMessage result =
                verify_post_message(encode_base64(document), response_expectation());
            CHECK_EQ(result.removed.size(), row.count);
            for (const RemovedElement &element : result.removed) {
                CHECK_EQ(element.reason, row.reason);
            }
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "worst signature limits") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    prepare_signature_environment();
    Settings settings = fixture_settings();
    settings.metadata_max_age_seconds = 0;
    start_process(settings, Mode::SP);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    SUBCASE("signed elements that do not verify") {
        std::string inner;
        for (int number = 0; number < 150; number++) {
            inner += xml_element_fragment({.name = {"a", ""}});
        }
        std::vector<std::string> elements;
        for (int number = 0; number < 60; number++) {
            const std::string id = "_s" + std::to_string(number);
            const std::string signature = fake_signature(id);
            elements.push_back(signed_element(id, {signature}, inner));
        }
        const std::string extensions = signed_extensions(elements);
        VerifiedMessage result = verify_post_message(
            encode_base64(append_response_content(response_minimal, extensions)),
            response_expectation());
        CHECK_EQ(result.removed.size(), 60);
        for (const RemovedElement &element : result.removed) {
            CHECK_EQ(element.reason, SignatureReason::NOT_VERIFIED);
        }
    }

    SUBCASE("65 signatures are refused") {
        std::vector<std::string> elements;
        for (int number = 0; number < 65; number++) {
            const std::string id = "_s" + std::to_string(number);
            elements.push_back(signed_element(id, {fake_signature(id)}));
        }
        const std::string extensions = signed_extensions(elements);
        expect_verify_refused(encode_base64(append_response_content(response_minimal, extensions)),
                              CODE_LIMIT, "too_many_signatures");
    }

    SUBCASE("63 signatures with a wrong reference") {
        std::vector<std::string> elements;
        for (int number = 0; number < 63; number++) {
            const std::string id = "_s" + std::to_string(number);
            elements.push_back(signed_element(id, {fake_signature("_other")}));
        }
        const std::string extensions = signed_extensions(elements);
        VerifiedMessage result = verify_post_message(
            encode_base64(append_response_content(response_minimal, extensions)),
            response_expectation());
        CHECK_EQ(result.removed.size(), 63);
        for (const RemovedElement &element : result.removed) {
            CHECK_EQ(element.reason, SignatureReason::WRONG_REFERENCE);
        }
    }

    SUBCASE("PrefixList with 100000 prefixes") {
        std::string prefixes;
        for (int number = 0; number < 100000; number++) {
            if (number != 0) {
                prefixes += " ";
            }
            prefixes += "samlp";
        }
        const xml::Element includes = {
            .name = xml::EXC_C14N.InclusiveNamespaces,
            .attributes = {{{"PrefixList"}, prefixes}},
            .namespaces = {{"ec", xml::NS_EXC_C14N}},
        };
        const std::string transforms = transform(ENVELOPED) + transform(EXCLUSIVE, includes);
        const std::string signature =
            fake_signature("_s1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, transforms);
        const std::string signed_element_xml = signed_element("_s1", {signature});
        const std::string extensions = signed_extensions({signed_element_xml});
        VerifiedMessage result = verify_post_message(
            encode_base64(append_response_content(response_minimal, extensions)),
            response_expectation());
        CHECK_EQ(result.removed.size(), 1);
        for (const RemovedElement &element : result.removed) {
            CHECK_EQ(element.reason, SignatureReason::NOT_PERMITTED);
        }
    }
}
