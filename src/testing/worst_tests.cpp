// The C++ tests of the exact worst-message boundaries and of the removed-element reasons
// that cannot be observed through response.verify.
#include <doctest/doctest.h>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <utility>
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

TEST_CASE("worst messages") {
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    const std::string directory = temporary_directory();
    write_file(directory + "/descriptor.json", local_descriptor);
    write_file(directory + "/key.pem", local_key);
    if (chmod((directory + "/key.pem").c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string metadata_directory = directory + "/metadata";
    if (mkdir(metadata_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the metadata directory");
    }
    Settings settings;
    settings.descriptor = directory + "/descriptor.json";
    settings.keys = {directory + "/key.pem"};
    settings.metadata_dir = metadata_directory;
    settings.metadata_trust = MetadataTrust::SOURCE;
    start_process(settings);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    const auto repeat = [](const std::string &text, size_t count) {
        std::string result;
        for (size_t number = 0; number < count; number++) {
            result += text;
        }
        return result;
    };
    const auto nested_a = [](int depth, const std::string &text) {
        xml::Element element = {
            .name = {"a", ""},
            .text = text.empty() ? std::optional<std::string>() : std::optional<std::string>(text),
        };
        for (int level = 1; level < depth; level++) {
            xml::Element wrapper = {.name = {"a", ""}};
            wrapper.children.push_back(std::move(element));
            element = std::move(wrapper);
        }
        return xml_element_fragment(element);
    };
    const auto reference_fragment = [] {
        return xml_fragment_with_namespaces(
            {.name = xml::DSIG.Reference,
             .attributes = {{{"URI"}, "#_s0"}},
             .children =
                 {
                     {.name = xml::DSIG.DigestMethod,
                      .attributes = {{{"Algorithm"}, DIGEST_SHA256}}},
                     {.name = xml::DSIG.DigestValue, .text = "AAAA"},
                 }},
            {{"ds", xml::NS_DSIG}});
    };
    const auto manifest_fragment = [&](const std::string &reference, size_t count) {
        const std::string references = repeat(reference, count);
        return xml_fragment_with_namespaces(
            {.name = {"Object", xml::NS_DSIG}, .children = {{.name = {"Manifest", xml::NS_DSIG}}}},
            {{"ds", xml::NS_DSIG}},
            {{
                .action = Action::APPEND_FRAGMENT,
                .xpath = "//ds:Manifest",
                .fragment = references,
            }});
    };
    const auto expect_refused = [](const std::string &xml, int32_t code,
                                   const std::string &detail) {
        expect_verify_refused(encode_base64(xml), response_expectation(), code, detail);
    };
    const auto verify_ok = [](const std::string &xml) {
        return verify_post_message(encode_base64(xml), response_expectation());
    };
    const auto check_removed = [](const std::vector<RemovedElement> &removed, size_t count,
                                  SignatureReason reason) {
        CHECK_EQ(removed.size(), count);
        for (const RemovedElement &element : removed) {
            CHECK_EQ(element.reason, reason);
        }
    };

    SUBCASE("message size limits") {
        (void)verify_ok(response(
            "", xml_element_fragment({.name = {"a", ""}, .text = std::string(2090000, 'x')})));
        expect_refused(response("", xml_element_fragment(
                                        {.name = {"a", ""}, .text = std::string(2097152, 'x')})),
                       CODE_LIMIT, "message_too_large");
    }

    SUBCASE("parser element limits") {
        const std::string element = xml_element_fragment({.name = {"a", ""}});
        std::string content = repeat(element, 9990);
        (void)verify_ok(response("", content));
        content += repeat(element, 10000);
        expect_refused(response("", content), CODE_LIMIT, "too_many_elements");
    }

    SUBCASE("parser attribute limits") {
        std::vector<std::string> attribute_names;
        for (int number = 0; number < 64; number++) {
            attribute_names.push_back("a" + std::to_string(number));
        }
        xml::Element one_element = {.name = {"a", ""}};
        for (int number = 0; number < 64; number++) {
            one_element.attributes.push_back({{attribute_names[static_cast<size_t>(number)]}, "x"});
        }
        (void)verify_ok(response("", xml_element_fragment(one_element)));
        xml::Element many_element = {.name = {"a", ""}};
        for (int attribute = 0; attribute < 60; attribute++) {
            many_element.attributes.push_back(
                {{attribute_names[static_cast<size_t>(attribute)]}, "x"});
        }
        expect_refused(response("", repeat(xml_element_fragment(many_element), 450)), CODE_LIMIT,
                       "too_many_attributes");
    }

    SUBCASE("parser depth and namespace limits") {
        (void)verify_ok(response("", nested_a(62, std::string(2000000, 'x'))));
        expect_refused(response("", nested_a(64, "")), CODE_LIMIT, "too_deep");
        std::vector<xml::Namespace> namespaces;
        for (int number = 0; number < 44; number++) {
            const std::string name = "n" + std::to_string(number);
            namespaces.push_back({name, "urn:" + name});
        }
        expect_refused(
            response("", xml_element_fragment({.name = {"a", ""}, .namespaces = namespaces})),
            CODE_LIMIT, "too_many_namespaces");
        expect_refused(
            response("", xml_element_fragment(
                             {.name = {"a", ""},
                              .namespaces = {{"p", "urn:" + std::string(1000000, 'u')}}})),
            CODE_LIMIT, "namespace_too_long");
    }

    SUBCASE("signed element with a long ID") {
        const std::string long_id(1000000, 'x');
        VerifiedMessage result = verify_ok(
            response("", signed_extensions({signed_element(long_id, {fake_signature(long_id)})})));
        CHECK_EQ(result.removed.size(), 1);
        if (result.removed.size() == 1) {
            CHECK_EQ(result.removed[0].reason, SignatureReason::NOT_PERMITTED);
        }
    }

    SUBCASE("signed elements that do not verify") {
        const std::string inner = repeat(xml_element_fragment({.name = {"a", ""}}), 150);
        std::vector<std::string> elements;
        for (int number = 0; number < 60; number++) {
            const std::string id = "_s" + std::to_string(number);
            elements.push_back(signed_element(id, {fake_signature(id)}, inner));
        }
        VerifiedMessage result = verify_ok(response("", signed_extensions(elements)));
        check_removed(result.removed, 60, SignatureReason::NOT_VERIFIED);
    }

    SUBCASE("signature removal rules") {
        struct RemovalCase {
            const char *name;
            std::string document;
            SignatureReason reason;
            size_t count;
        };
        const std::string reference = reference_fragment();
        const std::vector<RemovalCase> cases = {
            {"XPointer expression",
             response("", signed_extensions({signed_element(
                              "_s0",
                              {fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                              std::nullopt, "#xpointer(//*[count(//*)&gt;0])")})})),
             SignatureReason::WRONG_REFERENCE, 1},
            {"200 transforms",
             response("", signed_extensions({signed_element(
                              "_s0", {fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                     repeat(transform(EXCLUSIVE), 200))})})),
             SignatureReason::NOT_PERMITTED, 1},
            {"manifest with 200 references",
             response("", signed_extensions({signed_element(
                              "_s0", {fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                     std::nullopt, std::nullopt, "",
                                                     manifest_fragment(reference, 200))})})),
             SignatureReason::NOT_PERMITTED, 1},
            {"200 references in a signature",
             response("", signed_extensions({signed_element(
                              "_s0", {fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                     std::nullopt, std::nullopt,
                                                     repeat(reference, 199))})})),
             SignatureReason::WRONG_REFERENCE, 1},
        };
        for (const RemovalCase &row : cases) {
            SUBCASE(row.name) {
                VerifiedMessage result = verify_ok(row.document);
                check_removed(result.removed, row.count, row.reason);
            }
        }
    }

    SUBCASE("65 signatures are refused") {
        std::vector<std::string> elements;
        for (int number = 0; number < 65; number++) {
            const std::string id = "_s" + std::to_string(number);
            elements.push_back(signed_element(id, {fake_signature(id)}));
        }
        expect_refused(response("", signed_extensions(elements)), CODE_LIMIT,
                       "too_many_signatures");
    }

    SUBCASE("63 signatures with a wrong reference") {
        std::vector<std::string> elements;
        for (int number = 0; number < 63; number++) {
            elements.push_back(
                signed_element("_s" + std::to_string(number), {fake_signature("_other")}));
        }
        VerifiedMessage result = verify_ok(response("", signed_extensions(elements)));
        check_removed(result.removed, 63, SignatureReason::WRONG_REFERENCE);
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
        const std::string signature =
            fake_signature("_s1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                           transform(ENVELOPED) + transform(EXCLUSIVE, includes));
        VerifiedMessage result =
            verify_ok(response("", signed_extensions({signed_element("_s1", {signature})})));
        check_removed(result.removed, 1, SignatureReason::NOT_PERMITTED);
    }
}
