// The C++ tests of the descriptors that feed.verify leaves out of a bundle, and of the
// endpoint locations of peer metadata. SPECIFICATION.md, sections 9.6 and 13.5.
#include <doctest/doctest.h>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <sys/stat.h>

#include "../descriptor.hpp"
#include "../folder.hpp"
#include "../limits.hpp"
#include "../publication.hpp"
#include "../refusal.hpp"
#include "../xml/xml.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("the reasons to skip a descriptor of a feed") {
    // The first descriptor is the one that a row changes; the second one has no fault.
    static const char feed_two_entities[] = {
#embed "fixtures/metadata/feed_two_entities.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    prepare_signature_libraries();
    const std::string url = "https://feed.example.org/metadata.xml";
    const std::map<std::string, PublicationTrust> sources = {
        {url, {.signature = false, .require_valid_until = false}},
    };
    const std::string root = temporary_directory();
    REQUIRE_EQ(mkdir((root + "/in").c_str(), 0700), 0);
    REQUIRE_EQ(mkdir((root + "/store").c_str(), 0700), 0);
    const FileDescriptor input = open_start_folder(root + "/in", "the feed input folder");
    const FileDescriptor store = open_start_store(root + "/store");
    const FeedContext context = {
        .sources = sources, .input_dir = input.value, .store = store.value, .limits = Limits{}};

    // The result of feed.verify for the feed with `mutations`, and its skipped.jsonl.
    struct FeedRun {
        FeedVerifyResult result;
        std::string skipped;
    };
    auto verify_feed = [&](const std::vector<XmlMutation> &mutations) {
        write_file(root + "/in/feed.xml", mutate_test_xml(feed_two_entities, mutations));
        FeedRun run;
        run.result = feed_verify_method({.url = url, .input = "feed.xml"}, context);
        std::optional<std::string> skipped =
            read_store_file(store.value, run.result.out + "/skipped.jsonl", 100000);
        REQUIRE(skipped.has_value());
        run.skipped = skipped.value();
        return run;
    };

    // The XML of the first descriptor of the bundle: the one that a row changes.
    auto first_descriptor = [&](const FeedRun &run) {
        const std::optional<std::string> lines =
            read_store_file(store.value, run.result.out + "/descriptors.jsonl", 100000);
        REQUIRE(lines.has_value());
        const std::string member = "\"sha256\":\"";
        const size_t hash = lines.value().find(member);
        REQUIRE(hash != std::string::npos);
        const std::string name = lines.value().substr(hash + member.size(), 64) + ".xml";
        const std::optional<std::string> xml =
            read_store_file(store.value, run.result.out + "/descriptors/" + name, 100000);
        REQUIRE(xml.has_value());
        return xml.value();
    };

    SUBCASE("no fault") {
        const FeedRun run = verify_feed({});
        CHECK_EQ(run.result.descriptor_count, 2);
        CHECK_EQ(run.result.skipped_count, 0);
        CHECK_EQ(run.skipped, "");
    }

    const std::string entity = "/md:EntitiesDescriptor/md:EntityDescriptor[1]";
    const std::string role = entity + "/md:IDPSSODescriptor";
    const std::string entity_id = "\"https://case.example.org/idp\"";
    struct SkipCase {
        const char *name;
        XmlMutation mutation;
        std::string reason;
        // The entity_id of the line, as JSON.
        std::string entity_id;
    };
    const std::vector<SkipCase> cases = {
        {"no entityID",
         {.action = Action::REMOVE_ATTRIBUTE, .xpath = {entity}, .name = "entityID"},
         "no_entity_id",
         "null"},
        {"an entityID that is too long",
         {
             .action = Action::SET_ATTRIBUTE,
             .xpath = {entity},
             .name = "entityID",
             .value = "https://case.example.org/" + std::string(MAX_ENTITY_ID_BYTES, 'x'),
         },
         "entity_id_too_long",
         "null"},
        {"no role", {.action = Action::REMOVE, .xpath = {role}}, "no_role", entity_id},
        {"a validUntil that is not a time",
         {
             .action = Action::SET_ATTRIBUTE,
             .xpath = {entity},
             .name = "validUntil",
             .value = "soon",
         },
         "valid_until",
         entity_id},
        {"a fault that the metadata reader finds",
         {
             .action = Action::SET_ATTRIBUTE,
             .xpath = {role + "/md:SingleSignOnService"},
             .name = "Location",
             .value = "javascript:alert(1)",
         },
         "endpoint",
         entity_id},
    };
    for (const SkipCase &row : cases) {
        SUBCASE(row.name) {
            // One line for the descriptor, and the other descriptor is in the bundle.
            const FeedRun run = verify_feed({row.mutation});
            CHECK_EQ(run.result.descriptor_count, 1);
            CHECK_EQ(run.result.skipped_count, 1);
            INFO("skipped.jsonl: " << run.skipped);
            CHECK(run.skipped.find("\"reason\":\"" + row.reason + "\"") != std::string::npos);
            CHECK(run.skipped.find("\"entity_id\":" + row.entity_id) != std::string::npos);
            CHECK_EQ(run.skipped.find('\n'), run.skipped.size() - 1);
        }
    }
    // The prefixes `one` and `two` have one namespace, and the root of the feed declares them.
    struct NamespaceCase {
        const char *name;
        std::string fragment;
    };
    const std::vector<NamespaceCase> namespaces = {
        {"two prefixes of one namespace", "<one:a><two:b two:c=\"1\"/></one:a>"},
        {"a default namespace", "<a xmlns=\"urn:inner\"><b/></a>"},
        {"a default namespace in a default namespace",
         "<a xmlns=\"urn:inner\"><b xmlns=\"urn:deep\"/><c/></a>"},
        {"no namespace in a default namespace", "<a xmlns=\"urn:inner\"><b xmlns=\"\"/></a>"},
        {"a prefix with a second namespace",
         "<one:a xmlns:one=\"urn:inner\"><one:b one:c=\"1\"/></one:a>"},
        {"the prefix of the metadata with a second namespace",
         "<md:a xmlns:md=\"urn:inner\"><md:b/></md:a>"},
        {"a prefix of one attribute", "<one:a xmlns:x=\"urn:inner\" x:c=\"1\"/>"},
    };
    for (const NamespaceCase &row : namespaces) {
        SUBCASE(row.name) {
            const FeedRun run = verify_feed({{.action = Action::APPEND_FRAGMENT,
                                              .xpath = {entity + "/md:Extensions"},
                                              .fragment = row.fragment}});
            INFO("skipped.jsonl: " << run.skipped);
            CHECK_EQ(run.result.descriptor_count, 2);
            CHECK_EQ(run.result.skipped_count, 0);
            // The XML has the fragment as it was.
            const std::string xml = first_descriptor(run);
            INFO("descriptor: " << xml);
            CHECK(xml.find(row.fragment) != std::string::npos);
        }
    }
    // The root of the feed declares `one` as urn:example:feed, and only a value uses it.
    struct TypeCase {
        const char *name;
        std::string fragment;
        // True if the root of the descriptor gets the declaration of the feed.
        bool declared;
    };
    const std::string xsi = " xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"";
    const std::string added = " xmlns:one=\"urn:example:feed\"";
    const std::vector<TypeCase> types = {
        {"the prefix of a type", "<x:a xmlns:x=\"urn:x\"" + xsi + " xsi:type=\"one:b\"/>", true},
        {"the prefix of a type with white space",
         "<x:a xmlns:x=\"urn:x\"" + xsi + " xsi:type=\" one:b \"/>", true},
        {"the prefix of a type that the element declares",
         "<x:a xmlns:x=\"urn:x\" xmlns:one=\"urn:inner\"" + xsi + " xsi:type=\"one:b\"/>", false},
        {"an inner declaration and a use after it",
         "<x:a xmlns:x=\"urn:x\"" + xsi + "><x:b xmlns:one=\"urn:inner\" xsi:type=\"one:c\"/>" +
             "<x:d xsi:type=\"one:c\"/></x:a>",
         true},
        {"a prefix with no declaration", "<x:a xmlns:x=\"urn:x\"" + xsi + " xsi:type=\"none:b\"/>",
         false},
        {"a type with no prefix", "<x:a xmlns:x=\"urn:x\"" + xsi + " xsi:type=\"b\"/>", false},
        {"a prefix in other text", "<x:a xmlns:x=\"urn:x\" type=\"one:b\">one:b</x:a>", false},
    };
    for (const TypeCase &row : types) {
        SUBCASE(row.name) {
            const FeedRun run = verify_feed({{.action = Action::APPEND_FRAGMENT,
                                              .xpath = {entity + "/md:Extensions"},
                                              .fragment = row.fragment}});
            CHECK_EQ(run.result.descriptor_count, 2);
            const std::string xml = first_descriptor(run);
            INFO("descriptor: " << xml);
            CHECK(xml.find(row.fragment) != std::string::npos);
            const size_t start = xml.find("<md:EntityDescriptor");
            REQUIRE(start != std::string::npos);
            const std::string tag = xml.substr(start, xml.find('>', start) - start);
            CHECK_EQ(tag.find(added) != std::string::npos, row.declared);
        }
    }
    SUBCASE("an entityID of the maximum length is not skipped") {
        const std::string prefix = "https://case.example.org/";
        const FeedRun run = verify_feed({{
            .action = Action::SET_ATTRIBUTE,
            .xpath = {entity},
            .name = "entityID",
            .value = prefix + std::string(MAX_ENTITY_ID_BYTES - prefix.size(), 'x'),
        }});
        CHECK_EQ(run.result.descriptor_count, 2);
        CHECK_EQ(run.result.skipped_count, 0);
    }
    // The parser can continue after a prefix with no declaration, and it gives only a warning
    // for the value of xml:space.
    const std::string undeclared = "<undeclared:a/>";
    const std::string warning = "<a xml:space=\"other\"/>";
    for (const std::string &fragment : {undeclared, undeclared + warning, warning + undeclared}) {
        SUBCASE(("a feed with " + fragment).c_str()) {
            std::string detail;
            try {
                verify_feed({{.action = Action::APPEND_FRAGMENT,
                              .xpath = {entity + "/md:Extensions"},
                              .fragment = fragment}});
            } catch (const Refusal &caught) {
                detail = refusal_detail_text(caught.detail);
            }
            CHECK_EQ(detail, "not_xml");
        }
    }
    SUBCASE("a feed with a warning of the parser only") {
        const FeedRun run = verify_feed({{.action = Action::APPEND_FRAGMENT,
                                          .xpath = {entity + "/md:Extensions"},
                                          .fragment = warning}});
        CHECK_EQ(run.result.descriptor_count, 2);
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "the endpoint locations of peer metadata") {
    using Action = XmlMutation::Action;
    prepare_signature_libraries();
    const std::string service = "//md:SingleLogoutService";
    const std::string base = "https://idp.example.org/";
    struct LocationCase {
        const char *name;
        std::string location;
        bool permitted;
    };
    const std::vector<LocationCase> cases = {
        {"https", "https://idp.example.org/other", true},
        {"http", "http://idp.example.org/other", true},
        {"2048 characters", base + std::string(2048 - base.size(), 'x'), true},
        {"2049 characters", base + std::string(2049 - base.size(), 'x'), false},
        {"javascript", "javascript:alert(1)", false},
        {"data", "data:text/html,x", false},
        {"file", "file:///etc/passwd", false},
        {"ftp", "ftp://idp.example.org/slo", false},
        {"a relative URL", "/slo", false},
        {"a URL with no scheme", "//idp.example.org/slo", false},
        {"an empty text", "", false},
    };
    for (const LocationCase &row : cases) {
        for (const char *attribute : {"Location", "ResponseLocation"}) {
            INFO("case: " << std::string(row.name) << ", attribute: " << std::string(attribute));
            auto metadata = [&](const std::string &binding) {
                return parse_test_xml(
                    mutate_test_xml(idp_metadata, {
                                                      {
                                                          .action = Action::SET_ATTRIBUTE,
                                                          .xpath = {service},
                                                          .name = attribute,
                                                          .value = row.location,
                                                      },
                                                      {
                                                          .action = Action::SET_ATTRIBUTE,
                                                          .xpath = {service},
                                                          .name = "Binding",
                                                          .value = binding,
                                                      },
                                                  }));
            };
            xml::Doc document = metadata("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
            bool refused = false;
            try {
                const RoleDescriptor role =
                    read_role_descriptor(xml::root_of(document.get()), Role::IDP);
                CHECK_EQ(role.endpoints.size(), 2);
            } catch (const Refusal &refusal) {
                refused = true;
                CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
                CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), "endpoint");
            }
            CHECK_EQ(refused, !row.permitted);

            // An endpoint with a binding that the process does not use is ignored.
            xml::Doc ignored = metadata("urn:oasis:names:tc:SAML:2.0:bindings:SOAP");
            CHECK_EQ(read_role_descriptor(xml::root_of(ignored.get()), Role::IDP).endpoints.size(),
                     1);
        }
    }
}
