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
        // The two prefixes have one namespace, and their declarations are on the root of
        // the feed: the copy of the descriptor can keep only one of them.
        {"a prefix that must change",
         {
             .action = Action::APPEND_FRAGMENT,
             .xpath = {entity + "/md:Extensions"},
             .fragment = "<one:a><two:b/></one:a>",
         },
         "prefix",
         entity_id},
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
