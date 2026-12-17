#include "publication.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <cstdlib>

#include <libxml/tree.h>
#include <openssl/evp.h>

#include "build.hpp"
#include "descriptor.hpp"
#include "entity_facts.hpp"
#include "files.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "metadata.hpp"
#include "process.hpp"
#include "profiles/profile_rules.hpp"
#include "publish_common.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "text.hpp"
#include "times.hpp"
#include "xml/changes.hpp"
#include "xml/stream.hpp"
#include "xml/xml.hpp"
#include "json/entity_file.hpp"
#include "json/publication.hpp"

static const xml::StreamLimits FEED_LIMITS = {
    .max_bytes = int64_t{160} * 1024 * 1024,
    .max_tags = 1300000,
    .max_equals = 1300000,
};

static Refusal io_refusal(const std::string &message) {
    return Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::IO,
        .message = message,
    };
}

static void make_directories(const std::filesystem::path &path) {
    if (!path.is_absolute()) {
        throw io_refusal("the directory path is not absolute: " + path.string());
    }
    std::filesystem::path prefix;
    for (const std::filesystem::path &component : path) {
        prefix /= component;
        if (prefix == prefix.root_path()) {
            continue;
        }
        if (!path_exists(prefix)) {
            make_directory(prefix);
        } else if (!::is_directory(prefix)) {
            throw io_refusal("the path is not a directory: " + prefix.string());
        }
    }
}

static std::string verify_key_of(const FeedVerifyParams &params) {
    return sha256_hex(json::canonical_verify_key(params.url, params.trust));
}

static std::string sign_inputs_key_of(const DescriptorSignParams &params,
                                      const std::string &descriptor_sha256,
                                      const std::string &certificate_sha256,
                                      const std::string &valid_until) {
    return sha256_hex(
        json::canonical_sign_inputs(params, descriptor_sha256, certificate_sha256, valid_until));
}

static std::vector<std::string> roles_of(xmlDoc *document) {
    xml::Node root = xml::root_of(document);
    std::vector<std::string> roles;
    if (root.find_child(xml::MD.IDPSSODescriptor).has_value()) {
        roles.push_back("idp");
    }
    if (root.find_child(xml::MD.SPSSODescriptor).has_value()) {
        roles.push_back("sp");
    }
    return roles;
}

static std::vector<PublishedLogo> logo_entries_of(xmlDoc *document) {
    std::vector<PublishedLogo> result;
    std::set<std::string> seen;
    for (const std::string &text : xml::logo_texts(document)) {
        std::optional<std::string> path_text = logo_path_text(text);
        if (!path_text.has_value()) {
            continue;
        }
        std::string path = logo_path(path_text.value());
        if (!seen.insert(path).second) {
            continue;
        }
        result.push_back({.path = path, .text = text});
    }
    return result;
}

static std::optional<std::string> verify_feed_pass(const FeedVerifyParams &params,
                                                   const std::filesystem::path &path,
                                                   std::string &hash) {
    xml::FeedDocument feed = xml::parse_feed(path, FEED_LIMITS);
    hash = feed.sha256;
    xml::Node root = xml::root_of(feed.document.get());
    if (root.name() != xml::MD.EntitiesDescriptor && root.name() != xml::MD.EntityDescriptor) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ROOT,
            .message = "the root of the feed is not md:EntitiesDescriptor or md:EntityDescriptor",
        };
    }
    if (params.trust.signature) {
        xml::register_ids(feed.document.get());
        std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
        if (!signature.has_value()) {
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = ErrorDetail::MISSING,
                .message = "the root of the feed has no one signature",
            };
        }
        SigningCertificates certificates = prepare_certificates(params.trust.certificates);
        SignatureResult result = verify_signature({
            .element = root,
            .signature = signature.value(),
            .position = ElementPosition::ROOT,
            .certificates = certificates,
            .limits = Limits{},
        });
        if (!is_valid_signature(result)) {
            throw Refusal{
                .reason = ErrorReason::SIGNATURE,
                .detail = ErrorDetail::INVALID,
                .message = "the signature of the feed is not valid with a pinned certificate",
            };
        }
    }
    std::optional<std::string> text = root.attr("validUntil").transform(trim).transform(copy_text);
    std::optional<std::string> valid_until;
    if (text.has_value()) {
        std::optional<int64_t> seconds = parse_utc_time(text.value());
        if (!seconds.has_value()) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::VALID_UNTIL,
                .message = "the validUntil of the feed is not a time in UTC",
            };
        }
        valid_until = text.value();
    } else if (params.trust.require_valid_until) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::VALID_UNTIL,
            .message = "the feed has no validUntil",
        };
    }
    feed.document.reset();
    return valid_until;
}

static std::optional<std::string> earliest_time(std::optional<std::string> current,
                                                const std::string &candidate) {
    if (!current.has_value()) {
        return candidate;
    }
    std::optional<int64_t> a = parse_utc_time(current.value());
    std::optional<int64_t> b = parse_utc_time(candidate);
    if (!a.has_value() || !b.has_value()) {
        return current;
    }
    return *b < *a ? candidate : current;
}

FeedVerifyResult feed_verify_method(const FeedVerifyParams &params) {
    const std::filesystem::path input = params.input;
    const std::filesystem::path out_dir = params.out_dir;
    std::string body_hash;
    std::optional<std::string> feed_valid_until = verify_feed_pass(params, input, body_hash);
    std::string verify_key = verify_key_of(params);
    std::string relative_out = "feeds/" + body_hash + "/" + verify_key;
    std::filesystem::path out = out_dir / relative_out;
    make_directories(out_dir);
    std::string stage_template = (out_dir / (".verify-" + verify_key + "-XXXXXX")).string();
    std::vector<char> stage_name(stage_template.begin(), stage_template.end());
    stage_name.push_back('\0');
    char *made = mkdtemp(stage_name.data());
    if (made == nullptr) {
        throw io_refusal("cannot make the verification directory: " + stage_template);
    }
    std::filesystem::path stage(made);
    std::filesystem::path descriptors_dir = stage / "descriptors";
    make_directory(descriptors_dir);

    std::map<std::string, int64_t> skipped;
    std::map<std::string, std::string> logo_sources;
    std::string descriptors_lines;
    int64_t descriptor_count = 0;

    xml::FeedReader reader = xml::open_feed_reader(input, FEED_LIMITS);
    try {
        for (;;) {
            std::optional<xml::FeedEntity> next = xml::next_entity(reader);
            if (!next.has_value()) {
                break;
            }
            xml::FeedEntity &item = next.value();
            std::string reason;
            std::optional<std::string> valid_limit;
            for (const std::string &text : item.group_valid_until) {
                if (!parse_utc_time(text).has_value()) {
                    throw Refusal{
                        .reason = ErrorReason::MALFORMED,
                        .detail = ErrorDetail::VALID_UNTIL,
                        .message = "a validUntil of the feed is not a time in UTC",
                    };
                }
                valid_limit = earliest_time(valid_limit, text);
            }
            std::optional<std::string> own = xml::root_of(item.document.get())
                                                 .attr("validUntil")
                                                 .transform(trim)
                                                 .transform(copy_text);
            if (own.has_value()) {
                if (parse_utc_time(own.value()).has_value()) {
                    valid_limit = earliest_time(valid_limit, own.value());
                } else {
                    reason = "valid_until";
                }
            }
            std::vector<std::string> roles = roles_of(item.document.get());
            if (item.entity_id.empty()) {
                reason = "no_entity_id";
            } else if (item.entity_id.size() > MAX_ENTITY_ID_BYTES) {
                reason = "entity_id_too_long";
            } else if (roles.empty()) {
                reason = "no_role";
            } else if (item.prefix_changed) {
                reason = "prefix";
            }
            if (!reason.empty()) {
                skipped[reason] = skipped[reason] + 1;
                continue;
            }
            std::string bytes = serialize(item.document.get());
            std::string descriptor_hash = sha256_hex(bytes);
            std::filesystem::path xml_path = descriptors_dir / (descriptor_hash + ".xml");
            if (!path_exists(xml_path)) {
                write_new_file(xml_path, bytes);
            }
            std::filesystem::path json_path = descriptors_dir / (descriptor_hash + ".json");
            if (!path_exists(json_path)) {
                EntityFacts facts = entity_facts(xml::root_of(item.document.get()), item.entity_id);
                write_new_file(json_path, json::encode_entity_file(facts));
            }
            std::vector<PublishedLogo> logos = logo_entries_of(item.document.get());
            for (const PublishedLogo &logo : logos) {
                logo_sources[logo.path] = logo.text;
            }
            descriptors_lines += json::encode_publication_descriptor_line(
                item.entity_id, descriptor_hash, valid_limit, roles, logos);
            descriptor_count = descriptor_count + 1;
        }
        std::string final_hash = xml::finish_feed_reader(reader);
        if (final_hash != body_hash) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::BODY_CHANGED,
                .message = "the body changed between the two passes",
            };
        }
        std::optional<PublicationInfoParams> publication;
        if (reader.root_publication.has_value()) {
            publication = PublicationInfoParams{
                .publisher = reader.root_publication->publisher,
                .creation_instant = reader.root_publication->creation_instant,
                .publication_id = reader.root_publication->publication_id,
            };
        }
        std::string descriptors_sha256 = sha256_hex(descriptors_lines);
        write_file_atomically(stage / "descriptors.jsonl", descriptors_lines);
        write_file_atomically(stage / "logos.jsonl",
                              json::encode_publication_logo_lines(logo_sources));
        std::string verified_text = json::encode_publication_verified(
            params.url, body_hash, params.trust, feed_valid_until, publication, skipped,
            descriptors_sha256, descriptor_count);
        write_file_atomically(stage / "verified.json", verified_text);
        if (path_exists(out)) {
            remove_tree(stage);
        } else {
            make_directories(out_dir / "feeds" / body_hash);
            rename_path(stage, out);
        }
        make_directories(out_dir / "logos");
        for (const auto &[path, text] : logo_sources) {
            std::filesystem::path target = out_dir / "logos" / (path + ".source");
            if (!path_exists(target)) {
                write_new_file(target, text);
            }
        }
        FeedVerifyResult result = {
            .version = 1,
            .body_sha256 = body_hash,
            .verify_key = verify_key,
            .out = relative_out,
            .descriptor_count = descriptor_count,
            .descriptors_sha256 = descriptors_sha256,
            .verified_sha256 = sha256_hex(verified_text),
            .feed_valid_until = feed_valid_until,
        };
        return result;
    } catch (...) {
        remove_tree(stage);
        throw;
    }
}

DescriptorSignResult descriptor_sign_method(const DescriptorSignParams &params) {
    const Certificate &certificate = publisher_certificate();
    const PrivateKey &key = publisher_key();
    const std::filesystem::path input = params.input;
    const std::filesystem::path out_dir = params.out_dir;
    std::optional<int64_t> not_before = parse_utc_time(certificate.not_before);
    std::optional<int64_t> not_after = parse_utc_time(certificate.not_after);
    if (!not_before.has_value() || !not_after.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::CERTIFICATE,
            .message = "the publisher certificate has no validity time",
        };
    }
    if (params.now < not_before.value() || params.now >= not_after.value()) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::VALID_UNTIL,
            .message = "the publisher certificate is not valid at now",
        };
    }
    int64_t effective = std::min(params.max_valid_until, not_after.value());
    if (effective <= params.now) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::VALID_UNTIL,
            .message = "the effective validUntil is not after now",
        };
    }
    std::string valid_until = utc_seconds_text(effective);

    std::optional<std::string> input_bytes = read_limited(input, MAX_METADATA_BYTES);
    if (!input_bytes.has_value()) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::DESCRIPTOR_TOO_LARGE,
            .message = "the descriptor is larger than 1 MiB",
        };
    }
    std::string descriptor_sha256 = sha256_hex(input_bytes.value());
    bool ec_key = EVP_PKEY_get_base_id(key.pkey.get()) == EVP_PKEY_EC;
    bool ec_method = params.signature_method == SignatureMethod::ECDSA_SHA256;
    if (ec_key != ec_method) {
        throw Refusal{
            .reason = ErrorReason::UNSUPPORTED,
            .detail = ErrorDetail::SIGN,
            .message = "the signature method does not agree with the publisher key",
        };
    }
    xml::Doc document = xml::parse(input_bytes.value(), MAX_METADATA_BYTES, Limits{});
    xml::Node root = xml::root_of(document.get());
    std::string entity_id = root.attr("entityID").transform(trim).transform(copy_text).value_or("");
    if (entity_id.empty()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::ENTITY_ID,
            .message = "the descriptor has no entityID",
        };
    }
    std::vector<PublishedLogo> logos = logo_entries_of(document.get());
    xml::prepare_descriptor(document.get(), valid_until);
    if (params.assets_base_url.has_value()) {
        const std::string &base_url = params.assets_base_url.value();
        xml::replace_logos(document.get(), [&base_url](const std::string &text) {
            std::optional<std::string> path_text = logo_path_text(text);
            if (!path_text.has_value()) {
                return std::optional<std::string>();
            }
            return std::optional<std::string>(base_url + logo_path(path_text.value()));
        });
    }
    std::optional<PublicationInfoParams> removed;
    if (params.mdrpi.has_value()) {
        xml::PublicationValues ours = {
            .publisher = params.mdrpi->publisher,
            .creation_instant = params.mdrpi->creation_instant,
            .publication_id = params.mdrpi->publication_id,
        };
        std::optional<xml::PublicationValues> source;
        if (params.feed_publication.has_value()) {
            source = xml::PublicationValues{
                .publisher = params.feed_publication->publisher,
                .creation_instant = params.feed_publication->creation_instant,
                .publication_id = params.feed_publication->publication_id,
            };
        }
        std::optional<xml::PublicationValues> gone =
            xml::add_publication(document.get(), ours, source);
        if (gone.has_value()) {
            removed = PublicationInfoParams{
                .publisher = gone->publisher,
                .creation_instant = gone->creation_instant,
                .publication_id = gone->publication_id,
            };
        }
    }
    xml::remove_conformance_claims(document.get());
    xml::Node root_node = xml::root_of(document.get());
    for (Role role : {Role::IDP, Role::SP}) {
        const xml::Name &role_name =
            role == Role::IDP ? xml::MD.IDPSSODescriptor : xml::MD.SPSSODescriptor;
        if (saml2_role_elements(root_node, role_name).empty()) {
            continue;
        }
        RoleDescriptor read = read_role_descriptor(root_node, role);
        std::vector<std::string> profiles;
        for (profiles::Profile profile : profiles::peer_metadata_conformance(root_node, read)) {
            profiles.emplace_back(profiles::name(profile));
        }
        xml::add_conformance_claim(document.get(), role, profiles);
    }
    xmlNode *signature =
        signature_template(document.get(), {.method = params.signature_method, .uri = ""});
    xml::put_root_signature(document.get(), signature);
    sign_template(signature, key, certificate);
    std::string signed_bytes = serialize(document.get());
    check_metadata_document(signed_bytes, entity_id, {certificate}, Limits{});
    std::string signed_sha256 = sha256_hex(signed_bytes);
    EntityFacts facts = entity_facts(xml::root_of(document.get()), entity_id);
    std::string sidecar =
        json::encode_descriptor_sign_sidecar(signed_sha256, valid_until, certificate.sha256,
                                             certificate.not_after, removed, facts, logos);
    std::string sign_inputs_key =
        sign_inputs_key_of(params, descriptor_sha256, certificate.sha256, valid_until);
    std::string relative_out = "signatures/" + descriptor_sha256 + "/" + sign_inputs_key;
    std::filesystem::path out = out_dir / relative_out;
    make_directories(out);
    std::filesystem::path signed_path = out / "signed.xml";
    std::filesystem::path result_path = out / "result.json";
    if (path_exists(signed_path) && path_exists(result_path)) {
        std::optional<std::string> existing_signed = read_limited(signed_path, MAX_METADATA_BYTES);
        std::optional<std::string> existing_result = read_limited(result_path, size_t{1024} * 1024);
        if (existing_signed.has_value() && existing_result.has_value()) {
            return DescriptorSignResult{
                .version = 1,
                .descriptor_sha256 = descriptor_sha256,
                .certificate_sha256 = certificate.sha256,
                .sign_inputs_key = sign_inputs_key,
                .out = relative_out,
                .signed_sha256 = sha256_hex(existing_signed.value()),
                .valid_until = valid_until,
                .result_sha256 = sha256_hex(existing_result.value()),
            };
        }
    }
    write_file_atomically(signed_path, signed_bytes);
    write_file_atomically(result_path, sidecar);
    return DescriptorSignResult{
        .version = 1,
        .descriptor_sha256 = descriptor_sha256,
        .certificate_sha256 = certificate.sha256,
        .sign_inputs_key = sign_inputs_key,
        .out = relative_out,
        .signed_sha256 = signed_sha256,
        .valid_until = valid_until,
        .result_sha256 = sha256_hex(sidecar),
    };
}
