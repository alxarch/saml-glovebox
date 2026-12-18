// The JSON parameters and results of feed.verify and descriptor.sign.
#include "publication.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yyjson.h>

#include "../folder.hpp"
#include "../keys.hpp"
#include "../publication.hpp"
#include "../refusal.hpp"
#include "../times.hpp"
#include "params.hpp"
#include "yy.hpp"

namespace json {

static int64_t parse_time_param(const std::string &text, std::string_view name) {
    const std::string name_text(name);
    if (text.size() != 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') {
        throw invalid_params(ErrorDetail::WRONG_TYPE,
                             name_text + " must be an absolute UTC time with whole seconds");
    }
    if (text[17] == '6' && text[18] == '0') {
        throw invalid_params(ErrorDetail::WRONG_TYPE, name_text + " must not have a leap second");
    }
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        throw invalid_params(ErrorDetail::WRONG_TYPE, name_text + " is not a correct UTC time");
    }
    return seconds.value();
}

static bool is_source_url(const std::string &text) {
    if (text.empty() || text.size() > 4096 || text.find('\0') != std::string::npos) {
        return false;
    }
    if (!text.starts_with("https://") && !text.starts_with("http://") &&
        !text.starts_with("file://")) {
        return false;
    }
    for (char character : text) {
        if (static_cast<unsigned char>(character) <= 0x20) {
            return false;
        }
    }
    return true;
}

// True if `text` is a SHA-256 as 64 lowercase hexadecimal digits: a content address of the
// store, which cannot name an entry outside its directory.
static bool is_sha256_text(const std::string &text) {
    return text.size() == 64 && text.find_first_not_of("0123456789abcdef") == std::string::npos;
}

// A content address member of descriptor.sign.
static std::string expect_sha256(yyjson_val *value, std::string_view name) {
    std::string text = expect_any_text(value, name);
    if (!is_sha256_text(text)) {
        throw invalid_params(ErrorDetail::WRONG_TYPE,
                             std::string(name) + " must be 64 lowercase hexadecimal digits");
    }
    return text;
}

FeedVerifyParams decode_feed_verify_params(const std::string &line) {
    Params params = read_params(line);
    Members members = members_of_params(params);
    FeedVerifyParams result;
    bool has_version = false;
    bool has_url = false;
    bool has_input = false;
    while (members.next()) {
        if (members.take("version")) {
            result.version = expect_integer(members.value, "version", 1, 1);
            has_version = true;
        } else if (members.take("url")) {
            result.url = expect_any_text(members.value, "url");
            if (!is_source_url(result.url)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE,
                                     "url must be an http, https or file URL");
            }
            has_url = true;
        } else if (members.take("input")) {
            result.input = expect_any_text(members.value, "input");
            if (!is_folder_name(result.input)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE,
                                     "input must be a relative name inside the feed input "
                                     "folder, with no empty, . or .. component");
            }
            has_input = true;
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_version) {
        throw missing_parameter("version");
    }
    if (!has_url) {
        throw missing_parameter("url");
    }
    if (!has_input) {
        throw missing_parameter("input");
    }
    return result;
}

DescriptorSignParams decode_descriptor_sign_params(const std::string &line) {
    Params params = read_params(line);
    Members members = members_of_params(params);
    DescriptorSignParams result;
    bool has_version = false;
    bool has_body = false;
    bool has_key = false;
    bool has_descriptor = false;
    bool has_now = false;
    while (members.next()) {
        if (members.take("version")) {
            result.version = expect_integer(members.value, "version", 1, 1);
            has_version = true;
        } else if (members.take("body_sha256")) {
            result.body_sha256 = expect_sha256(members.value, "body_sha256");
            has_body = true;
        } else if (members.take("verify_key")) {
            result.verify_key = expect_sha256(members.value, "verify_key");
            has_key = true;
        } else if (members.take("descriptor_sha256")) {
            result.descriptor_sha256 = expect_sha256(members.value, "descriptor_sha256");
            has_descriptor = true;
        } else if (members.take("now")) {
            result.now_text = expect_any_text(members.value, "now");
            result.now = parse_time_param(result.now_text, "now");
            has_now = true;
        } else if (members.take("publication_id")) {
            result.publication_id = expect_text(members.value, "publication_id", 1024);
        } else if (members.take("creation_instant")) {
            std::string text = expect_any_text(members.value, "creation_instant");
            (void)parse_time_param(text, "creation_instant");
            result.creation_instant = text;
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_version) {
        throw missing_parameter("version");
    }
    if (!has_body) {
        throw missing_parameter("body_sha256");
    }
    if (!has_key) {
        throw missing_parameter("verify_key");
    }
    if (!has_descriptor) {
        throw missing_parameter("descriptor_sha256");
    }
    if (!has_now) {
        throw missing_parameter("now");
    }
    return result;
}

static std::string write_compact(yyjson_mut_doc *doc, yyjson_mut_val *root,
                                 yyjson_write_flag flags = 0) {
    std::optional<std::string> text = write_document(doc, root, flags);
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::JSON,
            .message = "a JSON file cannot be written",
        };
    }
    return text.value();
}

static yyjson_mut_val *publication_json(yyjson_mut_doc *doc,
                                        const PublicationInfoParams &publication) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "publisher", publication.publisher);
    put_value(doc, object, "creation_instant",
              publication.creation_instant.has_value()
                  ? text_value(doc, publication.creation_instant.value())
                  : yyjson_mut_null(doc));
    put_value(doc, object, "publication_id",
              publication.publication_id.has_value()
                  ? text_value(doc, publication.publication_id.value())
                  : yyjson_mut_null(doc));
    return object;
}

std::string encode_feed_verify_result(const std::string &id, const FeedVerifyResult &result) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *value = yyjson_mut_obj(doc);
    put_integer(doc, value, "version", result.version);
    put_text(doc, value, "body_sha256", result.body_sha256);
    put_text(doc, value, "verify_key", result.verify_key);
    put_text(doc, value, "out", result.out);
    put_integer(doc, value, "descriptor_count", result.descriptor_count);
    put_text(doc, value, "descriptors_sha256", result.descriptors_sha256);
    put_text(doc, value, "verified_sha256", result.verified_sha256);
    put_value(doc, value, "feed_valid_until",
              result.feed_valid_until.has_value() ? text_value(doc, result.feed_valid_until.value())
                                                  : yyjson_mut_null(doc));
    return result_response(doc, id, value);
}

std::string encode_descriptor_sign_result(const std::string &id,
                                          const DescriptorSignResult &result) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *value = yyjson_mut_obj(doc);
    put_integer(doc, value, "version", result.version);
    put_text(doc, value, "descriptor_sha256", result.descriptor_sha256);
    put_text(doc, value, "certificate_sha256", result.certificate_sha256);
    put_text(doc, value, "sign_inputs_key", result.sign_inputs_key);
    put_text(doc, value, "out", result.out);
    put_text(doc, value, "signed_sha256", result.signed_sha256);
    put_text(doc, value, "valid_until", result.valid_until);
    put_text(doc, value, "result_sha256", result.result_sha256);
    return result_response(doc, id, value);
}

std::string encode_publication_verified(const std::string &url, const std::string &body_sha256,
                                        const PublicationTrust &trust,
                                        const std::optional<std::string> &feed_valid_until,
                                        const std::optional<PublicationInfoParams> &publication,
                                        const std::map<std::string, int64_t> &skipped,
                                        const std::string &descriptors_sha256,
                                        int64_t descriptor_count) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *value = yyjson_mut_obj(doc);
    put_integer(doc, value, "version", 1);
    put_text(doc, value, "url", url);
    put_text(doc, value, "body_sha256", body_sha256);
    yyjson_mut_val *trust_value = yyjson_mut_obj(doc);
    put_text(doc, trust_value, "mode", trust.signature ? "signature" : "configured");
    put_texts(doc, trust_value, "certificate_sha256", trust.certificate_sha256);
    put_bool(doc, trust_value, "require_valid_until", trust.require_valid_until);
    put_value(doc, value, "trust", trust_value);
    put_value(doc, value, "feed_valid_until",
              feed_valid_until.has_value() ? text_value(doc, feed_valid_until.value())
                                           : yyjson_mut_null(doc));
    put_value(doc, value, "publication",
              publication.has_value() ? publication_json(doc, publication.value())
                                      : yyjson_mut_null(doc));
    yyjson_mut_val *skipped_value = yyjson_mut_obj(doc);
    for (const auto &[reason, count] : skipped) {
        yyjson_mut_obj_add(skipped_value, text_value(doc, reason), yyjson_mut_int(doc, count));
    }
    put_value(doc, value, "skipped", skipped_value);
    put_integer(doc, value, "descriptors", descriptor_count);
    put_text(doc, value, "descriptors_sha256", descriptors_sha256);
    return write_compact(doc, value, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

std::string encode_publication_logo_lines(const std::map<std::string, std::string> &logos) {
    std::string text;
    for (const auto &[path, source] : logos) {
        MutDoc holder = new_document();
        yyjson_mut_doc *doc = holder.get();
        yyjson_mut_val *line = yyjson_mut_arr(doc);
        yyjson_mut_arr_append(line, text_value(doc, path));
        yyjson_mut_arr_append(line, text_value(doc, source));
        text += write_compact(doc, line) + "\n";
    }
    return text;
}

std::string encode_publication_descriptor_line(const std::string &entity_id,
                                               const std::string &sha256,
                                               const std::optional<std::string> &valid_until,
                                               const std::vector<std::string> &roles,
                                               const std::vector<PublishedLogo> &logos) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *line = yyjson_mut_obj(doc);
    put_text(doc, line, "entity_id", entity_id);
    put_text(doc, line, "sha256", sha256);
    put_value(doc, line, "valid_until",
              valid_until.has_value() ? text_value(doc, valid_until.value())
                                      : yyjson_mut_null(doc));
    put_texts(doc, line, "roles", roles);
    yyjson_mut_val *logo_array = yyjson_mut_arr(doc);
    for (const PublishedLogo &logo : logos) {
        yyjson_mut_val *item = yyjson_mut_obj(doc);
        put_text(doc, item, "path", logo.path);
        put_text(doc, item, "text", logo.text);
        yyjson_mut_arr_append(logo_array, item);
    }
    put_value(doc, line, "logos", logo_array);
    return write_compact(doc, line) + "\n";
}

std::string canonical_verify_key(const std::string &url, const PublicationTrust &trust) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    put_integer(doc, root, "rules_version", 1);
    yyjson_mut_val *trust_value = yyjson_mut_obj(doc);
    put_texts(doc, trust_value, "certificate_sha256", trust.certificate_sha256);
    put_text(doc, trust_value, "mode", trust.signature ? "signature" : "configured");
    put_bool(doc, trust_value, "require_valid_until", trust.require_valid_until);
    put_value(doc, root, "trust", trust_value);
    put_text(doc, root, "url", url);
    return write_compact(doc, root);
}

std::string canonical_sign_inputs(const SignInputs &inputs) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    put_value(doc, root, "assets_base_url",
              inputs.assets_base_url.has_value() ? text_value(doc, inputs.assets_base_url.value())
                                                 : yyjson_mut_null(doc));
    put_text(doc, root, "certificate_sha256", inputs.certificate_sha256);
    put_text(doc, root, "descriptor_sha256", inputs.descriptor_sha256);
    if (inputs.feed_publication.has_value()) {
        yyjson_mut_val *publication = yyjson_mut_obj(doc);
        put_text(doc, publication, "creation_instant",
                 inputs.feed_publication->creation_instant.value_or(""));
        put_text(doc, publication, "publication_id",
                 inputs.feed_publication->publication_id.value_or(""));
        put_text(doc, publication, "publisher", inputs.feed_publication->publisher);
        put_value(doc, root, "feed_publication", publication);
    } else {
        put_value(doc, root, "feed_publication", yyjson_mut_null(doc));
    }
    if (inputs.mdrpi.has_value()) {
        yyjson_mut_val *mdrpi = yyjson_mut_obj(doc);
        put_text(doc, mdrpi, "creation_instant", inputs.mdrpi->creation_instant);
        put_text(doc, mdrpi, "publication_id", inputs.mdrpi->publication_id);
        put_text(doc, mdrpi, "publisher", inputs.mdrpi->publisher);
        put_value(doc, root, "mdrpi", mdrpi);
    } else {
        put_value(doc, root, "mdrpi", yyjson_mut_null(doc));
    }
    put_integer(doc, root, "rules_version", 1);
    put_text(doc, root, "signature_method", signature_method_word(inputs.signature_method));
    put_text(doc, root, "valid_until", inputs.valid_until);
    return write_compact(doc, root);
}

// An internal error for a verified.json that feed.verify did not write.
static Refusal bad_bundle(const std::string &message) {
    return Refusal{
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = ErrorDetail::JSON,
        .message = "verified.json of the bundle " + message,
    };
}

// The nullable text member `name` of a publication object of verified.json.
static std::optional<std::string> nullable_text(yyjson_val *object, const char *name) {
    yyjson_val *value = member_of(object, name);
    if (value == nullptr || yyjson_is_null(value)) {
        return std::nullopt;
    }
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw bad_bundle(std::string("has a ") + name + " that is not text");
    }
    return text;
}

VerifiedBundle decode_verified_bundle(const std::string &text) {
    Doc document = read_document(text);
    if (document == nullptr) {
        throw bad_bundle("is not JSON");
    }
    yyjson_val *root = yyjson_doc_get_root(document.get());
    std::optional<std::string> body = text_of(member_of(root, "body_sha256"));
    if (!yyjson_is_obj(root) || !body.has_value()) {
        throw bad_bundle("has no body_sha256");
    }
    VerifiedBundle bundle = {.body_sha256 = body.value(), .publication = std::nullopt};
    yyjson_val *publication = member_of(root, "publication");
    if (publication != nullptr && yyjson_is_obj(publication)) {
        std::optional<std::string> publisher = text_of(member_of(publication, "publisher"));
        if (!publisher.has_value()) {
            throw bad_bundle("has a publication with no publisher");
        }
        bundle.publication = PublicationInfoParams{
            .publisher = publisher.value(),
            .creation_instant = nullable_text(publication, "creation_instant"),
            .publication_id = nullable_text(publication, "publication_id"),
        };
    } else if (publication == nullptr || !yyjson_is_null(publication)) {
        throw bad_bundle("has no publication");
    }
    return bundle;
}

} // namespace json
