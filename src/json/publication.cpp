// The JSON parameters and results of feed.verify and descriptor.sign.
#include "publication.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <yyjson.h>

#include "../keys.hpp"
#include "../publication.hpp"
#include "../refusal.hpp"
#include "../times.hpp"
#include "params.hpp"
#include "yy.hpp"

namespace json {

static Refusal invalid_params(ErrorDetail detail, const std::string &message) {
    return Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = detail,
        .message = message,
    };
}

static bool is_absolute_path(const std::string &text) {
    return !text.empty() && text.size() <= 4096 && text[0] == '/' &&
           text.find('\0') == std::string::npos && text.find("/../") == std::string::npos &&
           !text.ends_with("/..");
}

static int64_t parse_time_param(const std::string &text, const std::string &name) {
    if (text.size() != 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') {
        throw invalid_params(ErrorDetail::WRONG_TYPE,
                             name + " must be an absolute UTC time with whole seconds");
    }
    if (text[17] == '6' && text[18] == '0') {
        throw invalid_params(ErrorDetail::WRONG_TYPE, name + " must not have a leap second");
    }
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        throw invalid_params(ErrorDetail::WRONG_TYPE, name + " is not a correct UTC time");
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

static PublicationInfoParams read_publication_info(yyjson_val *value, std::string_view name) {
    Members members = expect_members(value, name);
    PublicationInfoParams result;
    bool has_publisher = false;
    bool has_creation = false;
    bool has_id = false;
    while (members.next()) {
        if (members.take("publisher")) {
            result.publisher = expect_text(members.value, "publisher", 1024);
            has_publisher = true;
        } else if (members.take("creation_instant")) {
            has_creation = true;
            if (!yyjson_is_null(members.value)) {
                result.creation_instant = expect_text(members.value, "creation_instant", 1024);
            }
        } else if (members.take("publication_id")) {
            has_id = true;
            if (!yyjson_is_null(members.value)) {
                result.publication_id = expect_text(members.value, "publication_id", 1024);
            }
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_publisher) {
        throw missing_parameter("publisher");
    }
    if (!has_creation) {
        throw missing_parameter("creation_instant");
    }
    if (!has_id) {
        throw missing_parameter("publication_id");
    }
    return result;
}

static PublicationTrust read_trust(yyjson_val *value) {
    Members members = expect_members(value, "trust");
    std::string mode;
    std::vector<std::string> certificates;
    std::optional<bool> require_valid_until;
    bool has_mode = false;
    bool has_certificates = false;
    while (members.next()) {
        if (members.take("mode")) {
            mode = expect_word(members.value, "mode");
            has_mode = true;
        } else if (members.take("certificates")) {
            has_certificates = true;
            std::vector<yyjson_val *> items = expect_items(members.value, "certificates");
            if (items.empty() || items.size() > 16) {
                throw invalid_params(ErrorDetail::OUT_OF_RANGE,
                                     "source.trust.certificates must have 1 to 16 items");
            }
            for (yyjson_val *item : items) {
                certificates.push_back(expect_text(item, "certificates", 65536));
            }
        } else if (members.take("require_valid_until")) {
            require_valid_until = expect_bool(members.value, "require_valid_until");
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_mode) {
        throw missing_parameter("mode");
    }
    if (!require_valid_until.has_value()) {
        throw missing_parameter("require_valid_until");
    }
    PublicationTrust result;
    if (mode == "signature") {
        if (!has_certificates) {
            throw missing_parameter("certificates");
        }
        result.signature = true;
        for (const std::string &pem : certificates) {
            std::optional<Certificate> certificate = certificate_from_pem(pem);
            if (!certificate.has_value()) {
                throw invalid_params(ErrorDetail::CERTIFICATE,
                                     "a trust certificate is not a PEM certificate");
            }
            result.certificates.push_back(certificate.value());
            result.certificate_sha256.push_back(certificate.value().sha256);
        }
        std::sort(result.certificate_sha256.begin(), result.certificate_sha256.end());
    } else if (mode == "configured") {
        if (has_certificates) {
            throw invalid_params(ErrorDetail::UNKNOWN_PARAMETER,
                                 "configured trust must not have certificates");
        }
        result.signature = false;
    } else {
        throw invalid_params(ErrorDetail::WRONG_TYPE,
                             "source.trust.mode must be signature or configured");
    }
    result.require_valid_until = require_valid_until.value();
    return result;
}

FeedVerifyParams decode_feed_verify_params(const std::string &line) {
    Params params = read_params(line);
    Members members = members_of_params(params);
    FeedVerifyParams result;
    bool has_version = false;
    bool has_input = false;
    bool has_out_dir = false;
    bool has_source = false;
    while (members.next()) {
        if (members.take("version")) {
            result.version = expect_integer(members.value, "version", 1, 1);
            has_version = true;
        } else if (members.take("input")) {
            result.input = expect_any_text(members.value, "input");
            if (!is_absolute_path(result.input)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE, "input must be an absolute path");
            }
            has_input = true;
        } else if (members.take("out_dir")) {
            result.out_dir = expect_any_text(members.value, "out_dir");
            if (!is_absolute_path(result.out_dir)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE, "out_dir must be an absolute path");
            }
            has_out_dir = true;
        } else if (members.take("source")) {
            Members source = expect_members(members.value, "source");
            bool has_url = false;
            bool has_trust = false;
            while (source.next()) {
                if (source.take("url")) {
                    result.url = expect_any_text(source.value, "url");
                    if (!is_source_url(result.url)) {
                        throw invalid_params(ErrorDetail::WRONG_TYPE,
                                             "source.url must be an http, https or file URL");
                    }
                    has_url = true;
                } else if (source.take("trust")) {
                    result.trust = read_trust(source.value);
                    has_trust = true;
                } else {
                    throw unknown_parameter();
                }
            }
            if (!has_url) {
                throw missing_parameter("url");
            }
            if (!has_trust) {
                throw missing_parameter("trust");
            }
            has_source = true;
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_version) {
        throw missing_parameter("version");
    }
    if (!has_input) {
        throw missing_parameter("input");
    }
    if (!has_out_dir) {
        throw missing_parameter("out_dir");
    }
    if (!has_source) {
        throw missing_parameter("source");
    }
    return result;
}

static MdrpiParams read_mdrpi(yyjson_val *value) {
    Members members = expect_members(value, "mdrpi");
    MdrpiParams result;
    bool has_publisher = false;
    bool has_creation = false;
    bool has_id = false;
    while (members.next()) {
        if (members.take("publisher")) {
            result.publisher = expect_text(members.value, "publisher", 1024);
            has_publisher = true;
        } else if (members.take("creation_instant")) {
            result.creation_instant = expect_text(members.value, "creation_instant", 1024);
            (void)parse_time_param(result.creation_instant, "mdrpi.creation_instant");
            has_creation = true;
        } else if (members.take("publication_id")) {
            result.publication_id = expect_text(members.value, "publication_id", 1024);
            has_id = true;
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_publisher) {
        throw missing_parameter("publisher");
    }
    if (!has_creation) {
        throw missing_parameter("creation_instant");
    }
    if (!has_id) {
        throw missing_parameter("publication_id");
    }
    return result;
}

DescriptorSignParams decode_descriptor_sign_params(const std::string &line) {
    Params params = read_params(line);
    Members members = members_of_params(params);
    DescriptorSignParams result;
    bool has_version = false;
    bool has_input = false;
    bool has_out_dir = false;
    bool has_now = false;
    bool has_max = false;
    bool has_method = false;
    bool has_mdrpi = false;
    bool has_publication = false;
    bool has_assets = false;
    while (members.next()) {
        if (members.take("version")) {
            result.version = expect_integer(members.value, "version", 1, 1);
            has_version = true;
        } else if (members.take("input")) {
            result.input = expect_any_text(members.value, "input");
            if (!is_absolute_path(result.input)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE, "input must be an absolute path");
            }
            has_input = true;
        } else if (members.take("out_dir")) {
            result.out_dir = expect_any_text(members.value, "out_dir");
            if (!is_absolute_path(result.out_dir)) {
                throw invalid_params(ErrorDetail::WRONG_TYPE, "out_dir must be an absolute path");
            }
            has_out_dir = true;
        } else if (members.take("now")) {
            result.now_text = expect_any_text(members.value, "now");
            result.now = parse_time_param(result.now_text, "now");
            has_now = true;
        } else if (members.take("max_valid_until")) {
            result.max_valid_until_text = expect_any_text(members.value, "max_valid_until");
            result.max_valid_until =
                parse_time_param(result.max_valid_until_text, "max_valid_until");
            has_max = true;
        } else if (members.take("signature_method")) {
            std::string word = expect_word(members.value, "signature_method");
            if (word != "rsa-sha256" && word != "rsa-pss-sha256" && word != "ecdsa-sha256") {
                throw invalid_params(ErrorDetail::FORMAT,
                                     "signature_method must be rsa-sha256, rsa-pss-sha256 or "
                                     "ecdsa-sha256");
            }
            std::optional<SignatureMethod> method = signature_method_from_word(word);
            if (!method.has_value()) {
                throw invalid_params(ErrorDetail::FORMAT, "signature_method is not known");
            }
            result.signature_method = method.value();
            has_method = true;
        } else if (members.take("mdrpi")) {
            if (!yyjson_is_null(members.value)) {
                result.mdrpi = read_mdrpi(members.value);
            }
            has_mdrpi = true;
        } else if (members.take("feed_publication")) {
            if (!yyjson_is_null(members.value)) {
                result.feed_publication = read_publication_info(members.value, "feed_publication");
            }
            has_publication = true;
        } else if (members.take("assets_base_url")) {
            if (!yyjson_is_null(members.value)) {
                std::string url = expect_any_text(members.value, "assets_base_url");
                if (url.size() < 10 || url.size() > 1024 || !url.starts_with("http") ||
                    !url.ends_with("/")) {
                    throw invalid_params(
                        ErrorDetail::WRONG_TYPE,
                        "assets_base_url must be an http or https URL that ends with /");
                }
                result.assets_base_url = url;
            }
            has_assets = true;
        } else {
            throw unknown_parameter();
        }
    }
    if (!has_version) {
        throw missing_parameter("version");
    }
    if (!has_input) {
        throw missing_parameter("input");
    }
    if (!has_out_dir) {
        throw missing_parameter("out_dir");
    }
    if (!has_now) {
        throw missing_parameter("now");
    }
    if (!has_max) {
        throw missing_parameter("max_valid_until");
    }
    if (!has_method) {
        throw missing_parameter("signature_method");
    }
    if (!has_mdrpi) {
        throw missing_parameter("mdrpi");
    }
    if (!has_publication) {
        throw missing_parameter("feed_publication");
    }
    if (!has_assets) {
        throw missing_parameter("assets_base_url");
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
              result.feed_valid_until.has_value()
                  ? text_value(doc, result.feed_valid_until.value())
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
        yyjson_mut_obj_add(skipped_value, text_value(doc, reason),
                           yyjson_mut_int(doc, count));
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

static std::string canonical_publication(const std::optional<PublicationInfoParams> &publication) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "creation_instant",
             publication.has_value() ? publication->creation_instant.value_or("") : "");
    put_text(doc, object, "publication_id",
             publication.has_value() ? publication->publication_id.value_or("") : "");
    put_text(doc, object, "publisher",
             publication.has_value() ? publication->publisher : "");
    return write_compact(doc, object);
}

std::string canonical_sign_inputs(const DescriptorSignParams &params,
                                  const std::string &descriptor_sha256,
                                  const std::string &certificate_sha256,
                                  const std::string &valid_until) {
    MutDoc holder = new_document();
    yyjson_mut_doc *doc = holder.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    put_value(doc, root, "assets_base_url",
              params.assets_base_url.has_value()
                  ? text_value(doc, params.assets_base_url.value())
                  : yyjson_mut_null(doc));
    put_text(doc, root, "certificate_sha256", certificate_sha256);
    put_text(doc, root, "descriptor_sha256", descriptor_sha256);
    if (params.feed_publication.has_value()) {
        yyjson_mut_val *publication = yyjson_mut_obj(doc);
        put_text(doc, publication, "creation_instant",
                 params.feed_publication->creation_instant.value_or(""));
        put_text(doc, publication, "publication_id",
                 params.feed_publication->publication_id.value_or(""));
        put_text(doc, publication, "publisher", params.feed_publication->publisher);
        put_value(doc, root, "feed_publication", publication);
    } else {
        put_value(doc, root, "feed_publication", yyjson_mut_null(doc));
    }
    if (params.mdrpi.has_value()) {
        yyjson_mut_val *mdrpi = yyjson_mut_obj(doc);
        put_text(doc, mdrpi, "creation_instant", params.mdrpi->creation_instant);
        put_text(doc, mdrpi, "publication_id", params.mdrpi->publication_id);
        put_text(doc, mdrpi, "publisher", params.mdrpi->publisher);
        put_value(doc, root, "mdrpi", mdrpi);
    } else {
        put_value(doc, root, "mdrpi", yyjson_mut_null(doc));
    }
    put_integer(doc, root, "rules_version", 1);
    put_text(doc, root, "signature_method", signature_method_word(params.signature_method));
    put_text(doc, root, "valid_until", valid_until);
    return write_compact(doc, root);
}

} // namespace json
