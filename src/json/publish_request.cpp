// The request of `saml-glovebox feed verify` and `saml-glovebox publish`
// (publish-request.schema.json), and the two files of the host: source.json and the JSON
// file of a body (publish.hpp). Each object has one read function. The checks that need
// more than one value, and the certificates, come after the read of the whole file.
#include "publish.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../keys.hpp"
#include "../refusal.hpp"
#include "file_values.hpp"

namespace json {

static const size_t MAX_URL_BYTES = 4096;
static const size_t MAX_PEM_BYTES = 65536;
static const size_t MAX_NAME_BYTES = 1024;
// The ranges of the durations of the request, in seconds. SPECIFICATION.md, section 13.5.3.
static const int64_t HOUR = 3600;
static const int64_t THIRTY_DAYS = int64_t{30} * 86400;
static const int64_t YEAR = int64_t{366} * 86400;
static const double MAX_PRIORITY = 1e9;

// ---- The values of the request ----

// `trust` of a source, with the certificates as PEM text.
struct TrustValues {
    TrustMode mode = TrustMode::SIGNATURE;
    std::vector<std::string> certificates;
    bool require_valid_until = true;
};

// A source of the request.
struct SourceValues {
    std::string url;
    TrustValues trust;
    int64_t max_validity_seconds = 0;
    int64_t max_stale_seconds = 0;
};

// The request.
struct RequestValues {
    PublishSettings settings;
    std::vector<SourceValues> sources;
    std::vector<Channel> channels;
};

// ---- The read of the request ----

// `settings.mdrpi`: the publisher, or nothing for null.
static std::optional<std::string> read_mdrpi(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    std::string publisher;
    read_file_members(value, {
                                 {"publisher",
                                  [&publisher](yyjson_val *item) {
                                      publisher = file_bounded_text(item, MAX_NAME_BYTES);
                                  }},
                             });
    return publisher;
}

static PublishSettings read_settings(yyjson_val *value) {
    PublishSettings settings;
    read_file_members(
        value, {
                   {"valid_for_seconds",
                    [&settings](yyjson_val *item) {
                        settings.valid_for = Duration(file_number(item, HOUR, THIRTY_DAYS));
                    }},
                   {"republish_before_seconds",
                    [&settings](yyjson_val *item) {
                        settings.republish_before = Duration(file_number(item, HOUR, THIRTY_DAYS));
                    }},
                   {"keep_manifests",
                    [&settings](yyjson_val *item) {
                        settings.keep_manifests = file_number(item, 1, 100);
                    }},
                   {"mdrpi",
                    [&settings](yyjson_val *item) { settings.mdrpi_publisher = read_mdrpi(item); }},
               });
    return settings;
}

// `trust` of a source. The member `mode` selects the form: "signature" has `certificates`
// and `require_valid_until`, "configured" has `require_valid_until`. The text of each
// problem of `trust` starts with "Could not parse tagged union", so the refusal names
// `trust` and not a member of it.
static TrustValues read_trust(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw FileProblem{"Could not cast to object!"};
    }
    std::optional<std::string> word = text_of(member_of(value, "mode"));
    if (!word.has_value()) {
        throw FileProblem{"Could not parse tagged union: Could not find field 'mode' or type of "
                          "field was not a string."};
    }
    std::optional<TrustMode> mode = trust_mode_from_text(word.value());
    if (!mode.has_value()) {
        throw FileProblem{"Could not parse tagged union, could not match mode '" + word.value() +
                          "'. The following tags are allowed: signature, configured"};
    }
    TrustValues trust = {.mode = mode.value()};
    std::vector<FileMember> members = {{"mode", [](yyjson_val *) {}}};
    if (trust.mode == TrustMode::SIGNATURE) {
        members.push_back({"certificates", [&trust](yyjson_val *item) {
                               trust.certificates = file_bounded_texts(item, MAX_PEM_BYTES);
                               check_file_item_count(trust.certificates.size(), 1, 16);
                           }});
    }
    members.push_back({"require_valid_until", [&trust](yyjson_val *item) {
                           trust.require_valid_until = file_flag(item);
                       }});
    try {
        read_file_members(value, members);
    } catch (const FileProblem &problem) {
        throw FileProblem{"Could not parse tagged union with discriminator mode '" + word.value() +
                          "': " + problem.text};
    }
    return trust;
}

static SourceValues read_source(yyjson_val *value) {
    SourceValues source;
    read_file_members(
        value,
        {
            {"url",
             [&source](yyjson_val *item) { source.url = file_bounded_text(item, MAX_URL_BYTES); }},
            {"trust", [&source](yyjson_val *item) { source.trust = read_trust(item); }},
            {"max_validity_seconds",
             [&source](yyjson_val *item) {
                 source.max_validity_seconds = file_number(item, HOUR, YEAR);
             }},
            {"max_stale_seconds",
             [&source](yyjson_val *item) {
                 source.max_stale_seconds = file_number(item, HOUR, YEAR);
             }},
        });
    return source;
}

static std::vector<SourceValues> read_sources(yyjson_val *value) {
    std::vector<SourceValues> sources;
    for (yyjson_val *item : file_items(value)) {
        sources.push_back(read_source(item));
    }
    check_file_item_count(sources.size(), 1, 1000);
    return sources;
}

// The priority of a source of a channel: a finite number from -1e9 to 1e9.
static double read_priority(yyjson_val *value) {
    if (!yyjson_is_num(value)) {
        throw FileProblem{"wrong_type: the value must be a number"};
    }
    double number = yyjson_get_num(value);
    if (!std::isfinite(number) || number < -MAX_PRIORITY || number > MAX_PRIORITY) {
        throw FileProblem{"out_of_range: the number is out of range"};
    }
    return number;
}

static ChannelSource read_channel_source(yyjson_val *value) {
    ChannelSource source;
    read_file_members(
        value,
        {
            {"url",
             [&source](yyjson_val *item) { source.url = file_bounded_text(item, MAX_URL_BYTES); }},
            {"priority", [&source](yyjson_val *item) { source.priority = read_priority(item); }},
            {"omit",
             [&source](yyjson_val *item) {
                 source.omit = file_bounded_texts(item, MAX_NAME_BYTES);
                 check_file_item_count(source.omit.size(), 0, 100000);
             }},
        });
    return source;
}

static std::vector<ChannelSource> read_channel_sources(yyjson_val *value) {
    std::vector<ChannelSource> sources;
    for (yyjson_val *item : file_items(value)) {
        sources.push_back(read_channel_source(item));
    }
    check_file_item_count(sources.size(), 1, 1000);
    return sources;
}

// `assets_base_url` of a channel: a text, or nothing for null.
static std::optional<std::string> read_assets_base_url(yyjson_val *value) {
    if (yyjson_is_null(value)) {
        return std::nullopt;
    }
    return file_text_value(value);
}

static Channel read_channel(yyjson_val *value) {
    Channel channel;
    read_file_members(
        value, {
                   {"name", [&channel](yyjson_val *item) { channel.name = file_text_value(item); }},
                   {"sources",
                    [&channel](yyjson_val *item) { channel.sources = read_channel_sources(item); }},
                   {"assets_base_url",
                    [&channel](yyjson_val *item) {
                        channel.assets_base_url = read_assets_base_url(item);
                    }},
               });
    return channel;
}

static std::vector<Channel> read_channels(yyjson_val *value) {
    std::vector<Channel> channels;
    for (yyjson_val *item : file_items(value)) {
        channels.push_back(read_channel(item));
    }
    check_file_item_count(channels.size(), 1, 100);
    return channels;
}

static RequestValues read_request(yyjson_val *value) {
    RequestValues request;
    read_file_members(
        value,
        {
            {"version", [](yyjson_val *item) { file_number(item, 1, 1); }},
            {"settings", [&request](yyjson_val *item) { request.settings = read_settings(item); }},
            {"sources", [&request](yyjson_val *item) { request.sources = read_sources(item); }},
            {"channels", [&request](yyjson_val *item) { request.channels = read_channels(item); }},
        });
    return request;
}

// ---- The checks after the read ----

// True if `name` can be a directory name and a part of a URL path: 1 to 63 of a-z, 0-9,
// "_" and "-", and not "_" or "-" first.
static bool is_channel_name(const std::string &name) {
    if (name.empty() || name.size() > 63) {
        return false;
    }
    for (size_t i = 0; i < name.size(); i++) {
        char character = name[i];
        bool letter_or_digit =
            (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9');
        if (!letter_or_digit && (i == 0 || (character != '_' && character != '-'))) {
            return false;
        }
    }
    return true;
}

// The longest assets_base_url (section 13.5.14).
static const size_t MAX_ASSETS_BASE_URL_BYTES = 1024;

// True if `text` is an http or https URL with a host part that ends with "/", and has no "?",
// no "#", no white space and no control character (section 13.5.14).
static bool is_assets_base_url(std::string_view text) {
    bool https = text.starts_with("https://") && text.size() > 9;
    bool http = text.starts_with("http://") && text.size() > 8;
    if (!(https || http) || text.size() > MAX_ASSETS_BASE_URL_BYTES || !text.ends_with("/")) {
        return false;
    }
    size_t host = text.find("//") + 2;
    if (text[host] == '/') {
        return false;
    }
    for (char character : text) {
        if (static_cast<unsigned char>(character) <= 0x20 ||
            static_cast<unsigned char>(character) == 0x7f || character == '?' || character == '#') {
            return false;
        }
    }
    return true;
}

// The trust of the source `url`, with its certificates read.
static Trust trust_of(const TrustValues &trust, const std::string &url, const std::string &path) {
    if (trust.mode == TrustMode::CONFIGURED) {
        return ConfiguredTrust{.require_valid_until = trust.require_valid_until};
    }
    SignatureTrust result = {.require_valid_until = trust.require_valid_until};
    for (const std::string &pem : trust.certificates) {
        std::optional<Certificate> certificate = certificate_from_pem(pem);
        if (!certificate.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::CERTIFICATE,
                .message = "the file " + path +
                           " has a certificate that cannot be read, for "
                           "the source " +
                           url,
            };
        }
        result.certificates.push_back(certificate.value());
    }
    return result;
}

// Throws the refusal for a channel with a name or an assets_base_url that is not permitted.
static void check_channel(const Channel &channel, const std::string &path) {
    if (!is_channel_name(channel.name)) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::OUT_OF_RANGE,
            .message =
                "the file " + path + " has a channel name that is not permitted: " + channel.name,
        };
    }
    if (channel.assets_base_url.has_value() &&
        !is_assets_base_url(channel.assets_base_url.value())) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::OUT_OF_RANGE,
            .message = "the file " + path + " has an assets_base_url that is not an " +
                       "http or https URL that ends with /, for the channel " + channel.name,
        };
    }
}

PublishRequest decode_publish_request(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    RequestValues request;
    try {
        request = read_request(yyjson_doc_get_root(document.get()));
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
    PublishRequest result = {.settings = request.settings};
    for (const SourceValues &source : request.sources) {
        result.sources.push_back({
            .url = source.url,
            .trust = trust_of(source.trust, source.url, path),
            .max_validity = Duration(source.max_validity_seconds),
            .max_stale = Duration(source.max_stale_seconds),
        });
    }
    for (const Channel &channel : request.channels) {
        check_channel(channel, path);
        result.channels.push_back(channel);
    }
    return result;
}

// ---- The files of the host ----

std::string decode_source_url(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    std::string url;
    try {
        read_file_members(
            yyjson_doc_get_root(document.get()),
            {
                {"url", [&url](yyjson_val *item) { url = file_bounded_text(item, MAX_URL_BYTES); }},
            });
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
    return url;
}

Body decode_body(const std::string &text, const std::string &path) {
    Doc document = file_document(text, path);
    Body body;
    try {
        read_file_members(
            yyjson_doc_get_root(document.get()),
            {
                {"size",
                 [&body](yyjson_val *item) { body.size = file_number(item, 0, MAX_FILE_NUMBER); }},
                {"fetched_at", [&body](yyjson_val *item) { body.fetched_at = file_time(item); }},
                {"confirmed_at",
                 [&body](yyjson_val *item) { body.confirmed_at = file_time(item); }},
            });
    } catch (const FileProblem &problem) {
        throw file_refusal(path, problem.text);
    }
    return body;
}

} // namespace json
