// The files of `saml-glovebox feed verify` and `saml-glovebox publish` with reflect-cpp
// (publish.hpp).
//
// Each file has a mirror struct: the names and the order of its members are the names and
// the order of the JSON, and reflect-cpp refuses a member that the struct does not have, a
// member that is two times in an object, a missing member and a value of another type. A
// member with limits has a value type of this file, which refuses a JSON value that does
// not agree when reflect-cpp reads it, and writes the value as it is:
// - BoundedText: a text with 1 to a maximum number of bytes;
// - BoundedNumber: an integer from a minimum to a maximum;
// - BoundedList: a list with a minimum and a maximum number of items;
// - Sha256Text: 64 lowercase hexadecimal digits;
// - TimeText: a time in UTC, to the second;
// - TrustModeWord: a word of `trust.mode`;
// - Nullable: a value or null. These files have null for "no value", so the member is
//   always there.
// A line of a JSON Lines file is an array of fixed items, a std::tuple. The conversions to
// the structs of publish.hpp make the checks that need more than one value.
#include "publish.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "../keys.hpp"
#include "../publish_common.hpp"
#include "../refusal.hpp"
#include "reflect.hpp"

namespace json {

static const size_t MAX_URL_BYTES = 4096;
static const size_t MAX_PEM_BYTES = 65536;
static const size_t MAX_NAME_BYTES = 1024;
// The ranges of the durations of the request, in seconds. SPECIFICATION.md, section 13.5.3.
static const int64_t HOUR = 3600;
static const int64_t THIRTY_DAYS = int64_t{30} * 86400;
static const int64_t YEAR = int64_t{366} * 86400;
static const double MAX_PRIORITY = 1e9;
static const int64_t MAX_NUMBER = std::numeric_limits<int64_t>::max();

// ---- The value types ----

template <size_t MaxBytes> struct BoundedText {
    std::string text;
};

template <int64_t Minimum, int64_t Maximum> struct BoundedNumber {
    int64_t number = 0;
};

template <class Item, size_t MinItems, size_t MaxItems> struct BoundedList {
    std::vector<Item> items;
};

struct Sha256Text {
    std::string hex;
};

struct TimeText {
    Time time;
};

struct TrustModeWord {
    TrustMode mode = TrustMode::SIGNATURE;
};

template <class T> struct Nullable {
    std::optional<T> value;
};

// The priority of a source of a channel: a finite number from -1e9 to 1e9.
struct PriorityNumber {
    double number = 0;
};

// The JSON text of `value`. Throws an internal error if yyjson cannot write it.
template <class T> static std::string file_text(const T &value, yyjson_write_flag flags) {
    std::optional<std::string> text = write_json(value, flags);
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::JSON,
            .message = "a JSON file cannot be written",
        };
    }
    return text.value();
}

// The kind of value of a cast that reflect-cpp could not make.
static std::string kind_of_cast(const std::string &error) {
    if (error.starts_with("Could not cast to string")) {
        return "text";
    }
    if (error.starts_with("Could not cast to boolean")) {
        return "true or false";
    }
    if (error.starts_with("Could not cast to object")) {
        return "an object";
    }
    if (error.starts_with("Could not cast to array")) {
        return "a list";
    }
    if (error.starts_with("Could not cast to int") || error.starts_with("Could not cast to uint")) {
        return "an integer";
    }
    return "of a different type";
}

// The text after "<prefix>" up to the next "'" of `error`.
static std::string quoted_name(const std::string &error, const std::string &prefix) {
    size_t end = error.find('\'', prefix.size());
    return error.substr(prefix.size(), end - prefix.size());
}

// The refusal "invalid_params" for the error text of reflect-cpp in the file `path`. The
// message names the file, the problem and the place of the value: the members from the
// root, with "." between them. reflect-cpp puts "Failed to parse field 'name': " in front of
// the error of a member, one time for each level.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static Refusal file_refusal(const std::string &path, const std::string &error_text) {
    static const std::string FIELD = "Failed to parse field '";
    std::string place;
    size_t at = 0;
    while (error_text.compare(at, FIELD.size(), FIELD) == 0) {
        size_t end = error_text.find("': ", at + FIELD.size());
        if (end == std::string::npos) {
            break;
        }
        if (!place.empty()) {
            place += ".";
        }
        place += error_text.substr(at + FIELD.size(), end - at - FIELD.size());
        at = end + 3;
    }
    std::string error = error_text.substr(at);
    std::string file = "the file " + path;
    std::string where = place.empty() ? " at the root" : " at " + place;

    static const std::string UNKNOWN = "Value named '";
    if (error.starts_with(UNKNOWN)) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::UNKNOWN_MEMBER,
            .message = file + " has a member that it must not have" + where + ": " +
                       quoted_name(error, UNKNOWN),
        };
    }
    static const std::string MISSING = "Field named '";
    if (error.starts_with(MISSING)) {
        return Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::MISSING_MEMBER,
            .message = file + " has no member " + quoted_name(error, MISSING) + where,
        };
    }
    size_t colon = error.find(": ");
    if (colon != std::string::npos) {
        const std::optional<ErrorDetail> detail =
            error_detail_from_text(std::string_view(error).substr(0, colon));
        if (detail.has_value()) {
            return Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = detail.value(),
                .message = file + " has a value that is not correct" + where + ": " +
                           error.substr(colon + 2),
            };
        }
    }
    return Refusal{
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = ErrorDetail::WRONG_TYPE,
        .message = file + " has a value that is not correct" + where + ": the value must be " +
                   kind_of_cast(error),
    };
}

// The value of type T of the JSON text of the file `path`. Throws the Refusal
// "invalid_params" for text that is not JSON, and for the first problem of its content.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
template <class T> static T file_value(const std::string &text, const std::string &path) {
    rfl::Result<T> read = read_json<T>(text);
    if (!read) {
        std::string error = read.error().what();
        if (error.starts_with("Could not parse document")) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::NOT_JSON,
                .message = "the file " + path + " is not JSON",
            };
        }
        throw file_refusal(path, error);
    }
    T value = std::move(read.value());
    return value;
}

} // namespace json

namespace rfl::parsing {

template <size_t MaxBytes>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::BoundedText<MaxBytes>,
              ::json::ReflectProcessors> {
    using Value = ::json::BoundedText<MaxBytes>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text) {
            return error("wrong_type: the value must be text");
        }
        if (text.value().empty() || text.value().size() > MaxBytes) {
            return error("out_of_range: the length of the text is not permitted");
        }
        return Value{.text = std::move(text.value())};
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const Value &value, const P &parent) {
        ::json::ReflectParser<std::string>::write(writer, value.text, parent);
    }
};

template <int64_t Minimum, int64_t Maximum>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::BoundedNumber<Minimum, Maximum>,
              ::json::ReflectProcessors> {
    using Value = ::json::BoundedNumber<Minimum, Maximum>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        Result<int64_t> number = reader.to_basic_type<int64_t>(var);
        if (!number) {
            return error("wrong_type: the value must be an integer");
        }
        if (number.value() < Minimum || number.value() > Maximum) {
            return error("out_of_range: the number is out of range");
        }
        return Value{.number = number.value()};
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const Value &value, const P &parent) {
        ::json::ReflectParser<int64_t>::write(writer, value.number, parent);
    }
};

template <class Item, size_t MinItems, size_t MaxItems>
struct Parser<::json::ReflectReader, ::json::ReflectWriter,
              ::json::BoundedList<Item, MinItems, MaxItems>, ::json::ReflectProcessors> {
    using Value = ::json::BoundedList<Item, MinItems, MaxItems>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        return ::json::ReflectParser<std::vector<Item>>::read(reader, var)
            .and_then([](std::vector<Item> &&items) -> Result<Value> {
                if (items.size() < MinItems || items.size() > MaxItems) {
                    return error("out_of_range: the number of items is not permitted");
                }
                return Value{.items = std::move(items)};
            });
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const Value &value, const P &parent) {
        ::json::ReflectParser<std::vector<Item>>::write(writer, value.items, parent);
    }
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::Sha256Text,
              ::json::ReflectProcessors> {
    static Result<::json::Sha256Text> read(const ::json::ReflectReader &reader,
                                           const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text || !is_sha256_hex(text.value())) {
            return error(
                "wrong_type: the value must be a SHA-256 as 64 lowercase hexadecimal digits");
        }
        return ::json::Sha256Text{.hex = std::move(text.value())};
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const ::json::Sha256Text &value,
                      const P &parent) {
        ::json::ReflectParser<std::string>::write(writer, value.hex, parent);
    }
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::TimeText,
              ::json::ReflectProcessors> {
    static Result<::json::TimeText> read(const ::json::ReflectReader &reader,
                                         const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text) {
            return error("wrong_type: the value must be a time in UTC");
        }
        std::optional<Time> time = parse_time(text.value());
        if (!time.has_value()) {
            return error("wrong_type: the value must be a time in UTC");
        }
        return ::json::TimeText{.time = time.value()};
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const ::json::TimeText &value,
                      const P &parent) {
        ::json::ReflectParser<std::string>::write(writer, time_text(value.time), parent);
    }
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::TrustModeWord,
              ::json::ReflectProcessors> {
    static Result<::json::TrustModeWord> read(const ::json::ReflectReader &reader,
                                              const ::json::ReflectInput &var) {
        Result<std::string> text = reader.to_basic_type<std::string>(var);
        if (!text) {
            return error("wrong_type: the value must be text");
        }
        std::optional<TrustMode> mode = trust_mode_from_text(text.value());
        if (!mode.has_value()) {
            return error("out_of_range: the word is not a trust mode");
        }
        return ::json::TrustModeWord{.mode = mode.value()};
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const ::json::TrustModeWord &value,
                      const P &parent) {
        ::json::ReflectParser<std::string>::write(writer, std::string(trust_mode_text(value.mode)),
                                                  parent);
    }
};

template <class T>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::Nullable<T>,
              ::json::ReflectProcessors> {
    using Value = ::json::Nullable<T>;

    static Result<Value> read(const ::json::ReflectReader &reader,
                              const ::json::ReflectInput &var) {
        if (reader.is_empty(var)) {
            return Value{};
        }
        return ::json::ReflectParser<T>::read(reader, var).transform([](T &&value) {
            return Value{.value = std::move(value)};
        });
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const Value &value, const P &parent) {
        if (value.value.has_value()) {
            ::json::ReflectParser<T>::write(writer, value.value.value(), parent);
        } else {
            Parent<::json::ReflectWriter>::add_null(writer, parent);
        }
    }
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::PriorityNumber,
              ::json::ReflectProcessors> {
    static Result<::json::PriorityNumber> read(const ::json::ReflectReader &reader,
                                               const ::json::ReflectInput &var) {
        Result<double> number = reader.to_basic_type<double>(var);
        if (!number) {
            return error("wrong_type: the value must be a number");
        }
        if (!std::isfinite(number.value()) || number.value() < -::json::MAX_PRIORITY ||
            number.value() > ::json::MAX_PRIORITY) {
            return error("out_of_range: the number is out of range");
        }
        return ::json::PriorityNumber{.number = number.value()};
    }
};

} // namespace rfl::parsing

namespace json {

// ---- The mirror structs ----

// The request (publish-request.schema.json).
struct MdrpiJson {
    BoundedText<MAX_NAME_BYTES> publisher;
};

struct SettingsJson {
    BoundedNumber<HOUR, THIRTY_DAYS> valid_for_seconds;
    BoundedNumber<HOUR, THIRTY_DAYS> republish_before_seconds;
    BoundedNumber<1, 100> keep_manifests;
    Nullable<MdrpiJson> mdrpi;
};

// The two forms of `trust`: the member `mode` selects the form.
struct SignatureTrustJson {
    using Tag = rfl::Literal<"signature">;
    BoundedList<BoundedText<MAX_PEM_BYTES>, 1, 16> certificates;
    bool require_valid_until = true;
};

struct ConfiguredTrustJson {
    using Tag = rfl::Literal<"configured">;
    bool require_valid_until = false;
};

using TrustJson = rfl::TaggedUnion<"mode", SignatureTrustJson, ConfiguredTrustJson>;

struct SourceJson {
    BoundedText<MAX_URL_BYTES> url;
    TrustJson trust;
    BoundedNumber<HOUR, YEAR> max_validity_seconds;
    BoundedNumber<HOUR, YEAR> max_stale_seconds;
};

struct ChannelSourceJson {
    BoundedText<MAX_URL_BYTES> url;
    PriorityNumber priority;
    BoundedList<BoundedText<MAX_NAME_BYTES>, 0, 100000> omit;
};

struct ChannelJson {
    std::string name;
    BoundedList<ChannelSourceJson, 1, 1000> sources;
    Nullable<std::string> assets_base_url;
};

struct RequestJson {
    BoundedNumber<1, 1> version;
    SettingsJson settings;
    BoundedList<SourceJson, 1, 1000> sources;
    BoundedList<ChannelJson, 1, 100> channels;
};

// The files of the host.
struct SourceFileJson {
    BoundedText<MAX_URL_BYTES> url;
};

struct BodyFileJson {
    BoundedNumber<0, MAX_NUMBER> size;
    TimeText fetched_at;
    TimeText confirmed_at;
};

// The parts of the files of the verified directories and of the manifests.
struct PublicationJson {
    std::string publisher;
    std::optional<BoundedText<MAX_NAME_BYTES>> creation_instant;
    std::optional<BoundedText<MAX_NAME_BYTES>> publication_id;
};

struct TrustRecordJson {
    TrustModeWord mode;
    std::vector<BoundedText<64>> certificate_sha256;
    bool require_valid_until = true;
    BoundedNumber<0, MAX_NUMBER> max_validity_seconds;
};

using SkippedJson = std::map<std::string, BoundedNumber<0, MAX_NUMBER>>;

// The version of verified.json. Version 3 has the logo texts with a path in entities.jsonl
// (section 13.5.14); stage A reads a body of an earlier version again.
static const int64_t VERIFIED_VERSION = 3;

struct VerifiedJson {
    BoundedNumber<VERIFIED_VERSION, VERIFIED_VERSION> version;
    std::string url;
    Sha256Text body_sha256;
    TimeText verified_at;
    TrustRecordJson trust;
    Nullable<TimeText> feed_valid_until;
    Nullable<PublicationJson> publication;
    SkippedJson skipped;
    BoundedNumber<0, MAX_NUMBER> entities;
    Sha256Text entities_sha256;
};

struct RefusedJson {
    BoundedNumber<1, 1> version;
    std::string url;
    Sha256Text body_sha256;
    TimeText refused_at;
    TrustRecordJson trust;
    std::string reason;
    std::string detail;
    std::string message;
};

struct SigningInputsJson {
    std::string certificate_sha256;
    Nullable<std::string> mdrpi_publisher;
    BoundedNumber<0, MAX_NUMBER> rules_version;
};

struct ManifestSourceJson {
    std::string url;
    Sha256Text body_sha256;
    TimeText confirmed_at;
    bool newest = true;
    Nullable<TimeText> feed_valid_until;
    Nullable<PublicationJson> publication;
};

struct ManifestLogosJson {
    std::string base_url;
    BoundedNumber<0, MAX_NUMBER> count;
};

struct ManifestJson {
    BoundedNumber<1, 1> version;
    std::string channel;
    std::string manifest_id;
    TimeText published_at;
    std::string digest;
    TimeText valid_until;
    SigningInputsJson signing_inputs;
    std::vector<ManifestSourceJson> sources;
    BoundedNumber<0, MAX_NUMBER> entities;
    SkippedJson skipped;
    Nullable<ManifestLogosJson> logos;
};

// A line of entities.jsonl of a verified directory: the entity ID, the hash of the
// descriptor, the earliest validUntil and the logo texts.
using VerifiedEntityLine =
    std::tuple<std::string, Sha256Text, Nullable<TimeText>, std::vector<std::string>>;

// A line of entities.jsonl of a manifest: the entity ID, the index of its source, the hash
// of the descriptor, validUntil, the removed mdrpi:PublicationInfo and the logos key.
using ManifestEntityLine = std::tuple<std::string, uint64_t, Sha256Text, TimeText,
                                      Nullable<PublicationJson>, Nullable<std::string>>;

// A line of logos.jsonl: the path of a logo and its text.
using LogoLineJson = std::tuple<std::string, std::string>;

// ---- The conversions ----

static PublicationJson to_json_form(const xml::PublicationValues &values) {
    PublicationJson result = {.publisher = values.publisher};
    if (values.creation_instant.has_value()) {
        result.creation_instant =
            BoundedText<MAX_NAME_BYTES>{.text = values.creation_instant.value()};
    }
    if (values.publication_id.has_value()) {
        result.publication_id = BoundedText<MAX_NAME_BYTES>{.text = values.publication_id.value()};
    }
    return result;
}

static Nullable<PublicationJson> to_json_form(const std::optional<xml::PublicationValues> &values) {
    if (!values.has_value()) {
        return {};
    }
    return {.value = to_json_form(values.value())};
}

static std::optional<xml::PublicationValues> to_model(const Nullable<PublicationJson> &value) {
    if (!value.value.has_value()) {
        return std::nullopt;
    }
    const PublicationJson &publication = value.value.value();
    xml::PublicationValues result = {.publisher = publication.publisher};
    if (publication.creation_instant.has_value()) {
        result.creation_instant = publication.creation_instant.value().text;
    }
    if (publication.publication_id.has_value()) {
        result.publication_id = publication.publication_id.value().text;
    }
    return result;
}

static Nullable<TimeText> to_json_form(const std::optional<Time> &time) {
    if (!time.has_value()) {
        return {};
    }
    return {.value = TimeText{.time = time.value()}};
}

static std::optional<Time> to_model(const Nullable<TimeText> &value) {
    if (!value.value.has_value()) {
        return std::nullopt;
    }
    return value.value.value().time;
}

static TrustRecordJson to_json_form(const TrustRecord &trust) {
    TrustRecordJson result = {
        .mode = {.mode = trust.mode},
        .require_valid_until = trust.require_valid_until,
        .max_validity_seconds = {.number = trust.max_validity_seconds},
    };
    for (const std::string &hash : trust.certificate_sha256) {
        result.certificate_sha256.push_back({.text = hash});
    }
    return result;
}

static TrustRecord to_model(const TrustRecordJson &value) {
    TrustRecord result = {
        .mode = value.mode.mode,
        .require_valid_until = value.require_valid_until,
        .max_validity_seconds = value.max_validity_seconds.number,
    };
    for (const BoundedText<64> &hash : value.certificate_sha256) {
        result.certificate_sha256.push_back(hash.text);
    }
    return result;
}

static SkippedJson to_json_form(const std::map<std::string, int64_t> &skipped) {
    SkippedJson result;
    for (const auto &[name, count] : skipped) {
        result[name] = {.number = count};
    }
    return result;
}

static std::map<std::string, int64_t> to_model(const SkippedJson &skipped) {
    std::map<std::string, int64_t> result;
    for (const auto &[name, count] : skipped) {
        result[name] = count.number;
    }
    return result;
}

// ---- The request ----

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

// The trust of the source `url`, one function for each form of `trust`.
static Trust to_model(const SignatureTrustJson &trust, const std::string &url,
                      const std::string &path) {
    SignatureTrust result = {.require_valid_until = trust.require_valid_until};
    for (const BoundedText<MAX_PEM_BYTES> &pem : trust.certificates.items) {
        std::optional<Certificate> certificate = certificate_from_pem(pem.text);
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

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static Trust to_model(const ConfiguredTrustJson &trust, const std::string &url,
                      const std::string &path) {
    (void)url;
    (void)path;
    return ConfiguredTrust{.require_valid_until = trust.require_valid_until};
}

static Trust to_model(const TrustJson &trust, const std::string &url, const std::string &path) {
    return trust.variant().visit(
        [&url, &path](const auto &form) { return to_model(form, url, path); });
}

static Channel to_model(const ChannelJson &channel, const std::string &path) {
    if (!is_channel_name(channel.name)) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::OUT_OF_RANGE,
            .message =
                "the file " + path + " has a channel name that is not permitted: " + channel.name,
        };
    }
    Channel result = {.name = channel.name};
    if (channel.assets_base_url.value.has_value()) {
        const std::string &base_url = channel.assets_base_url.value.value();
        if (!is_assets_base_url(base_url)) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::OUT_OF_RANGE,
                .message = "the file " + path + " has an assets_base_url that is not an " +
                           "http or https URL that ends with /, for the channel " + channel.name,
            };
        }
        result.assets_base_url = base_url;
    }
    for (const ChannelSourceJson &source : channel.sources.items) {
        ChannelSource item = {.url = source.url.text, .priority = source.priority.number};
        for (const BoundedText<MAX_NAME_BYTES> &entry : source.omit.items) {
            item.omit.push_back(entry.text);
        }
        result.sources.push_back(item);
    }
    return result;
}

PublishRequest decode_publish_request(const std::string &text, const std::string &path) {
    RequestJson request = file_value<RequestJson>(text, path);
    PublishRequest result = {
        .settings =
            {
                .valid_for = Duration(request.settings.valid_for_seconds.number),
                .republish_before = Duration(request.settings.republish_before_seconds.number),
                .keep_manifests = request.settings.keep_manifests.number,
            },
    };
    if (request.settings.mdrpi.value.has_value()) {
        result.settings.mdrpi_publisher = request.settings.mdrpi.value.value().publisher.text;
    }
    for (const SourceJson &source : request.sources.items) {
        result.sources.push_back({
            .url = source.url.text,
            .trust = to_model(source.trust, source.url.text, path),
            .max_validity = Duration(source.max_validity_seconds.number),
            .max_stale = Duration(source.max_stale_seconds.number),
        });
    }
    for (const ChannelJson &channel : request.channels.items) {
        result.channels.push_back(to_model(channel, path));
    }
    return result;
}

// ---- The files of the host ----

std::string decode_source_url(const std::string &text, const std::string &path) {
    return file_value<SourceFileJson>(text, path).url.text;
}

Body decode_body(const std::string &text, const std::string &path) {
    BodyFileJson body = file_value<BodyFileJson>(text, path);
    return {
        .size = body.size.number,
        .fetched_at = body.fetched_at.time,
        .confirmed_at = body.confirmed_at.time,
    };
}

// ---- verified.json, refused.json ----

std::string encode_verified(const VerifiedBody &verified) {
    const VerifiedJson file = {
        .version = {.number = VERIFIED_VERSION},
        .url = verified.url,
        .body_sha256 = {.hex = verified.body.hex},
        .verified_at = {.time = verified.verified_at},
        .trust = to_json_form(verified.trust),
        .feed_valid_until = to_json_form(verified.feed_valid_until),
        .publication = to_json_form(verified.publication),
        .skipped = to_json_form(verified.skipped),
        .entities = {.number = static_cast<int64_t>(verified.entities.size())},
        .entities_sha256 = {.hex = verified.entities_sha256},
    };
    return file_text(file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

VerifiedBody decode_verified(const std::string &text, const std::string &path) {
    VerifiedJson file = file_value<VerifiedJson>(text, path);
    return {
        .url = file.url,
        .body = {.hex = file.body_sha256.hex},
        .verified_at = file.verified_at.time,
        .trust = to_model(file.trust),
        .feed_valid_until = to_model(file.feed_valid_until),
        .publication = to_model(file.publication),
        .skipped = to_model(file.skipped),
        .entities_sha256 = file.entities_sha256.hex,
    };
}

std::string encode_refused(const RefusedBody &refused) {
    const RefusedJson file = {
        .version = {.number = 1},
        .url = refused.url,
        .body_sha256 = {.hex = refused.body.hex},
        .refused_at = {.time = refused.refused_at},
        .trust = to_json_form(refused.trust),
        .reason = refused.reason,
        .detail = refused.detail,
        .message = refused.message,
    };
    return file_text(file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

RefusedBody decode_refused(const std::string &text, const std::string &path) {
    RefusedJson file = file_value<RefusedJson>(text, path);
    return {
        .url = file.url,
        .body = {.hex = file.body_sha256.hex},
        .refused_at = file.refused_at.time,
        .trust = to_model(file.trust),
        .reason = file.reason,
        .detail = file.detail,
        .message = file.message,
    };
}

// ---- JSON Lines ----

// The lines of JSON Lines text: one array for each line that is not empty.
static std::vector<std::string> lines_of(const std::string &text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            end = text.size();
        }
        if (end > start) {
            lines.push_back(text.substr(start, end - start));
        }
        start = end + 1;
    }
    return lines;
}

std::string encode_verified_entities(const std::vector<VerifiedEntity> &entities) {
    std::string text;
    for (const VerifiedEntity &entity : entities) {
        const VerifiedEntityLine line = {entity.entity_id, Sha256Text{.hex = entity.hash.hex},
                                         to_json_form(entity.valid_limit), entity.logos};
        text += file_text(line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::vector<VerifiedEntity> decode_verified_entities(const std::string &text,
                                                     const std::string &path) {
    std::vector<VerifiedEntity> entities;
    for (const std::string &line : lines_of(text)) {
        VerifiedEntityLine items = file_value<VerifiedEntityLine>(line, path);
        entities.push_back({
            .entity_id = std::get<0>(items),
            .hash = {.hex = std::get<1>(items).hex},
            .valid_limit = to_model(std::get<2>(items)),
            .logos = std::get<3>(items),
        });
    }
    return entities;
}

// ---- manifest.json ----

std::string encode_manifest(const Manifest &manifest) {
    ManifestJson file = {
        .version = {.number = 1},
        .channel = manifest.channel,
        .manifest_id = manifest.manifest_id,
        .published_at = {.time = manifest.published_at},
        .digest = manifest.digest,
        .valid_until = {.time = manifest.valid_until},
        .signing_inputs =
            {
                .certificate_sha256 = manifest.signing_inputs.certificate_sha256,
                .mdrpi_publisher = {.value = manifest.signing_inputs.mdrpi_publisher},
                .rules_version = {.number = manifest.signing_inputs.rules_version},
            },
        .entities = {.number = manifest.entities},
        .skipped = to_json_form(manifest.skipped),
    };
    for (const ManifestSource &source : manifest.sources) {
        file.sources.push_back({
            .url = source.url,
            .body_sha256 = {.hex = source.body.hex},
            .confirmed_at = {.time = source.confirmed_at},
            .newest = source.newest,
            .feed_valid_until = to_json_form(source.feed_valid_until),
            .publication = to_json_form(source.publication),
        });
    }
    if (manifest.logos.has_value()) {
        file.logos.value = ManifestLogosJson{
            .base_url = manifest.logos.value().base_url,
            .count = {.number = manifest.logos.value().count},
        };
    }
    return file_text(file, YYJSON_WRITE_PRETTY_TWO_SPACES) + "\n";
}

Manifest decode_manifest(const std::string &text, const std::string &path) {
    ManifestJson file = file_value<ManifestJson>(text, path);
    Manifest manifest = {
        .channel = file.channel,
        .manifest_id = file.manifest_id,
        .published_at = file.published_at.time,
        .digest = file.digest,
        .valid_until = file.valid_until.time,
        .signing_inputs =
            {
                .certificate_sha256 = file.signing_inputs.certificate_sha256,
                .mdrpi_publisher = file.signing_inputs.mdrpi_publisher.value,
                .rules_version = file.signing_inputs.rules_version.number,
            },
        .entities = file.entities.number,
        .skipped = to_model(file.skipped),
    };
    for (const ManifestSourceJson &source : file.sources) {
        manifest.sources.push_back({
            .url = source.url,
            .body = {.hex = source.body_sha256.hex},
            .confirmed_at = source.confirmed_at.time,
            .newest = source.newest,
            .feed_valid_until = to_model(source.feed_valid_until),
            .publication = to_model(source.publication),
        });
    }
    if (file.logos.value.has_value()) {
        manifest.logos = ManifestLogos{
            .base_url = file.logos.value.value().base_url,
            .count = file.logos.value.value().count.number,
        };
    }
    return manifest;
}

std::string encode_manifest_entities(const std::vector<ManifestEntity> &entities) {
    std::string text;
    for (const ManifestEntity &entity : entities) {
        const ManifestEntityLine line = {entity.entity_id,
                                         static_cast<uint64_t>(entity.source),
                                         Sha256Text{.hex = entity.descriptor.hex},
                                         TimeText{.time = entity.valid_until},
                                         to_json_form(entity.removed_publication),
                                         Nullable<std::string>{.value = entity.logos_key}};
        text += file_text(line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::vector<ManifestEntity> decode_manifest_entities(const std::string &text,
                                                     const std::string &path) {
    std::vector<ManifestEntity> entities;
    for (const std::string &line : lines_of(text)) {
        ManifestEntityLine items = file_value<ManifestEntityLine>(line, path);
        entities.push_back({
            .entity_id = std::get<0>(items),
            .source = static_cast<size_t>(std::get<1>(items)),
            .descriptor = {.hex = std::get<2>(items).hex},
            .valid_until = std::get<3>(items).time,
            .removed_publication = to_model(std::get<4>(items)),
            .logos_key = std::get<5>(items).value,
        });
    }
    return entities;
}

// ---- logos.jsonl ----

std::string encode_logo_lines(const std::vector<LogoLine> &lines) {
    std::string text;
    for (const LogoLine &logo : lines) {
        const LogoLineJson line = {logo.path, logo.text};
        text += file_text(line, YYJSON_WRITE_NOFLAG) + "\n";
    }
    return text;
}

} // namespace json
