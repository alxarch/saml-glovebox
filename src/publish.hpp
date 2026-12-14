// The publication of a signed metadata directory. SPECIFICATION.md, section 13.5.
//
// Two commands:
// - `saml-glovebox feed verify` verifies one body of a feed and writes its descriptors to a
//   verified directory (stage A, src/feed_verify.cpp).
// - `saml-glovebox publish` makes the manifest of each channel from verified bodies only
//   (stage B, src/publish.cpp).
// The host runs stage A for each feed, several at a time, and stage B for each channel,
// several at a time.
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "command.hpp"
#include "descriptor.hpp"
#include "xml/stream.hpp"

// A point in time, to the second. A Time minus a Time is a Duration; a Time plus a Time
// does not compile.
using Time = std::chrono::sys_seconds;
using Duration = std::chrono::seconds;

// The result of a command, and its exit status (exit_code). SPECIFICATION.md, section 13.5.2.
enum class ExitStatus : uint8_t {
    // The work is done.
    OK,
    // A file cannot be read or written.
    IO,
    // The request, an option, the key or the certificate is not correct.
    INPUT,
    // A different run holds the lock.
    LOCKED,
    // `saml-glovebox publish`: one channel or more is not published.
    PARTIAL,
    // `saml-glovebox feed verify`: the body is refused.
    REFUSED,
};

// The number of an exit status.
int32_t exit_code(ExitStatus status);

// A SHA-256 as 64 lowercase hexadecimal digits. Each kind of hash has its own type, so that
// the compiler refuses one in the place of the other.
struct BodyHash {
    std::string hex;
    bool operator==(const BodyHash &other) const = default;
};
struct DescriptorHash {
    std::string hex;
    bool operator==(const DescriptorHash &other) const = default;
};

// True if `text` is 64 lowercase hexadecimal digits.
bool is_sha256_hex(std::string_view text);

// ---- The request ----

// The trust decision of a feed is one of two shapes, so that a feed cannot be "configured"
// and have certificates, or "signature" and have none (SPECIFICATION.md, section 13.5.3).
struct SignatureTrust {
    // The pinned certificates: one at least.
    std::vector<Certificate> certificates;
    bool require_valid_until = true;
};
struct ConfiguredTrust {
    bool require_valid_until = false;
};
using Trust = std::variant<SignatureTrust, ConfiguredTrust>;

// The pinned-certificate trust of a feed source, or nullptr for the configured mode.
const SignatureTrust *signature_trust(const Trust &trust);

// The configured trust of a feed source, or nullptr for the pinned-certificate mode.
const ConfiguredTrust *configured_trust(const Trust &trust);

// The two words of `trust.mode`.
enum class TrustMode : uint8_t { SIGNATURE, CONFIGURED };
const char *trust_mode_text(TrustMode mode);
std::optional<TrustMode> trust_mode_from_text(std::string_view text);

// One entry of `sources`.
struct FeedSource {
    std::string url;
    Trust trust;
    Duration max_validity{0};
    Duration max_stale{0};
};

// A source of a channel.
struct ChannelSource {
    std::string url;
    double priority = 0;
    std::vector<std::string> omit;
};

struct Channel {
    std::string name;
    std::vector<ChannelSource> sources;
    // The URL under which the server of the release serves the logos, or nothing: then the
    // logos keep their texts (section 13.5.14).
    std::optional<std::string> assets_base_url;
};

// The `settings` of the request.
struct PublishSettings {
    Duration valid_for{0};
    Duration republish_before{0};
    int64_t keep_manifests = 0;
    // The `publisher` of `mdrpi`, or nothing for no MDRPI element of the publisher.
    std::optional<std::string> mdrpi_publisher;
};

// The request, from publish-request.schema.json.
struct PublishRequest {
    PublishSettings settings;
    std::vector<FeedSource> sources;
    std::vector<Channel> channels;
};

// ---- The trust record of a verified body ----

// The trust settings that a body was verified with. A verified directory is used only if its
// record is equal to the record of the source in the request: a change of a pinned
// certificate makes a new verification.
struct TrustRecord {
    TrustMode mode = TrustMode::SIGNATURE;
    // The SHA-256 of the DER of each pinned certificate, in byte order.
    std::vector<std::string> certificate_sha256;
    bool require_valid_until = true;
    int64_t max_validity_seconds = 0;
    bool operator==(const TrustRecord &other) const = default;
};

TrustRecord trust_record(const FeedSource &source);

// ---- The downloads of the host ----

// One body that the host downloaded. SPECIFICATION.md, section 13.5.4.
struct Body {
    BodyHash hash;
    std::string path;
    int64_t size = 0;
    Time fetched_at;
    Time confirmed_at;
};

// ---- A verified body (stage A) ----

// One descriptor of a verified body.
struct VerifiedEntity {
    std::string entity_id;
    DescriptorHash hash;
    // The earliest validUntil of the descriptor and the groups around it, if one has one.
    std::optional<Time> valid_limit;
    // The texts (logo_path_text) of the mdui:Logo elements of its roles that have a path,
    // each one time, in the order of the document (section 13.5.14).
    std::vector<std::string> logos;
};

// verified.json and entities.jsonl of a verified directory.
struct VerifiedBody {
    std::string url;
    BodyHash body;
    Time verified_at;
    TrustRecord trust;
    // The validUntil of the root of the feed.
    std::optional<Time> feed_valid_until;
    std::optional<xml::PublicationValues> publication;
    std::map<std::string, int64_t> skipped;
    // The SHA-256 of the bytes of entities.jsonl. Stage B reads the file only if its bytes
    // have this hash.
    std::string entities_sha256;
    std::vector<VerifiedEntity> entities;
};

// refused.json of a body that stage A refused.
struct RefusedBody {
    std::string url;
    BodyHash body;
    Time refused_at;
    TrustRecord trust;
    std::string reason;
    std::string detail;
    std::string message;
};

// ---- A manifest (stage B) ----

struct ManifestSource {
    std::string url;
    BodyHash body;
    Time confirmed_at;
    // True if the body was the newest body of the source.
    bool newest = true;
    std::optional<Time> feed_valid_until;
    std::optional<xml::PublicationValues> publication;
};

// The inputs of a signature other than the descriptor: a change of one makes a new
// signature of each descriptor. SPECIFICATION.md, section 13.5.8.
struct SigningInputs {
    std::string certificate_sha256;
    std::optional<std::string> mdrpi_publisher;
    int64_t rules_version = 0;
    bool operator==(const SigningInputs &other) const = default;
};

// The logos of a channel with assets_base_url (section 13.5.14).
struct ManifestLogos {
    std::string base_url;
    // The number of lines of logos.jsonl.
    int64_t count = 0;
    bool operator==(const ManifestLogos &other) const = default;
};

// One line of logos.jsonl of a manifest: the path of a logo and its text.
struct LogoLine {
    std::string path;
    std::string text;
    auto operator<=>(const LogoLine &other) const = default;
};

// The text of an mdui:Logo with a path (section 13.5.14), from its text with the white space
// at its two ends removed: an http or https URL with no white space of at most 2048 bytes, as
// it is; or a base64 data URL of an image type of section 13.5.14 of at most 1.5 MiB, with
// each white space character removed. Nothing for a text with no path. The data is not
// decoded.
std::optional<std::string> logo_path_text(std::string_view text);

// The path of a logo text of logo_path_text: "<SHA-256 of the text, 64 hex>.png".
std::string logo_path(const std::string &text);

// manifest.json: the header of a manifest. The entities are in entities.jsonl.
struct Manifest {
    std::string channel;
    std::string manifest_id;
    Time published_at;
    std::string digest;
    // The earliest validUntil of the manifest.
    Time valid_until;
    SigningInputs signing_inputs;
    std::vector<ManifestSource> sources;
    int64_t entities = 0;
    std::map<std::string, int64_t> skipped;
    // Nothing for a channel with no assets_base_url.
    std::optional<ManifestLogos> logos;
};

// One line of entities.jsonl of a manifest.
struct ManifestEntity {
    std::string entity_id;
    // The index of its source in `sources` of manifest.json.
    size_t source = 0;
    DescriptorHash descriptor;
    Time valid_until;
    // The mdrpi:PublicationInfo that change 6 removed, or nothing.
    std::optional<xml::PublicationValues> removed_publication;
    // The logos key of its place in the store, or nothing (section 13.5.14).
    std::optional<std::string> logos_key;
};

// ---- The commands ----

// `saml-glovebox feed verify`. Throws StartError for a file or a request that is not correct.
ExitStatus run_feed_verify(const FeedVerify &command);

// `saml-glovebox publish`. Throws StartError for a file or a request that is not correct.
ExitStatus run_publish(const Publish &command);
