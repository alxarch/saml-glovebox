#include "replay.hpp"

#include <cstdint>
#include <optional>
#include <string>

#include "files.hpp"
#include "refusal.hpp"
#include "times.hpp"

static const char REPLAY_KEY_PREFIX[] = "saml-glovebox-replay-v1";

ReplayContract postgres_replay_contract() {
    return ReplayContract{
        .authority = "gate",
        .dialect = "postgres",
        .contract_version = REPLAY_CONTRACT_VERSION,
        .schema_version = REPLAY_SCHEMA_VERSION,
        .function_version = REPLAY_FUNCTION_VERSION,
    };
}

std::string replay_key(const std::string &issuer, const std::string &assertion_id) {
    std::string bytes = REPLAY_KEY_PREFIX;
    bytes.push_back('\0');
    bytes += issuer;
    bytes.push_back('\0');
    bytes += assertion_id;
    return sha256_hex(bytes);
}

// The seconds of a time that a check already accepted. A missing or invalid time is a
// fault of the process: without it the entry would expire later than the assertion.
static int64_t required_seconds(const std::optional<std::string> &text, const char *what) {
    if (!text.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::REPLAY,
            .message = std::string("the accepted assertion has no ") + what,
        };
    }
    std::optional<int64_t> seconds = parse_utc_time(text.value());
    if (!seconds.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::REPLAY,
            .message = std::string("the accepted assertion has an invalid ") + what,
        };
    }
    return seconds.value();
}

ReplayEntry make_replay_entry(const ReplayEntryInput &input) {
    const std::string &issuer = input.issuer;
    const std::string &assertion_id = input.assertion_id;
    const std::optional<std::string> &conditions_not_on_or_after = input.conditions_not_on_or_after;
    const std::optional<std::string> &confirmation_not_on_or_after =
        input.confirmation_not_on_or_after;
    const int64_t clock_skew_seconds = input.clock_skew_seconds;
    // The subject confirmation check requires NotOnOrAfter. A missing value here is a
    // defect, not a message fault: fail closed instead of reporting a longer lifetime.
    int64_t earliest =
        required_seconds(confirmation_not_on_or_after, "subject confirmation NotOnOrAfter");
    if (conditions_not_on_or_after.has_value()) {
        int64_t conditions =
            required_seconds(conditions_not_on_or_after, "conditions NotOnOrAfter");
        if (conditions < earliest) {
            earliest = conditions;
        }
    }
    return ReplayEntry{
        .replay_key = replay_key(issuer, assertion_id),
        .expires_at_ms = (earliest + clock_skew_seconds) * 1000,
    };
}
