// Time values of SAML: xs:dateTime in UTC.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// The seconds from 1970-01-01T00:00:00Z to a time in UTC, for example
// "2030-01-01T00:00:00Z" or "2030-01-01T00:00:00.5Z". The fraction of a second is ignored.
// Returns nothing for other text: a time with a time zone that is not Z is not accepted.
std::optional<int64_t> parse_utc_time(std::string_view text);

// The same for a time that a message has. Throws a Refusal ("time") for other text.
int64_t expect_unix_seconds(std::string_view text);

// The present time: seconds from 1970-01-01T00:00:00Z.
int64_t now_seconds();

// True if `time` is later than `now`: a limit at `time` has not been reached yet. A limit
// at `now` is reached, as for a lifetime "not after" its end.
bool is_later_than(int64_t time, int64_t now);

// The time `seconds` as a result gives it: UTC, to the second, with Z, for example
// "2030-01-01T00:00:00Z".
std::string utc_seconds_text(int64_t seconds);
