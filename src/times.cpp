#include "times.hpp"

#include <array>
#include <cstdint>
#include <ctime>

#include "refusal.hpp"

// True if the year has a leap day.
static bool is_leap_year(int64_t year) {
    return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
}

// The days in a month of a year. The month is 1 for January.
static int64_t days_in_month(int64_t year, int64_t month) {
    static const std::array<int64_t, 12> lengths = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return lengths[static_cast<size_t>(month - 1)];
}

// The number that the `count` digits at `position` of `text` are. Returns -1 if one of
// them is not a digit.
static int64_t digits(std::string_view text, size_t position, size_t count) {
    int64_t number = 0;
    for (size_t i = position; i < position + count; i++) {
        if (i >= text.size() || text[i] < '0' || text[i] > '9') {
            return -1;
        }
        number = number * 10 + (text[i] - '0');
    }
    return number;
}

std::optional<int64_t> parse_utc_time(std::string_view text) {
    // The fixed part is "YYYY-MM-DDThh:mm:ss": 19 characters.
    if (text.size() < 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':') {
        return std::nullopt;
    }
    int64_t year = digits(text, 0, 4);
    int64_t month = digits(text, 5, 2);
    int64_t day = digits(text, 8, 2);
    int64_t hour = digits(text, 11, 2);
    int64_t minute = digits(text, 14, 2);
    int64_t second = digits(text, 17, 2);
    // A day that the month does not have is not a date. Without this check, the calendar
    // arithmetic below would move 2099-02-30 to 2099-03-02: a message that is not valid
    // at that time would become valid for longer.
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return std::nullopt;
    }

    // After the seconds: an optional fraction, then "Z" and the end of the text.
    size_t position = 19;
    if (text[position] == '.') {
        position = position + 1;
        size_t first_digit = position;
        while (position < text.size() && text[position] >= '0' && text[position] <= '9') {
            position = position + 1;
        }
        if (position == first_digit) {
            return std::nullopt;
        }
    }
    if (position + 1 != text.size() || text[position] != 'Z') {
        return std::nullopt;
    }

    // The days from 1970-01-01, by the usual calculation with years that start in March
    // (so that the leap day is the last day of a year).
    if (month <= 2) {
        year = year - 1;
        month = month + 9;
    } else {
        month = month - 3;
    }
    int64_t era = year / 400;
    int64_t year_of_era = year - era * 400;
    int64_t day_of_year = (153 * month + 2) / 5 + day - 1;
    int64_t day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    int64_t days = era * 146097 + day_of_era - 719468;
    return days * 86400 + hour * 3600 + minute * 60 + second;
}

int64_t expect_unix_seconds(std::string_view text) {
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        throw Refusal{
            .reason = ErrorReason::CONDITION,
            .detail = ConditionCheck::TIME,
            .message = "a time is not a time in UTC",
            .data = ConditionErrorData{.check = ConditionCheck::TIME},
        };
    }
    return seconds.value();
}

int64_t now_seconds() {
    return static_cast<int64_t>(std::time(nullptr));
}

bool is_later_than(int64_t time, int64_t now) {
    return time > now;
}

std::string utc_seconds_text(int64_t seconds) {
    std::time_t value = static_cast<std::time_t>(seconds);
    std::tm parts = {};
    gmtime_r(&value, &parts);
    std::array<char, 32> text = {};
    std::strftime(text.data(), text.size(), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return std::string(text.data());
}
