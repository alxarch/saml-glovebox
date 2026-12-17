// The response replay contract between the process and the gate. SPECIFICATION.md,
// section 6.6.
//
// The process is sealed: it has no database client and no network. It reports one replay
// entry for each accepted assertion and the contract that the gate needs to reserve the
// keys. The gate executes the fixed function of the contract; the process never sends SQL
// or a function name.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

// The version of the JSON contract of `replay` and `replay_contract`.
const int64_t REPLAY_CONTRACT_VERSION = 1;
// The version of the SQL schema and of the gate function. They change together with the
// DDL that `saml-glovebox sql migrations` writes.
const int64_t REPLAY_SCHEMA_VERSION = 1;
const int64_t REPLAY_FUNCTION_VERSION = 1;
// The gate maps this version to a function name in a fixed allowlist. The name is here for
// the operator and for the tests; it is not in the JSON-RPC result.
inline constexpr char REPLAY_FUNCTION_NAME[] = "saml_glovebox.lock_replay_v1";
// The most entries that one response can have. The gate function refuses a longer array.
const size_t REPLAY_MAX_ENTRIES = 256;

// One assertion that the gate must reserve. `replay_key` is the lowercase hexadecimal
// SHA-256 of the issuer and the assertion ID; the raw values are not in the key.
struct ReplayEntry {
    std::string replay_key;
    int64_t expires_at_ms = 0;
};

// The versions of the backend that the gate uses. PostgreSQL sets `schema_version` and
// `function_version`. A future Redis backend sets `script_version` and `script_sha256`
// instead; the other fields stay.
struct ReplayContract {
    // "gate": the gate owns the database and the transaction.
    std::string authority;
    // "postgres" now; "redis" later.
    std::string dialect;
    int64_t contract_version = REPLAY_CONTRACT_VERSION;
    std::optional<int64_t> schema_version;
    std::optional<int64_t> function_version;
    std::optional<int64_t> script_version;
    std::optional<std::string> script_sha256;
};

// What `process.describe` reports: the process only reports entries, it does not reserve them.
struct ReplayReport {
    // "report": the process never reserves a key.
    std::string mode;
    ReplayContract contract;
};

// The contract of the PostgreSQL backend of this version.
ReplayContract postgres_replay_contract();

// SHA-256("saml-glovebox-replay-v1" || 0x00 || issuer || 0x00 || assertion_id), as 64 lowercase
// hexadecimal digits. NUL cannot occur in the text of XML 1.0, so the separators are
// unambiguous.
std::string replay_key(const std::string &issuer, const std::string &assertion_id);

// The accepted assertion values for one replay entry.
struct ReplayEntryInput {
    const std::string &issuer;
    const std::string &assertion_id;
    const std::optional<std::string> &conditions_not_on_or_after;
    const std::optional<std::string> &confirmation_not_on_or_after;
    int64_t clock_skew_seconds;
};

// One entry for an accepted assertion. `expires_at_ms` is the earliest of the conditions
// and the accepted subject confirmation, plus the clock skew, in Unix milliseconds. The
// confirmation time is required: it is a check of section 6.6. Throws the Refusal
// "internal_error" if it is missing, so that the process never reports a weaker entry.
ReplayEntry make_replay_entry(const ReplayEntryInput &input);
