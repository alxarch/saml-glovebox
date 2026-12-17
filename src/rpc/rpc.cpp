#include "rpc.hpp"

#include <cstdint>
#include <exception>

#include <unistd.h>

#include "../json/request.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "dispatch.hpp"

namespace rpc {

Handled handle_line(const std::string &line, Mode mode) {
    Handled handled;
    try {
        json::Request request = json::read_request(line);
        handled.id = request.id;
        handled.method = request.method;
        handled.response = call_method(request, line, mode);
        if (handled.response.size() > MAX_RESPONSE_BYTES) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::RESPONSE_TOO_LARGE,
                .message = "the response is too large",
            };
        }
        return handled;
    } catch (const Refusal &refusal) {
        // The response to a bad request has the ID of the request if it has one.
        if (handled.id.empty()) {
            handled.id = json::read_request_id(line);
        }
        handled.code = static_cast<int32_t>(error_code(refusal.reason));
        handled.response = json::write_error_response(handled.id, refusal);
    } catch (...) {
        // An exception that is not a Refusal: the state of the process after it is not
        // known, as after a time limit. Do not answer and do not serve the next request;
        // the caller sees the exit status and starts a new process. SPECIFICATION.md,
        // section 4.4.
        _exit(EXIT_UNEXPECTED);
    }
    return handled;
}

Handled handle_too_long_line() {
    Refusal refusal = Refusal{
        .reason = ErrorReason::LIMIT,
        .detail = ErrorDetail::REQUEST_TOO_LARGE,
        .message = "the request line is too long",
    };
    Handled handled = {
        .response = json::write_error_response("", refusal),
        .code = static_cast<int32_t>(error_code(refusal.reason)),
    };
    return handled;
}

} // namespace rpc
