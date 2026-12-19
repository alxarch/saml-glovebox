#include "rpc.hpp"

#include <cstdint>
#include <exception>

#include <unistd.h>

#include "../json/request.hpp"
#include "../libraries.hpp"
#include "../limits.hpp"
#include "../log.hpp"
#include "../refusal.hpp"
#include "dispatch.hpp"

namespace rpc {

// An exception that is not a Refusal: the state of the process after it is not known, as
// after a time limit. Do not answer and do not serve the next request; the caller sees the
// exit status and starts a new process. The log has one line with the request and the text
// of the exception, so the operator knows why the process stopped. SPECIFICATION.md,
// section 4.4.
[[noreturn]] static void stop_for_exception(const Handled &handled, const char *message) {
    try {
        log_exception(handled.id, handled.method, message);
    } catch (...) {
        // The log line is not a reason to stay.
        _exit(EXIT_UNEXPECTED);
    }
    _exit(EXIT_UNEXPECTED);
}

Handled handle_line(const std::string &line, Mode mode) {
    Handled handled;
    clear_library_errors();
    try {
        json::Request request = json::read_request(line);
        handled.id = request.id;
        handled.method = request.method;
        handled.response = call_method(request, line, mode);
        if (handled.response.size() > MAX_RESPONSE_BYTES) {
            throw limit_error(ErrorDetail::RESPONSE_TOO_LARGE, "the response is too large");
        }
        return handled;
    } catch (const Refusal &refusal) {
        // The response to a bad request has the ID of the request if it has one.
        if (handled.id.empty()) {
            handled.id = json::read_request_id(line);
        }
        handled.code = static_cast<int32_t>(error_code(refusal.reason));
        handled.response = json::write_error_response(handled.id, refusal);
    } catch (const std::exception &error) {
        stop_for_exception(handled, error.what());
    } catch (...) {
        stop_for_exception(handled, "an exception of a type that is not known");
    }
    return handled;
}

Handled handle_too_long_line() {
    Refusal refusal = limit_error(ErrorDetail::REQUEST_TOO_LARGE, "the request line is too long");
    Handled handled = {
        .response = json::write_error_response("", refusal),
        .code = static_cast<int32_t>(error_code(refusal.reason)),
    };
    return handled;
}

} // namespace rpc
