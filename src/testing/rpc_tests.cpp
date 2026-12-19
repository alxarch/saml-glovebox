// The C++ unit test of the request loop catch-all: an exception that is not a Refusal
// stops the process with EXIT_UNEXPECTED. The exit is checked in a child process.
#include <doctest/doctest.h>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/err.h>

#include "../json/request.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "../rpc/rpc.hpp"

// Runs the request loop in a child process and returns its exit status. Sets `log` to the
// text that the child wrote to stderr.
static int run_child(std::string &log) {
    int ends[2] = {-1, -1};
    if (pipe(ends) != 0) {
        throw std::runtime_error("cannot make a pipe for the request-loop test");
    }
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the request-loop test");
    }
    if (child == 0) {
        dup2(ends[1], STDERR_FILENO);
        close(ends[0]);
        close(ends[1]);
        (void)rpc::handle_line(R"({"jsonrpc":"2.0","id":1,"method":"unit.throw"})", Mode::SP);
        _exit(0);
    }
    close(ends[1]);
    char buffer[4096];
    for (;;) {
        const ssize_t count = read(ends[0], buffer, sizeof(buffer));
        if (count <= 0) {
            break;
        }
        log.append(buffer, static_cast<size_t>(count));
    }
    close(ends[0]);
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        throw std::runtime_error("cannot wait for the request-loop test");
    }
    if (!WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

TEST_CASE("rpc request loop") {
    SUBCASE("an unexpected exception stops with the unexpected status") {
        std::string log;
        CHECK_EQ(run_child(log), EXIT_UNEXPECTED);
        // One log line says why: the request and the text of the exception.
        CHECK_EQ(std::count(log.begin(), log.end(), '\n'), 1);
        CHECK(log.find(R"("level":"error")") != std::string::npos);
        CHECK(log.find(R"("event":"stop")") != std::string::npos);
        CHECK(log.find(R"("cause":"exception")") != std::string::npos);
        CHECK(log.find(R"("id":"1")") != std::string::npos);
        CHECK(log.find(R"("method":"unit.throw")") != std::string::npos);
        CHECK(log.find(R"("message":"a test exception")") != std::string::npos);
    }
    SUBCASE("an OpenSSL error of before is not there after a request") {
        ERR_raise(ERR_LIB_USER, ERR_R_INTERNAL_ERROR);
        CHECK_NE(ERR_peek_error(), 0UL);
        (void)rpc::handle_line("{}", Mode::SP);
        CHECK_EQ(ERR_peek_error(), 0UL);
    }
    SUBCASE("a response at the limit is returned") {
        const rpc::Handled handled = rpc::handle_line(
            R"({"jsonrpc":"2.0","id":1,"method":"unit.response_at_limit"})", Mode::SP);
        CHECK_EQ(handled.code, 0);
        CHECK_EQ(handled.response.size(), MAX_RESPONSE_BYTES);
    }
    SUBCASE("a response over the limit is refused") {
        const rpc::Handled handled = rpc::handle_line(
            R"({"jsonrpc":"2.0","id":1,"method":"unit.response_over_limit"})", Mode::SP);
        CHECK_EQ(handled.code, CODE_LIMIT);
        CHECK(handled.response.find("response_too_large") != std::string::npos);
    }
    SUBCASE("an error response that cannot be written is a constant error") {
        const Refusal refusal = {
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::INVALID,
            .message = std::string(1, '\xFF'),
        };
        const std::string line = json::write_error_response("1", refusal);
        CHECK(!line.empty());
        CHECK(line.find("\"code\":-32603") != std::string::npos);
        CHECK(line.find("\"reason\":\"internal_error\"") != std::string::npos);
    }
}
