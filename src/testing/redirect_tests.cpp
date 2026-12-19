// The C++ tests of the query string of the HTTP-Redirect binding (redirect.hpp):
// SPECIFICATION.md, sections 6.1 and 6.8.
#include <doctest/doctest.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <zlib.h>

#include "../base64.hpp"
#include "../redirect.hpp"
#include "../refusal.hpp"

// The raw DEFLATE data of `text`, with no header and no checksum of zlib.
static std::string deflate_text(const std::string &text) {
    z_stream stream = {};
    if (deflateInit2(&stream, Z_BEST_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("zlib cannot start");
    }
    std::string output(text.size() + 100, '\0');
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(text.data()));
    stream.avail_in = static_cast<uInt>(text.size());
    stream.next_out = reinterpret_cast<Bytef *>(output.data());
    stream.avail_out = static_cast<uInt>(output.size());
    const int status = deflate(&stream, Z_FINISH);
    output.resize(output.size() - stream.avail_out);
    deflateEnd(&stream);
    if (status != Z_STREAM_END) {
        throw std::runtime_error("zlib cannot deflate a test message");
    }
    return output;
}

// The base64 text of `bytes` as the value of a parameter of a URL.
static std::string parameter_value(const std::string &bytes) {
    std::string value;
    for (char character : encode_base64(bytes)) {
        switch (character) {
        case '+':
            value += "%2B";
            break;
        case '/':
            value += "%2F";
            break;
        case '=':
            value += "%3D";
            break;
        default:
            value += character;
        }
    }
    return value;
}

TEST_CASE("the DEFLATE data of a redirect") {
    const std::string xml = "<samlp:AuthnRequest/>";
    const std::string deflated = deflate_text(xml);

    struct AcceptedCase {
        const char *name;
        // The bytes after the end of the DEFLATE data.
        std::string trailing;
    };
    const std::vector<AcceptedCase> accepted = {
        {"no trailing data", ""},
        {"one byte after the data", "x"},
        // A sender that removes only the header of zlib leaves the Adler-32 checksum.
        {"a checksum after the data", "\x12\x34\x56\x78"},
        {"a second DEFLATE stream after the data", deflate_text("<other/>")},
    };
    for (const AcceptedCase &row : accepted) {
        SUBCASE(row.name) {
            const std::string value = parameter_value(deflated + row.trailing);
            CHECK_EQ(read_redirect_query("SAMLRequest=" + value).xml, xml);

            // The signature is for the value as it was sent, with the trailing data.
            const RedirectMessage message = read_redirect_query(
                "SAMLRequest=" + value + "&SigAlg=urn%3Aalgorithm&Signature=AAAA");
            CHECK_EQ(message.xml, xml);
            CHECK(message.is_signed);
            CHECK_EQ(message.signed_text, "SAMLRequest=" + value + "&SigAlg=urn%3Aalgorithm");
        }
    }

    struct RefusedCase {
        const char *name;
        std::string data;
    };
    const std::vector<RefusedCase> refused = {
        {"cut data", deflated.substr(0, deflated.size() - 1)},
        {"data that is not DEFLATE", "\xff\xff\xff\xff"},
        {"data with the header of zlib", "\x78\x9c" + deflated},
        {"trailing data before the message", "x" + deflated},
    };
    for (const RefusedCase &row : refused) {
        SUBCASE(row.name) {
            bool caught = false;
            try {
                (void)read_redirect_query("SAMLRequest=" + parameter_value(row.data));
            } catch (const Refusal &refusal) {
                caught = true;
                CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
                CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), "deflate");
            }
            CHECK(caught);
        }
    }
}
