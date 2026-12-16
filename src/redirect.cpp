#include "redirect.hpp"

#include <array>
#include <cstdint>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <zlib.h>

#include "algorithms.hpp"
#include "base64.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "refusal.hpp"

// The value of a hexadecimal digit, or -1.
static int32_t hex_value(char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    return -1;
}

// The text of one value of a query string, without its percent-encoding. `+` is a space.
// The function never throws. It returns nothing for a `%` that two hexadecimal digits do
// not follow.
static std::optional<std::string> percent_decode(std::string_view text) {
    std::string decoded;
    for (size_t i = 0; i < text.size(); i++) {
        char character = text[i];
        if (character == '+') {
            decoded += ' ';
        } else if (character == '%') {
            if (i + 2 >= text.size()) {
                return std::nullopt;
            }
            int32_t high = hex_value(text[i + 1]);
            int32_t low = hex_value(text[i + 2]);
            if (high < 0 || low < 0) {
                return std::nullopt;
            }
            decoded += static_cast<char>(high * 16 + low);
            i = i + 2;
        } else {
            decoded += character;
        }
    }
    return decoded;
}

// Inflates raw DEFLATE data. It stops at MAX_MESSAGE_BYTES: a small message can inflate to a
// very large one. Throws a Refusal for data that is not DEFLATE and for a result that is
// too large.
static std::string inflate_message(const std::string &deflated) {
    z_stream stream = {};
    // -15: raw DEFLATE, with no zlib header, as the binding tells.
    if (inflateInit2(&stream, -15) != Z_OK) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::INFLATE,
            .message = "zlib cannot start",
        };
    }
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(deflated.data()));
    stream.avail_in = static_cast<uInt>(deflated.size());

    std::string inflated;
    std::array<char, 65536> buffer = {};
    int32_t status = Z_OK;
    while (status == Z_OK) {
        stream.next_out = reinterpret_cast<Bytef *>(buffer.data());
        stream.avail_out = static_cast<uInt>(buffer.size());
        status = inflate(&stream, Z_NO_FLUSH);
        if (status != Z_OK && status != Z_STREAM_END) {
            break;
        }
        inflated.append(buffer.data(), buffer.size() - stream.avail_out);
        if (inflated.size() > MAX_MESSAGE_BYTES) {
            inflateEnd(&stream);
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::MESSAGE_TOO_LARGE,
                .message = "the message is too large after inflation",
            };
        }
        if (status == Z_OK && stream.avail_in == 0 && stream.avail_out != 0) {
            // The data ended before the end of the DEFLATE stream.
            status = Z_DATA_ERROR;
        }
    }
    inflateEnd(&stream);
    if (status != Z_STREAM_END) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DEFLATE,
            .message = "the message is not DEFLATE data",
        };
    }
    return inflated;
}

RedirectMessage read_redirect_query(const std::string &query) {
    // The raw values of the parameters of the binding. "" with `found` false is "absent".
    std::string raw_message;
    std::string raw_relay_state;
    std::string raw_algorithm;
    std::string raw_signature;
    std::string raw_encoding;
    bool has_algorithm = false;
    bool has_signature = false;
    bool has_encoding = false;
    RedirectMessage message;

    size_t start = 0;
    while (start <= query.size()) {
        size_t end = query.find('&', start);
        if (end == std::string::npos) {
            end = query.size();
        }
        std::string part = query.substr(start, end - start);
        start = end + 1;
        size_t equals = part.find('=');
        if (equals == std::string::npos) {
            continue;
        }
        std::string name = part.substr(0, equals);
        std::string value = part.substr(equals + 1);

        bool again = false;
        if (name == "SAMLRequest" || name == "SAMLResponse") {
            again = !message.field.empty();
            message.field = name;
            raw_message = value;
        } else if (name == "RelayState") {
            again = message.has_relay_state;
            message.has_relay_state = true;
            raw_relay_state = value;
        } else if (name == "SigAlg") {
            again = has_algorithm;
            has_algorithm = true;
            raw_algorithm = value;
        } else if (name == "Signature") {
            again = has_signature;
            has_signature = true;
            raw_signature = value;
        } else if (name == "SAMLEncoding") {
            again = has_encoding;
            has_encoding = true;
            raw_encoding = value;
        }
        // A different parameter is not a part of the binding. It is ignored, and the
        // signature is not for it.
        if (again) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::QUERY,
                .message = "the query string has a parameter two times",
            };
        }
    }
    if (message.field.empty()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::QUERY,
            .message = "the query string has no SAMLRequest and no SAMLResponse",
        };
    }

    std::optional<std::string> decoded_message = percent_decode(raw_message);
    std::optional<std::string> decoded_relay_state = percent_decode(raw_relay_state);
    std::optional<std::string> decoded_algorithm = percent_decode(raw_algorithm);
    std::optional<std::string> decoded_signature = percent_decode(raw_signature);
    std::optional<std::string> decoded_encoding = percent_decode(raw_encoding);
    if (!decoded_message.has_value() || !decoded_relay_state.has_value() ||
        !decoded_algorithm.has_value() || !decoded_signature.has_value() ||
        !decoded_encoding.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::QUERY,
            .message = "the query string has percent-encoding that is not correct",
        };
    }
    const std::string &encoded = decoded_message.value();
    message.relay_state = decoded_relay_state.value();
    message.algorithm = decoded_algorithm.value();
    const std::string &encoded_signature = decoded_signature.value();
    const std::string &encoding = decoded_encoding.value();
    if (has_encoding && encoding != "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE") {
        throw Refusal{
            .reason = ErrorReason::UNSUPPORTED,
            .detail = ErrorDetail::ENCODING,
            .message = "the encoding of the message is not DEFLATE",
        };
    }

    std::optional<std::string> deflated = decode_base64(encoded);
    if (!deflated.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::BASE64,
            .message = "the message is not base64 text",
        };
    }
    message.xml = inflate_message(deflated.value());

    if (has_signature) {
        if (!has_algorithm) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::QUERY,
                .message = "the query string has a Signature and no SigAlg",
            };
        }
        std::optional<std::string> signature = decode_base64(encoded_signature);
        if (!signature.has_value()) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::BASE64,
                .message = "the signature of the query string is not base64 text",
            };
        }
        message.signature = signature.value();
        message.is_signed = true;
        // The signature is for the bytes of the query string as they were sent, in this
        // order, with no other parameter.
        message.signed_text = message.field + "=" + raw_message;
        if (message.has_relay_state) {
            message.signed_text += "&RelayState=" + raw_relay_state;
        }
        message.signed_text += "&SigAlg=" + raw_algorithm;
    }
    return message;
}

// The digest of a signature algorithm, for OpenSSL.
static const EVP_MD *digest_of(SignatureMethod method) {
    switch (method) {
    case SignatureMethod::RSA_SHA1:
    case SignatureMethod::ECDSA_SHA1:
        return EVP_sha1();
    case SignatureMethod::RSA_SHA224:
    case SignatureMethod::ECDSA_SHA224:
        return EVP_sha224();
    case SignatureMethod::RSA_SHA256:
    case SignatureMethod::RSA_PSS_SHA256:
    case SignatureMethod::ECDSA_SHA256:
        return EVP_sha256();
    case SignatureMethod::RSA_SHA384:
    case SignatureMethod::RSA_PSS_SHA384:
    case SignatureMethod::ECDSA_SHA384:
        return EVP_sha384();
    case SignatureMethod::RSA_SHA512:
    case SignatureMethod::RSA_PSS_SHA512:
    case SignatureMethod::ECDSA_SHA512:
        return EVP_sha512();
    }
    return nullptr;
}

// An ECDSA signature of XML Signature is the two numbers r and s, one after the other, with
// the same length. OpenSSL reads the DER form. Returns the DER form, or "" for a signature
// of a wrong length.
static std::string ecdsa_der(const std::string &raw) {
    if (raw.empty() || raw.size() % 2 != 0 || raw.size() > 256) {
        return "";
    }
    size_t half = raw.size() / 2;
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(raw.data());
    ECDSA_SIG *signature = ECDSA_SIG_new();
    if (signature == nullptr) {
        return "";
    }
    BIGNUM *r = BN_bin2bn(bytes, static_cast<int32_t>(half), nullptr);
    BIGNUM *s = BN_bin2bn(bytes + half, static_cast<int32_t>(half), nullptr);
    if (r == nullptr || s == nullptr || ECDSA_SIG_set0(signature, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(signature);
        return "";
    }
    // After ECDSA_SIG_set0 the signature owns r and s.
    uint8_t *der = nullptr;
    int32_t size = i2d_ECDSA_SIG(signature, &der);
    ECDSA_SIG_free(signature);
    if (size <= 0) {
        return "";
    }
    std::string result(reinterpret_cast<char *>(der), static_cast<size_t>(size));
    OPENSSL_free(der);
    return result;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
bool signature_value_valid(SignatureMethod method, const std::string &signature_value,
                           const std::string &signed_bytes, const Certificate &certificate) {
    bool elliptic = signature_method_is_elliptic(method);
    const EVP_MD *digest = digest_of(method);
    if (digest == nullptr) {
        return false;
    }

    const uint8_t *position = reinterpret_cast<const uint8_t *>(certificate.der.data());
    X509Certificate parsed(
        d2i_X509(nullptr, &position, static_cast<int64_t>(certificate.der.size())));
    if (parsed == nullptr) {
        return false;
    }
    Pkey key(X509_get_pubkey(parsed.get()));
    if (key == nullptr) {
        return false;
    }
    // The type of the key must be the type of the algorithm. The eIDAS cryptographic
    // profile needs a larger RSA key for RSA-PSS than the legacy algorithms need.
    int32_t type = EVP_PKEY_get_base_id(key.get());
    if ((elliptic && type != EVP_PKEY_EC) || (!elliptic && type != EVP_PKEY_RSA)) {
        return false;
    }
    if (signature_method_is_pss(method) && EVP_PKEY_get_bits(key.get()) < MIN_EIDAS_RSA_BITS) {
        return false;
    }

    std::string signature = signature_value;
    if (elliptic) {
        signature = ecdsa_der(signature_value);
        if (signature.empty()) {
            return false;
        }
    }

    DigestContext context(EVP_MD_CTX_new());
    if (context == nullptr) {
        return false;
    }
    bool valid = EVP_DigestVerifyInit(context.get(), nullptr, digest, nullptr, key.get()) == 1;
    if (valid && signature_method_is_pss(method)) {
        EVP_PKEY_CTX *padding = EVP_MD_CTX_pkey_ctx(context.get());
        valid = padding != nullptr &&
                EVP_PKEY_CTX_set_rsa_padding(padding, RSA_PKCS1_PSS_PADDING) == 1 &&
                EVP_PKEY_CTX_set_rsa_pss_saltlen(padding, RSA_PSS_SALTLEN_DIGEST) == 1 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(padding, digest) == 1;
    }
    valid = valid && EVP_DigestVerify(
                         context.get(), reinterpret_cast<const uint8_t *>(signature.data()),
                         signature.size(), reinterpret_cast<const uint8_t *>(signed_bytes.data()),
                         signed_bytes.size()) == 1;
    return valid;
}
