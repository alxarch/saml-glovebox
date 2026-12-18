// The HTTP-Redirect binding: the message is deflated and is in the query string of a URL.
// SPECIFICATION.md, sections 6.1 and 6.8.
#pragma once

#include <string>

#include "algorithms.hpp"
#include "descriptor.hpp"

// What the query string of a redirect has.
struct RedirectMessage {
    // The XML of the message, after base64 decoding and inflation.
    std::string xml;
    // "SAMLRequest" or "SAMLResponse": the name of the parameter that has the message.
    std::string field;
    bool has_relay_state = false;
    // RelayState, decoded.
    std::string relay_state;

    // True if the query string has a Signature parameter.
    bool is_signed = false;
    // The bytes that the signature is for: "SAMLRequest=value&RelayState=value&SigAlg=value"
    // with the values as they are in the query string, not decoded.
    std::string signed_text;
    // SigAlg, decoded: a signature algorithm URI, as the query string has it. It can be a
    // URI that is not permitted.
    std::string algorithm;
    // Signature, decoded from base64.
    std::string signature;
};

// Reads the raw query string of a redirect. Throws a Refusal if it is not the query string
// of this binding: no message or two messages, a parameter two times, text that is not
// percent-encoding or base64, data that is not DEFLATE, or a message of more than
// MAX_MESSAGE_BYTES after inflation.
RedirectMessage read_redirect_query(const std::string &query);

// A signature value, and what it is for.
struct SignatureValue {
    SignatureMethod method;
    // The bytes of the value. For ECDSA they are the two numbers r and s, as XML Signature
    // has them.
    std::string value;
    // The bytes that were signed.
    std::string signed_bytes;
};

// True if the signature value is valid for the public key of the certificate.
bool signature_value_valid(const SignatureValue &signature, const Certificate &certificate);
