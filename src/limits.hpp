// The limits of the process that are constants, and the defaults of the limits that a
// setting can change. SPECIFICATION.md, section 11.
#pragma once

#include <cstddef>
#include <cstdint>

// The bytes of one request line, without the line feed.
const size_t MAX_REQUEST_BYTES = size_t{4} * 1024 * 1024;
// The bytes of one response line, without the line feed.
const size_t MAX_RESPONSE_BYTES = size_t{8} * 1024 * 1024;
// The levels of arrays and objects in the JSON of a request.
const size_t MAX_JSON_DEPTH = 64;

// The bytes of one SAML message after decoding.
const size_t MAX_MESSAGE_BYTES = size_t{2} * 1024 * 1024;
// The bytes of one metadata document: the descriptor of the local entity, or of a peer.
const size_t MAX_METADATA_BYTES = size_t{1024} * 1024;
// The bytes of one feed body of feed.verify (section 13.5.1).
const size_t MAX_FEED_BYTES = size_t{160} * 1024 * 1024;
// The bytes of a settings file and of a private key file.
const size_t MAX_SETTINGS_BYTES = size_t{1024} * 1024;
const size_t MAX_KEY_BYTES = size_t{64} * 1024;

// The limits for the content of one XML document. SPECIFICATION.md, section 6.3.
const int64_t MAX_ELEMENT_ATTRIBUTES = 64;
const int64_t MAX_ELEMENT_DEPTH = 64;

// The defaults of the limits that a setting can change. SPECIFICATION.md, section 11.
// The limits in use are in the `Limits` of the settings.
const int64_t DEFAULT_ELEMENTS = 10000;
const int64_t DEFAULT_ATTRIBUTES = 10000;
const int64_t DEFAULT_NAMESPACES = 32;
// The bytes of the URI and of the prefix of one namespace declaration. One declaration can
// be in use by each element of the document. Exclusive canonicalization writes the
// declaration again for each element that uses it and whose parent does not, and the JSON
// of an element has its namespace URI: the cost is the size of the declaration times the
// number of the elements.
const int64_t DEFAULT_NAMESPACE_URI_BYTES = 2048;
const int64_t DEFAULT_NAMESPACE_PREFIX_BYTES = 64;
// The prefixes in the PrefixList of one ec:InclusiveNamespaces element. Canonicalization
// looks for each prefix of the list at each element.
const int64_t DEFAULT_INCLUSIVE_PREFIXES = 64;
// The signatures and the encrypted elements of one message, together.
const int64_t DEFAULT_SIGNATURES = 64;
// The levels of signed elements in signed elements, and of encrypted elements in
// encrypted elements.
const int64_t DEFAULT_NESTED_LEVELS = 4;
const int64_t DEFAULT_ENCRYPTED_IN_CHILD = 8;
// The certificates of one role and one use that the process uses from a metadata file.
const int64_t DEFAULT_CERTIFICATES = 8;

// The limits that a setting can change. SPECIFICATION.md, section 11.
struct Limits {
    // The defaults are the values that a process uses before it reads a settings file, for
    // example the offline metadata command. A started process replaces them from the table
    // of settings (src/settings.cpp).
    int64_t elements = DEFAULT_ELEMENTS;
    int64_t attributes = DEFAULT_ATTRIBUTES;
    // The namespace declarations in scope for one element.
    int64_t namespaces = DEFAULT_NAMESPACES;
    int64_t namespace_uri_bytes = DEFAULT_NAMESPACE_URI_BYTES;
    int64_t namespace_prefix_bytes = DEFAULT_NAMESPACE_PREFIX_BYTES;
    // The prefixes in one PrefixList.
    int64_t inclusive_prefixes = DEFAULT_INCLUSIVE_PREFIXES;
    // The signatures and the encrypted elements of one message, together.
    int64_t signatures = DEFAULT_SIGNATURES;
    // The levels of signed in signed elements, and of encrypted in encrypted elements.
    int64_t nested_levels = DEFAULT_NESTED_LEVELS;
    // The encrypted elements in one child of the root.
    int64_t encrypted_in_child = DEFAULT_ENCRYPTED_IN_CHILD;
    // The signing certificates that the process uses from one metadata file.
    int64_t certificates = DEFAULT_CERTIFICATES;
};

// The memory that libxml2 and xmlsec can have at one time. SPECIFICATION.md, section 4.6.

// The limits for the signatures of one message. SPECIFICATION.md, section 6.4.
const size_t MAX_TRANSFORMS = 2;
// The bytes of the ID of a signed element. The time that xmlsec needs to find the element
// of a reference increases with the length of the ID.
const size_t MAX_SIGNED_ID_BYTES = 256;
// The bytes of an entity ID.
const size_t MAX_ENTITY_ID_BYTES = 1024;

// The limits for the text of a request that makes a message.
// The bytes that a relay state can have (SAML bindings).
const size_t MAX_RELAY_STATE_BYTES = 80;
// The bytes that a URI or a name in a request can have.
const size_t MAX_PARAM_TEXT_BYTES = 2048;
// The items that one list parameter can have.
const size_t MAX_PARAM_ITEMS = 256;
// The element names that one metadata.describe request can give. The selection compares
// each element of md:Extensions with each name.
const size_t MAX_EXTENSION_NAMES = 64;

// The limits of the extension elements of a descriptor. SPECIFICATION.md, section 13.1.4.
const int64_t MAX_EXTENSION_LEVELS = 4;
const size_t MAX_EXTENSION_CHILDREN = 32;
const size_t MAX_EXTENSION_ATTRIBUTES = 16;
// The elements of one list, in all its levels (descriptor-EXT-01).
const size_t MAX_EXTENSION_ELEMENTS = 256;

// The bytes of the URL of a feed source.
const size_t MAX_SOURCE_URL_BYTES = 4096;

// The limits for the encrypted elements of one message. SPECIFICATION.md, section 6.7.
const int64_t MAX_ENCRYPTED_KEYS = 8;
// One operation takes about 2 ms, so 64 operations are about 0.15 s. A correct message
// needs one operation for each encrypted element, and one more for each key that is tried
// before the correct one.
const int64_t MAX_KEY_OPERATIONS = 64;

// The smallest keys that the process uses.
const int32_t MIN_RSA_BITS = 2048;
// The bytes of one component of the ConcatKDF parameters of an ECDH-ES key agreement.
const int64_t MAX_KDF_INFO_BYTES = 64;

// The eIDAS cryptographic profile requires 3072 bits for an RSA key that makes a SAML
// signature or transports a key. A legacy algorithm keeps MIN_RSA_BITS.
const int32_t MIN_EIDAS_RSA_BITS = 3072;
const int32_t MIN_EC_BITS = 256;

// The configured time limit for one request, enforced by the caller, and the range that a
// setting can give.
const int64_t DEFAULT_REQUEST_MS = 500;
const int64_t MIN_REQUEST_MS = 50;
const int64_t MAX_REQUEST_MS = 5000;

// The exit status of a process that stops after an exception that is not a Refusal. The
// state of the process after such an exception is not known.
const int32_t EXIT_UNEXPECTED = 133;
