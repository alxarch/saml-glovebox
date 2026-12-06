#include "libraries.hpp"

#include <cstdint>
#include <libxml/parser.h>
#include <libxml/xmlerror.h>
#include <libxml/xmlversion.h>
#include <openssl/crypto.h>
#include <xmlsec/crypto.h>
#include <xmlsec/errors.h>
#include <xmlsec/parser.h>
#include <xmlsec/version.h>
#include <xmlsec/xmlsec.h>
#include <yyjson.h>
#include <zlib.h>

#include "refusal.hpp"

// libxml2 calls this function for each error of the parser. It writes nothing: stderr has
// only the log lines of the process, and an error has text of the document.
static void ignore_xml_error(void *user_data, const xmlError *error) {
    (void)user_data;
    (void)error;
}

// xmlsec calls this function for each of its errors. It writes nothing, for the same cause.
static void ignore_xmlsec_error(const char *file, int32_t line, const char *function,
                                const char *object, const char *subject, int32_t reason,
                                const char *message) {
    (void)file;
    (void)line;
    (void)function;
    (void)object;
    (void)subject;
    (void)reason;
    (void)message;
}

void start_libraries() {
    xmlInitParser();
    xmlSetStructuredErrorFunc(nullptr, ignore_xml_error);
    if (xmlSecInit() < 0) {
        throw StartError{"xmlsec cannot start"};
    }
    if (xmlSecCheckVersion() != 1) {
        throw StartError{"xmlsec is not the version of the build"};
    }
    if (xmlSecCryptoAppInit(nullptr) < 0 || xmlSecCryptoInit() < 0) {
        throw StartError{"the OpenSSL part of xmlsec cannot start"};
    }
    xmlSecErrorsSetCallback(ignore_xmlsec_error);

    // xmlsec gives its default options to the XML parser, for each document and for
    // decrypted data. XML_PARSE_HUGE is one of them: it removes the limits of the parser
    // (256 levels of elements, 50000 bytes for a name). The process clears it.
    // XML_PARSE_NONET stays: the parser never uses the network.
    // XML_PARSE_NODICT stays, which is the default of xmlsec. With a dictionary, a
    // document keeps each element name and attribute name one time. A measurement with
    // dictionaries on, for the creation and the verification of a response, gave 6 to 8
    // percent fewer calls for memory, the same number of bytes, and no clear change in
    // time. That is not sufficient to use xmlsec in a configuration that its tests do not
    // use.
    int32_t options = xmlSecParserGetDefaultOptions();
    options = options & ~XML_PARSE_HUGE;
    options = options | XML_PARSE_NONET;
    xmlSecParserSetDefaultOptions(options);
}

std::vector<Library> library_versions() {
    std::vector<Library> libraries;
    libraries.push_back(Library{"xmlsec", XMLSEC_VERSION});
    libraries.push_back(Library{"libxml2", LIBXML_DOTTED_VERSION});
    libraries.push_back(Library{"openssl", OpenSSL_version(OPENSSL_VERSION_STRING)});
    libraries.push_back(Library{"zlib", zlibVersion()});
    libraries.push_back(Library{"yyjson", YYJSON_VERSION_STRING});
    return libraries;
}
