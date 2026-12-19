#include "libraries.hpp"

#include <cstdint>
#include <libxml/parser.h>
#include <libxml/xmlerror.h>
#include <libxml/xmlversion.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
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
static void ignore_xml_error(void * /*user_data*/, const xmlError * /*error*/) {
}

// libxml2 calls this function for each resource that a document asks it to load: an
// external DTD subset, an external entity, a parameter entity or an XInclude target. It
// loads nothing and gives no input, so the parser stops with an error. The process reads
// each document from memory or from a file that it opens itself, and these reads do not
// call the loader.
static xmlParserInput *refuse_resource(const char * /*url*/, const char * /*public_id*/,
                                       xmlParserCtxt * /*context*/) {
    return nullptr;
}

// xmlsec calls this function for each of its errors. It writes nothing, for the same cause.
static void ignore_xmlsec_error(const char * /*file*/, int32_t /*line*/, const char * /*function*/,
                                const char * /*object*/, const char * /*subject*/,
                                int32_t /*reason*/, const char * /*message*/) {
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
    // OpenSSL reads no configuration file. xmlsec asks OpenSSL to load its configuration:
    // the file openssl.cnf of the build directory, or the file that the variable
    // OPENSSL_CONF of the environment names. This call is first, and OpenSSL then ignores
    // the later request of xmlsec.
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1) {
        throw StartError{"OpenSSL cannot start"};
    }
    if (xmlSecCryptoAppInit(nullptr) < 0 || xmlSecCryptoInit() < 0) {
        throw StartError{"the OpenSSL part of xmlsec cannot start"};
    }
    xmlSecErrorsSetCallback(ignore_xmlsec_error);

    // xmlsec gives its default options to the XML parser, for each document and for
    // decrypted data (xmlSecParseMemory, xmlParseInNodeContext). The process never
    // processes a document type declaration and never loads an external resource:
    // - XML_PARSE_HUGE is cleared: it removes the limits of the parser (256 levels of
    //   elements, 50000 bytes for a name).
    // - XML_PARSE_NOENT is cleared: the parser does not substitute an entity.
    // - XML_PARSE_DTDLOAD, XML_PARSE_DTDATTR and XML_PARSE_DTDVALID are cleared: the
    //   parser does not load a DTD, does not add the default attributes of a DTD and does
    //   not validate. xmlsec sets the first two for canonicalization with a DTD, and the
    //   process refuses each document with a DTD before the parser (xml/xml.cpp).
    // - XML_PARSE_NO_XXE is set (libxml2 2.13 and later): the parser loads no external
    //   DTD subset and no external entity.
    // - XML_PARSE_NONET is set: the parser never uses the network.
    // XML_PARSE_NODICT stays, which is the default of xmlsec. With a dictionary, a
    // document keeps each element name and attribute name one time. A measurement with
    // dictionaries on, for the creation and the verification of a response, gave 6 to 8
    // percent fewer calls for memory, the same number of bytes, and no clear change in
    // time. That is not sufficient to use xmlsec in a configuration that its tests do not
    // use.
    int32_t options = xmlSecParserGetDefaultOptions();
    options = options & ~(XML_PARSE_HUGE | XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR |
                          XML_PARSE_DTDVALID);
    options = options | XML_PARSE_NO_XXE | XML_PARSE_NONET;
    xmlSecParserSetDefaultOptions(options);

    // The loader of each resource refuses all of them. The parser contexts of
    // xmlSecParseMemory and xmlParseInNodeContext are made in the libraries, so a loader of
    // one context (xmlCtxtSetResourceLoader) cannot apply to them. libxml2 uses the
    // loader of the process for each context that has no loader of its own. The function
    // is deprecated in libxml2 2.15 because it is a setting of the process; the process
    // sets it one time, at its start, before any parse.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    xmlSetExternalEntityLoader(refuse_resource);
#pragma clang diagnostic pop
}

void clear_library_errors() {
    ERR_clear_error();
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
