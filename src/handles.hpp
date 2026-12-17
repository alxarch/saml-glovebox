// Types that release a pointer of a C library when the variable goes out of scope, as
// `defer` does in Go and `with` does in Python. This file and `src/xml/children.hpp` have
// unusual C++ syntax (docs/design/code-style.md). The other files use the types and never call a
// release function.
//
// How to read one of them:
//
//     Bio bio(BIO_new_mem_buf(data, size));   // takes the pointer
//     if (bio == nullptr) { ... }             // the library gave no buffer
//     PEM_read_bio_X509(bio.get(), ...);      // .get() gives the pointer to a C function
//
// At the end of the block, or when an exception leaves it, BIO_free runs.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include <libxml/tree.h>
#include <libxml/xmlIO.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

struct ReleaseXmlText {
    void operator()(xmlChar *text) const {
        xmlFree(text);
    }
};
// Text that libxml2 made, for example the value of an attribute.
using XmlText = std::unique_ptr<xmlChar, ReleaseXmlText>;

struct ReleaseXmlOutputBuffer {
    void operator()(xmlOutputBuffer *buffer) const {
        xmlOutputBufferClose(buffer);
    }
};
// A buffer of libxml2 for the output of a writer, for example canonicalization.
using XmlOutputBuffer = std::unique_ptr<xmlOutputBuffer, ReleaseXmlOutputBuffer>;

struct ReleasePkey {
    void operator()(EVP_PKEY *key) const {
        EVP_PKEY_free(key);
    }
};
// A private key or a public key of OpenSSL.
using Pkey = std::unique_ptr<EVP_PKEY, ReleasePkey>;

struct ReleasePkeyContext {
    void operator()(EVP_PKEY_CTX *context) const {
        EVP_PKEY_CTX_free(context);
    }
};
// The state of an operation with a key of OpenSSL, for example a key agreement.
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, ReleasePkeyContext>;

struct ReleaseX509 {
    void operator()(X509 *certificate) const {
        X509_free(certificate);
    }
};
// A certificate of OpenSSL.
using X509Certificate = std::unique_ptr<X509, ReleaseX509>;

struct ReleaseBio {
    void operator()(BIO *bio) const {
        BIO_free(bio);
    }
};
// A memory buffer of OpenSSL that a function of OpenSSL reads from.
using Bio = std::unique_ptr<BIO, ReleaseBio>;

#include <xmlsec/keysmngr.h>
#include <xmlsec/xmldsig.h>

struct ReleaseKeysManager {
    void operator()(xmlSecKeysMngr *manager) const {
        xmlSecKeysMngrDestroy(manager);
    }
};
// The place where xmlsec looks for a key. The process puts exactly one key in each one.
using KeysManager = std::unique_ptr<xmlSecKeysMngr, ReleaseKeysManager>;

struct ReleaseDSigContext {
    void operator()(xmlSecDSigCtx *context) const {
        xmlSecDSigCtxDestroy(context);
    }
};
// The state of xmlsec for the verification or the making of one signature.
using DSigContext = std::unique_ptr<xmlSecDSigCtx, ReleaseDSigContext>;

#include <xmlsec/xmlenc.h>

struct ReleaseEncContext {
    void operator()(xmlSecEncCtx *context) const {
        xmlSecEncCtxDestroy(context);
    }
};
// The state of xmlsec for the decryption or the encryption of one element.
using EncContext = std::unique_ptr<xmlSecEncCtx, ReleaseEncContext>;

#include <xmlsec/keys.h>

struct ReleaseXmlSecKey {
    void operator()(xmlSecKey *key) const {
        xmlSecKeyDestroy(key);
    }
};
// A key of xmlsec: a private key, with its certificate to make a signature.
using XmlSecKey = std::unique_ptr<xmlSecKey, ReleaseXmlSecKey>;

#include <xmlsec/keysdata.h>

struct ReleaseXmlSecKeyData {
    void operator()(xmlSecKeyData *data) const {
        xmlSecKeyDataDestroy(data);
    }
};
// The value of a key of xmlsec, before a key has it.
using XmlSecKeyData = std::unique_ptr<xmlSecKeyData, ReleaseXmlSecKeyData>;

struct ReleaseXmlNode {
    void operator()(xmlNode *node) const {
        xmlFreeNode(node);
    }
};
// An XML node that is not in a document yet. When the node is put in a document, the
// document owns it: call .release() so that this variable does not release it.
using XmlNodeOwner = std::unique_ptr<xmlNode, ReleaseXmlNode>;

#include <libxml/parser.h>
#include <libxml/xmlreader.h>

struct ReleaseParserContext {
    void operator()(xmlParserCtxt *context) const {
        xmlFreeParserCtxt(context);
    }
};
// The state of the XML parser of libxml2 for one document.
using ParserContext = std::unique_ptr<xmlParserCtxt, ReleaseParserContext>;

struct ReleaseTextReader {
    void operator()(xmlTextReader *reader) const {
        xmlFreeTextReader(reader);
    }
};
// The reader of libxml2: it reads a document one node at a time, and keeps only the nodes
// around the present one.
using TextReader = std::unique_ptr<xmlTextReader, ReleaseTextReader>;

struct ReleaseDigestContext {
    void operator()(EVP_MD_CTX *context) const {
        EVP_MD_CTX_free(context);
    }
};
// The state of a digest of OpenSSL, for example a SHA-256 of a file that is read in parts.
using DigestContext = std::unique_ptr<EVP_MD_CTX, ReleaseDigestContext>;

#include <unistd.h>

// A file descriptor of the system. It is closed at the end of its scope. It can be moved and
// not copied, as a std::unique_ptr: one variable owns the descriptor.
struct FileDescriptor {
    int32_t value = -1;

    FileDescriptor() = default;
    explicit FileDescriptor(int32_t descriptor) : value(descriptor) {
    }
    FileDescriptor(const FileDescriptor &) = delete;
    FileDescriptor &operator=(const FileDescriptor &) = delete;
    FileDescriptor(FileDescriptor &&other) noexcept : value(other.value) {
        other.value = -1;
    }
    FileDescriptor &operator=(FileDescriptor &&other) noexcept {
        if (this != &other) {
            if (value >= 0) {
                close(value);
            }
            value = other.value;
            other.value = -1;
        }
        return *this;
    }
    ~FileDescriptor() {
        if (value >= 0) {
            close(value);
        }
    }
};

// Bytes that must not stay in the memory after their use: the text of a private key file. The
// size does not change, so no copy of the bytes is left behind, and the bytes are set to 0 at
// the end of the scope. It cannot be copied and cannot be moved.
struct SecretBuffer {
    std::vector<uint8_t> bytes;

    explicit SecretBuffer(size_t size) : bytes(size) {
    }
    SecretBuffer(const SecretBuffer &) = delete;
    SecretBuffer &operator=(const SecretBuffer &) = delete;
    ~SecretBuffer() {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};
