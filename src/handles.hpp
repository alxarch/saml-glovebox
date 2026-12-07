// Types that release a pointer of a C library when the variable goes out of scope, as
// `defer` does in Go and `with` does in Python. This is the one file with unusual C++
// syntax (docs/code-style.md). The other files use the types and never call a release
// function.
//
// How to read one of them:
//
//     Bio bio(BIO_new_mem_buf(data, size));   // takes the pointer
//     if (bio == nullptr) { ... }             // the library gave no buffer
//     PEM_read_bio_X509(bio.get(), ...);      // .get() gives the pointer to a C function
//
// At the end of the block, or when an exception leaves it, BIO_free runs.
#pragma once

#include <memory>

#include <libxml/tree.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

struct ReleaseXmlText {
    void operator()(xmlChar *text) const {
        xmlFree(text);
    }
};
// Text that libxml2 made, for example the value of an attribute.
using XmlText = std::unique_ptr<xmlChar, ReleaseXmlText>;

struct ReleasePkey {
    void operator()(EVP_PKEY *key) const {
        EVP_PKEY_free(key);
    }
};
// A private key or a public key of OpenSSL.
using Pkey = std::unique_ptr<EVP_PKEY, ReleasePkey>;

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
// A key of xmlsec: a private key with its certificate, to make a signature.
using XmlSecKey = std::unique_ptr<xmlSecKey, ReleaseXmlSecKey>;

struct ReleaseXmlNode {
    void operator()(xmlNode *node) const {
        xmlFreeNode(node);
    }
};
// An XML node that is not in a document yet. When the node is put in a document, the
// document owns it: call .release() so that this variable does not release it.
using XmlNodeOwner = std::unique_ptr<xmlNode, ReleaseXmlNode>;
