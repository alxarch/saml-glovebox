#include "decrypt_support.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "../algorithms.hpp"
#include "../base64.hpp"
#include "../keys.hpp"
#include "../xml/names.hpp"
#include "../xml/xml.hpp"
#include "signature_support.hpp"

namespace {
struct CipherContextDeleter {
    void operator()(EVP_CIPHER_CTX *context) const {
        EVP_CIPHER_CTX_free(context);
    }
};
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, CipherContextDeleter>;
} // namespace

static const uint8_t *bytes_of(std::string_view text) {
    return reinterpret_cast<const uint8_t *>(text.data());
}

static uint8_t *bytes_of(std::string &text) {
    return reinterpret_cast<uint8_t *>(text.data());
}

// Stops the test if a call of OpenSSL failed.
static void require_openssl(bool success, const char *step) {
    if (!success) {
        throw std::runtime_error(std::string("OpenSSL failed in a test encryption: ") + step);
    }
}

static std::string random_bytes(size_t size) {
    std::string bytes(size, '\0');
    require_openssl(RAND_bytes(bytes_of(bytes), static_cast<int>(size)) == 1, "random bytes");
    return bytes;
}

// The OpenSSL cipher of a data algorithm.
static const EVP_CIPHER *cipher_of(EncryptionMethod method) {
    switch (method) {
    case EncryptionMethod::AES128_CBC:
        return EVP_aes_128_cbc();
    case EncryptionMethod::AES192_CBC:
        return EVP_aes_192_cbc();
    case EncryptionMethod::AES256_CBC:
        return EVP_aes_256_cbc();
    case EncryptionMethod::AES128_GCM:
        return EVP_aes_128_gcm();
    case EncryptionMethod::AES192_GCM:
        return EVP_aes_192_gcm();
    case EncryptionMethod::AES256_GCM:
        return EVP_aes_256_gcm();
    case EncryptionMethod::TRIPLE_DES_CBC:
        return EVP_des_ede3_cbc();
    }
    return nullptr;
}

// `plain` encrypted with `cipher`: with no IV in the result and no tag.
static std::string encrypt_bytes(EVP_CIPHER_CTX *context, const EVP_CIPHER *cipher,
                                 std::string_view key, const std::string &iv,
                                 std::string_view plain) {
    require_openssl(EVP_EncryptInit_ex2(context, cipher, bytes_of(key),
                                        iv.empty() ? nullptr : bytes_of(std::string_view(iv)),
                                        nullptr) == 1,
                    "cipher start");
    std::string output(plain.size() + 64, '\0');
    int first = 0;
    int last = 0;
    require_openssl(EVP_EncryptUpdate(context, bytes_of(output), &first, bytes_of(plain),
                                      static_cast<int>(plain.size())) == 1,
                    "cipher update");
    require_openssl(EVP_EncryptFinal_ex(context, bytes_of(output) + first, &last) == 1,
                    "cipher end");
    output.resize(static_cast<size_t>(first) + static_cast<size_t>(last));
    return output;
}

// The bytes of the xenc:CipherValue of encrypted data: the IV, the cipher text, and for
// AES-GCM the tag of 16 bytes. The padding of PKCS #7 is one of the paddings that XML
// Encryption permits for CBC.
static std::string encrypt_data(const EVP_CIPHER *cipher, std::string_view key,
                                std::string_view plain) {
    CipherContext context(EVP_CIPHER_CTX_new());
    require_openssl(context != nullptr, "cipher context");
    const std::string iv = random_bytes(static_cast<size_t>(EVP_CIPHER_get_iv_length(cipher)));
    std::string output = iv + encrypt_bytes(context.get(), cipher, key, iv, plain);
    if (EVP_CIPHER_get_mode(cipher) == EVP_CIPH_GCM_MODE) {
        std::string tag(16, '\0');
        require_openssl(
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1, "tag");
        output += tag;
    }
    return output;
}

static const EVP_MD *digest_of(DigestMethod method) {
    switch (method) {
    case DigestMethod::SHA1:
        return EVP_sha1();
    case DigestMethod::SHA224:
        return EVP_sha224();
    case DigestMethod::SHA256:
        return EVP_sha256();
    case DigestMethod::SHA384:
        return EVP_sha384();
    case DigestMethod::SHA512:
        return EVP_sha512();
    }
    return nullptr;
}

static std::string algorithm_of(xml::Node element) {
    return std::string(element.attr("Algorithm").value_or(""));
}

static xml::Node child_of(xml::Node element, const xml::Name &name) {
    std::optional<xml::Node> child = element.find_child(name);
    if (!child.has_value()) {
        throw std::runtime_error("an encryption template has no element " +
                                 std::string(name.local_name));
    }
    return child.value();
}

static const EVP_MD *digest_in(xml::Node element) {
    std::optional<DigestMethod> digest =
        digest_method_from_uri(algorithm_of(child_of(element, xml::DSIG.DigestMethod)));
    if (!digest.has_value()) {
        throw std::runtime_error("an encryption template has a digest that is not known");
    }
    return digest_of(digest.value());
}

// Sets the parameters of RSA-OAEP that `method` has. The two hashes of xmlenc11#rsa-oaep are
// the one of its ds:DigestMethod. The mask of rsa-oaep-mgf1p is always MGF1 with SHA-1, and
// its digest is SHA-1 if it has no ds:DigestMethod.
static void set_oaep(EVP_PKEY_CTX *context, xml::Node method, bool mgf1p) {
    const bool named = !mgf1p || method.count(xml::DSIG.DigestMethod) > 0;
    const EVP_MD *digest = named ? digest_in(method) : EVP_sha1();
    require_openssl(EVP_PKEY_CTX_set_rsa_padding(context, RSA_PKCS1_OAEP_PADDING) == 1 &&
                        EVP_PKEY_CTX_set_rsa_oaep_md(context, digest) == 1 &&
                        EVP_PKEY_CTX_set_rsa_mgf1_md(context, mgf1p ? EVP_sha1() : digest) == 1,
                    "OAEP padding");
    if (method.count(xml::XENC.OAEPparams) == 0) {
        return;
    }
    const std::string label =
        decode_base64(child_of(method, xml::XENC.OAEPparams).expect_text()).value_or("");
    // The context owns the copy of the label after the call.
    void *copy = OPENSSL_memdup(label.data(), label.size());
    require_openssl(copy != nullptr && EVP_PKEY_CTX_set0_rsa_oaep_label(
                                           context, copy, static_cast<int>(label.size())) == 1,
                    "OAEP label");
}

// `content_key` encrypted with the RSA key transport that `method` names.
static std::string transport_key(xml::Node method, const std::string &content_key,
                                 const Pkey &recipient) {
    PkeyContext context(EVP_PKEY_CTX_new(recipient.get(), nullptr));
    require_openssl(context != nullptr && EVP_PKEY_encrypt_init(context.get()) == 1,
                    "key transport");
    const std::optional<KeyTransportMethod> transport =
        key_transport_method_from_uri(algorithm_of(method));
    if (transport == KeyTransportMethod::RSA_1_5) {
        require_openssl(EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) == 1,
                        "PKCS #1 v1.5 padding");
    } else {
        set_oaep(context.get(), method, transport == KeyTransportMethod::RSA_OAEP_MGF1P);
    }
    size_t size = 0;
    require_openssl(EVP_PKEY_encrypt(context.get(), nullptr, &size,
                                     bytes_of(std::string_view(content_key)),
                                     content_key.size()) == 1,
                    "size of the encrypted key");
    std::string output(size, '\0');
    require_openssl(EVP_PKEY_encrypt(context.get(), bytes_of(output), &size,
                                     bytes_of(std::string_view(content_key)),
                                     content_key.size()) == 1,
                    "encrypted key");
    output.resize(size);
    return output;
}

// The bytes of a bit string attribute of xenc11:ConcatKDFParams, or "" for an absent one. The
// first byte of the value is the number of padding bits, and is not part of the bit string
// (XML Encryption 1.1, section 5.4.1). The templates have only whole bytes: it is 00.
static std::string hex_bytes(xml::Node element, const char *name) {
    const std::string text(element.attr(name).value_or(""));
    std::string bytes;
    for (size_t i = 2; i + 1 < text.size(); i += 2) {
        bytes += static_cast<char>(std::stoi(text.substr(i, 2), nullptr, 16));
    }
    return bytes;
}

static void set_text(xml::Node element, const std::string &text) {
    if (xmlNodeSetContent(element.raw, BAD_CAST text.c_str()) != 0) {
        throw std::runtime_error("cannot set the text of an encryption template");
    }
}

// `content_key` wrapped with the key that the ECDH-ES agreement of `encrypted_key` gives.
// The function puts the public key of a new ephemeral key in the agreement.
static std::string agree_key(xml::Node encrypted_key, const std::string &content_key,
                             const Pkey &recipient) {
    xml::Node agreement =
        child_of(child_of(encrypted_key, xml::DSIG.KeyInfo), xml::XENC.AgreementMethod);
    Pkey ephemeral;
    {
        PkeyContext context(EVP_PKEY_CTX_new(recipient.get(), nullptr));
        EVP_PKEY *made = nullptr;
        require_openssl(context != nullptr && EVP_PKEY_keygen_init(context.get()) == 1 &&
                            EVP_PKEY_keygen(context.get(), &made) == 1,
                        "ephemeral key");
        ephemeral.reset(made);
    }
    uint8_t *point = nullptr;
    const size_t point_size = EVP_PKEY_get1_encoded_public_key(ephemeral.get(), &point);
    require_openssl(point_size > 0, "ephemeral public key");
    const std::string public_key(reinterpret_cast<char *>(point), point_size);
    OPENSSL_free(point);
    xml::Node key_value =
        child_of(child_of(agreement, xml::XENC.OriginatorKeyInfo), xml::DSIG.KeyValue);
    set_text(child_of(child_of(key_value, xml::DSIG11.ECKeyValue), xml::DSIG11.PublicKey),
             encode_base64(public_key));

    PkeyContext derivation(EVP_PKEY_CTX_new(ephemeral.get(), nullptr));
    size_t secret_size = 0;
    require_openssl(derivation != nullptr && EVP_PKEY_derive_init(derivation.get()) == 1 &&
                        EVP_PKEY_derive_set_peer(derivation.get(), recipient.get()) == 1 &&
                        EVP_PKEY_derive(derivation.get(), nullptr, &secret_size) == 1,
                    "key agreement");
    std::string secret(secret_size, '\0');
    require_openssl(EVP_PKEY_derive(derivation.get(), bytes_of(secret), &secret_size) == 1,
                    "shared secret");
    secret.resize(secret_size);

    // ConcatKDF (NIST SP 800-56A): the hash of a counter, the secret and the party
    // information. One round gives 32 bytes at least, which is the longest wrapping key.
    xml::Node params =
        child_of(child_of(agreement, xml::XENC11.KeyDerivationMethod), xml::XENC11.ConcatKDFParams);
    std::string input("\0\0\0\1", 4);
    input += secret;
    for (const char *name :
         {"AlgorithmID", "PartyUInfo", "PartyVInfo", "SuppPubInfo", "SuppPrivInfo"}) {
        input += hex_bytes(params, name);
    }
    std::string derived(EVP_MAX_MD_SIZE, '\0');
    require_openssl(EVP_Digest(input.data(), input.size(), bytes_of(derived), nullptr,
                               digest_in(params), nullptr) == 1,
                    "key derivation");

    const std::optional<KeyWrapMethod> wrap =
        key_wrap_method_from_uri(algorithm_of(child_of(encrypted_key, xml::XENC.EncryptionMethod)));
    const EVP_CIPHER *cipher =
        wrap == KeyWrapMethod::AES256 ? EVP_aes_256_wrap() : EVP_aes_128_wrap();
    CipherContext context(EVP_CIPHER_CTX_new());
    require_openssl(context != nullptr, "cipher context");
    EVP_CIPHER_CTX_set_flags(context.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    derived.resize(static_cast<size_t>(EVP_CIPHER_get_key_length(cipher)));
    return encrypt_bytes(context.get(), cipher, derived, "", content_key);
}

static void collect_elements(xml::Node parent, const xml::Name &name,
                             std::vector<xml::Node> &found) {
    for (xml::Node child : parent.children()) {
        if (child.name() == name) {
            found.push_back(child);
        }
        collect_elements(child, name, found);
    }
}

static xml::Node cipher_value(xml::Node element) {
    return child_of(child_of(element, xml::XENC.CipherData), xml::XENC.CipherValue);
}

std::string encrypt_template(std::string_view template_xml, const Pkey &recipient,
                             std::string_view plain, const std::vector<XmlMutation> &mutations) {
    xml::Doc document = parse_test_xml(template_xml);
    apply_xml_mutations(document.get(), mutations);
    xml::Node root = xml::root_of(document.get());
    std::vector<xml::Node> data;
    collect_elements(root, xml::XENC.EncryptedData, data);
    std::vector<xml::Node> keys;
    collect_elements(root, xml::XENC.EncryptedKey, keys);
    if (data.size() != 1) {
        throw std::runtime_error("an encryption template must have one xenc:EncryptedData");
    }
    const std::optional<EncryptionMethod> method =
        encryption_method_from_uri(algorithm_of(child_of(data[0], xml::XENC.EncryptionMethod)));
    if (!method.has_value()) {
        throw std::runtime_error("an encryption template has a cipher that is not known");
    }
    const EVP_CIPHER *cipher = cipher_of(method.value());
    const std::string content_key =
        random_bytes(static_cast<size_t>(EVP_CIPHER_get_key_length(cipher)));
    set_text(cipher_value(data[0]), encode_base64(encrypt_data(cipher, content_key, plain)));
    for (xml::Node key : keys) {
        xml::Node key_method = child_of(key, xml::XENC.EncryptionMethod);
        const bool wrapped = key_wrap_method_from_uri(algorithm_of(key_method)).has_value();
        set_text(cipher_value(key),
                 encode_base64(wrapped ? agree_key(key, content_key, recipient)
                                       : transport_key(key_method, content_key, recipient)));
    }
    return serialize_test_xml(document.get());
}

static Pkey new_rsa_key(size_t bits) {
    Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", bits));
    require_openssl(key != nullptr, "RSA key");
    return key;
}

static Pkey new_ec_key(const char *curve) {
    Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve));
    require_openssl(key != nullptr, "EC key");
    return key;
}

const DecryptionTestKeys &decryption_test_keys() {
    prepare_signature_libraries();
    static const DecryptionTestKeys keys = {
        .rsa_2048 = new_rsa_key(2048),
        .other_rsa_2048 = new_rsa_key(2048),
        .rsa_3072 = new_rsa_key(3072),
        .p256 = new_ec_key("P-256"),
        .p384 = new_ec_key("P-384"),
        .p521 = new_ec_key("P-521"),
    };
    return keys;
}

DecryptionKeys decryption_keys_of(const std::vector<const Pkey *> &keys) {
    PrivateKeySet private_keys;
    KeyPlan plan;
    for (const Pkey *key : keys) {
        require_openssl(EVP_PKEY_up_ref(key->get()) == 1, "key reference");
        plan.encryption_keys.push_back(private_keys.keys.size());
        private_keys.keys.push_back(
            {.pkey = Pkey(key->get()), .bits = EVP_PKEY_get_bits(key->get())});
    }
    return make_decryption_keys(private_keys, plan);
}
