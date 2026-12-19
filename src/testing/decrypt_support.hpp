// The encryption of the messages of the C++ decryption tests. It uses OpenSSL only and not
// xmlsec, which decrypts them: the two sides of a test are independent.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "../decryption_keys.hpp"
#include "../handles.hpp"
#include "../limits.hpp"
#include "xml_test_support.hpp"

// Fills the empty xenc:CipherValue elements of a message template, the files
// fixtures/decrypt/template_*.xml. `plain` is the plain text of the one xenc:EncryptedData,
// and each xenc:EncryptedKey gets the content key, encrypted for `recipient`. The algorithms
// are those that the template names: a test changes them with `mutations`, which apply before
// the encryption. An ECDH-ES template also gets its ephemeral public key.
std::string encrypt_template(std::string_view template_xml, const Pkey &recipient,
                             std::string_view plain,
                             const std::vector<XmlMutation> &mutations = {});

// The private keys of the decryption tests. They are made one time for the test process.
struct DecryptionTestKeys {
    Pkey rsa_2048;
    Pkey other_rsa_2048;
    Pkey rsa_3072;
    Pkey p256;
    Pkey p384;
    Pkey p521;
};
const DecryptionTestKeys &decryption_test_keys();

// The decryption keys of a local entity that has `keys`, in that order.
DecryptionKeys decryption_keys_of(const std::vector<const Pkey *> &keys);
