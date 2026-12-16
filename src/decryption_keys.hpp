// The decryption keys of the local entity, ready for xmlsec. SPECIFICATION.md, section 6.7.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "descriptor.hpp"
#include "handles.hpp"
#include "keys.hpp"

// One decryption key with its keys manager.
struct DecryptionKey {
    KeysManager manager;
    // The name of the key in the manager. An ECDH-ES agreement names the recipient key with
    // a ds:KeyName, which the process replaces with its own name.
    std::string name;
    // The size of the key in bits, for the minimum of an eIDAS key transport.
    int32_t bits = 0;
};

// The decryption keys of the local entity.
struct DecryptionKeys {
    // One keys manager of xmlsec for each key. Each one has one private key.
    std::vector<DecryptionKey> keys;
    // The index of the key that decrypted the last element. It is tried first for the next.
    // It changes the order of the work only: the result and the errors do not name the key,
    // but the time, and with many keys MAX_KEY_OPERATIONS, can depend on it.
    mutable size_t last_used = 0;
};

// Makes the decryption keys of the local entity: each key that has an encryption
// certificate in `entity`, and each retired key. Throws an internal error if xmlsec cannot
// use a key.
DecryptionKeys make_decryption_keys(const std::vector<PrivateKey> &private_keys,
                                    const std::vector<PrivateKey> &retired_keys,
                                    const RoleDescriptor &entity);
