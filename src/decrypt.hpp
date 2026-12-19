// The decryption of one encrypted element of a message. SPECIFICATION.md, section 6.7.
#pragma once

#include <cstdint>
#include <libxml/tree.h>

#include "decryption_keys.hpp"
#include "profiles/profiles.hpp"
#include "restrictions.hpp"
#include "xml/xml.hpp"

// True if the element is one that SAML encrypts: EncryptedAssertion, EncryptedID,
// NewEncryptedID or EncryptedAttribute, in a SAML namespace.
bool is_encrypted_element(xml::Node element);

// The rules for the encrypted element and for its decrypted data.
struct DecryptionRules {
    const Limits &limits;
    profiles::Profile profile = profiles::WEB_SSO;
    Restrictions restrictions = {};
    // True if no verified signature covers the encrypted element: an attacker can have
    // changed the encrypted data. The private key operations of each key then count
    // before the first try, so that the count does not tell which try gave XML.
    bool unauthenticated = false;
};

// Decrypts the content of the encrypted element `element` with `keys`. Returns true if the
// decrypted element is now in the document, in the place of the xenc:EncryptedData. Returns
// false for each cause of a failed decryption: no key decrypts the data, the data is not
// XML, it breaks a rule or a limit for a document, or it is not the one element that the
// encrypted element is for. The encrypted data is then in the document as it was. The
// answer does not tell the cause, so that an attacker cannot use it to learn about the
// plain text (SPECIFICATION.md, section 6.7).
//
// `counts` are the counts of the message: the decrypted data is examined with the same
// limits, those of `rules`. `key_operations` is the number of private key operations of the
// message.
//
// Throws a Refusal if the message has more than MAX_KEY_OPERATIONS private key operations.
bool decrypt_element(xml::Node element, xml::Counts &counts, int64_t &key_operations,
                     const DecryptionKeys &keys, const DecryptionRules &rules);
