// The changes that `descriptor.sign` makes to a descriptor of a feed before it signs it.
// SPECIFICATION.md, section 13.5.7. Each function changes a document of its own (a copy of
// the descriptor), never the document of the feed.
#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <libxml/tree.h>

#include "../words.hpp"
#include "stream.hpp"

namespace xml {

// The md:Extensions child of the root of `document`. Makes it if the root has none: after the
// ds:Signature children of the root, before each other child, as the schema orders them.
xmlNode *ensure_extensions(xmlDoc *document);

// Changes 3, 4 and 5: removes each ds:Signature child of the root, the cacheDuration
// attribute, and each comment and processing instruction of the document, and sets
// validUntil to `valid_until` (UTC text).
void prepare_descriptor(xmlDoc *document, const std::string &valid_until);

// Sets the validUntil attribute of the root to `valid_until`.
void set_valid_until(xmlDoc *document, const std::string &valid_until);

// Change 6: puts in the md:Extensions of the root an mdrpi:PublicationInfo with `ours`, in
// the place of the one that the descriptor has, and an mdrpi:PublicationPath whose first
// mdrpi:Publication has `source` (the mdrpi:PublicationInfo of the root of the feed),
// followed by the mdrpi:Publication elements of the path that the descriptor has. Returns
// the values of the mdrpi:PublicationInfo that it removed, or nothing.
std::optional<PublicationValues> add_publication(xmlDoc *document, const PublicationValues &ours,
                                                 const std::optional<PublicationValues> &source);

// The text of each mdui:Logo of mdui:UIInfo in md:Extensions of each md:IDPSSODescriptor and
// md:SPSSODescriptor of the root, with the white space at its two ends removed, in the order of
// the document (section 13.5.14).
std::vector<std::string> logo_texts(xmlDoc *document);

// Change 7: sets the text of each mdui:Logo of logo_texts to the URL that `new_url` gives
// for its text, if it gives one. Its attributes do not change.
void replace_logos(xmlDoc *document,
                   const std::function<std::optional<std::string>(const std::string &)> &new_url);

// Puts `signature` (an element of signature_template) in the document as the first child
// element of the root, where the schema of SAML metadata puts it.
void put_root_signature(xmlDoc *document, xmlNode *signature);

// Removes every saml-glovebox conformance claim from every SAML 2.0 role descriptor of the
// root. Removes an md:Extensions element that has no child element after the removal.
void remove_conformance_claims(xmlDoc *document);

// Adds the saml-glovebox conformance claim to the md:Extensions of the SAML 2.0 role
// `role`. `profiles` is the closed list of profile names, in the canonical order of the XML
// schema: web_sso alone, saml2int alone, eidas alone, or saml2int then eidas.
void add_conformance_claim(xmlDoc *document, Role role, const std::vector<std::string> &profiles);

} // namespace xml
