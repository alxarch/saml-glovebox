#include "changes.hpp"

#include <vector>

#include "../refusal.hpp"
#include "../text.hpp"
#include "names.hpp"
#include "xml.hpp"

#include "../handles.hpp"

namespace xml {

xmlNode *ensure_extensions(xmlDoc *document) {
    Node root = root_of(document);
    std::optional<Node> existing = root.find_child(MD.Extensions);
    if (existing.has_value()) {
        return existing.value().raw;
    }
    xmlNode *extensions = xmlNewDocNode(document, root.raw->ns, BAD_CAST "Extensions", nullptr);
    if (extensions == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::EXTENSIONS,
            .message = "libxml2 cannot make an element",
        };
    }
    xmlNode *last_signature = nullptr;
    xmlNode *first_other = nullptr;
    for (Node child : root.children()) {
        if (first_other != nullptr) {
            break;
        }
        if (child.name() == DSIG.Signature) {
            last_signature = child.raw;
        } else {
            first_other = child.raw;
        }
    }
    if (last_signature != nullptr) {
        xmlAddNextSibling(last_signature, extensions);
    } else if (first_other != nullptr) {
        xmlAddPrevSibling(first_other, extensions);
    } else {
        xmlAddChild(root.raw, extensions);
    }
    return extensions;
}

// Removes each comment and processing instruction in the list that starts at `first`, and
// in the elements of the list.
static void remove_comments(xmlNode *first) {
    std::vector<xmlNode *> removed;
    for (xmlNode *node = first; node != nullptr; node = node->next) {
        if (node->type == XML_COMMENT_NODE || node->type == XML_PI_NODE) {
            removed.push_back(node);
        } else if (node->type == XML_ELEMENT_NODE) {
            remove_comments(node->children);
        }
    }
    for (xmlNode *node : removed) {
        remove_node(node);
    }
}

void prepare_descriptor(xmlDoc *document, const std::string &valid_until) {
    Node root = root_of(document);
    std::vector<xmlNode *> signatures;
    for (Node child : root.children(DSIG.Signature)) {
        signatures.push_back(child.raw);
    }
    for (xmlNode *signature : signatures) {
        remove_node(signature);
    }
    xmlUnsetProp(root.raw, BAD_CAST "cacheDuration");
    set_valid_until(document, valid_until);
    remove_comments(document->children);
}

void set_valid_until(xmlDoc *document, const std::string &valid_until) {
    if (xmlSetProp(root_of(document).raw, BAD_CAST "validUntil", BAD_CAST valid_until.c_str()) ==
        nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::VALID_UNTIL,
            .message = "libxml2 cannot set validUntil",
        };
    }
}

// A new element in the mdrpi namespace, with a declaration of the prefix "mdrpi" on it.
static xmlNode *new_mdrpi_element(xmlDoc *document, const char *local_name) {
    XmlNodeOwner element_owner(xmlNewDocNode(document, nullptr, BAD_CAST local_name, nullptr));
    if (element_owner == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::MDRPI,
            .message = "libxml2 cannot make an element",
        };
    }
    xmlNs *ns = xmlNewNs(element_owner.get(), BAD_CAST NS_MDRPI, BAD_CAST "mdrpi");
    if (ns == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::MDRPI,
            .message = "libxml2 cannot declare a namespace",
        };
    }
    xmlSetNs(element_owner.get(), ns);
    return element_owner.release();
}

// Sets the attributes of an mdrpi:PublicationInfo or mdrpi:Publication element. MDRPI,
// section 2.3.2: the prose names the attribute of mdrpi:Publication "publisher", which
// OpenSAML reads.
static void set_publication_attributes(xmlNode *element, const PublicationValues &values) {
    xmlSetProp(element, BAD_CAST "publisher", BAD_CAST values.publisher.c_str());
    if (values.creation_instant.has_value()) {
        xmlSetProp(element, BAD_CAST "creationInstant",
                   BAD_CAST values.creation_instant.value().c_str());
    }
    if (values.publication_id.has_value()) {
        xmlSetProp(element, BAD_CAST "publicationId",
                   BAD_CAST values.publication_id.value().c_str());
    }
}

std::optional<PublicationValues> add_publication(xmlDoc *document, const PublicationValues &ours,
                                                 const std::optional<PublicationValues> &source) {
    xmlNode *extensions = ensure_extensions(document);
    Node extensions_node(extensions);

    std::optional<PublicationValues> removed;
    std::optional<Node> own_info = extensions_node.find_child(MDRPI.PublicationInfo);
    if (own_info.has_value()) {
        removed = publication_values(own_info.value().raw);
        remove_node(own_info.value().raw);
    }
    xmlNode *info = new_mdrpi_element(document, "PublicationInfo");
    set_publication_attributes(info, ours);
    xmlAddChild(extensions, info);

    std::optional<Node> old_path = extensions_node.find_child(MDRPI.PublicationPath);
    std::vector<PublicationValues> publications;
    if (source.has_value()) {
        publications.push_back(source.value());
    }
    if (old_path.has_value()) {
        for (Node publication : old_path.value().children(MDRPI.Publication)) {
            std::optional<PublicationValues> values = publication_values(publication.raw);
            if (values.has_value()) {
                publications.push_back(values.value());
            }
        }
        remove_node(old_path.value().raw);
    }
    if (publications.empty()) {
        return removed;
    }
    XmlNodeOwner path_owner(new_mdrpi_element(document, "PublicationPath"));
    xmlNode *path = path_owner.get();
    for (const PublicationValues &values : publications) {
        xmlNode *publication = xmlNewChild(path, path->ns, BAD_CAST "Publication", nullptr);
        if (publication == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::MDRPI,
                .message = "libxml2 cannot make an element",
            };
        }
        set_publication_attributes(publication, values);
    }
    xmlAddChild(extensions, path_owner.release());
    return removed;
}

// Each mdui:Logo of mdui:UIInfo in md:Extensions of each SAML role descriptor of the root.
static std::vector<Node> logo_elements(xmlDoc *document) {
    std::vector<Node> logos;
    for (Node role : root_of(document).children()) {
        if (role.name() != MD.IDPSSODescriptor && role.name() != MD.SPSSODescriptor) {
            continue;
        }
        std::optional<Node> extensions = role.find_child(MD.Extensions);
        if (!extensions.has_value()) {
            continue;
        }
        for (Node info : extensions.value().children(MDUI.UIInfo)) {
            for (Node logo : info.children(MDUI.Logo)) {
                logos.push_back(logo);
            }
        }
    }
    return logos;
}

std::vector<std::string> logo_texts(xmlDoc *document) {
    std::vector<std::string> texts;
    for (Node logo : logo_elements(document)) {
        texts.emplace_back(trim(logo.own_text()));
    }
    return texts;
}

void replace_logos(xmlDoc *document,
                   const std::function<std::optional<std::string>(const std::string &)> &new_url) {
    for (Node logo : logo_elements(document)) {
        std::optional<std::string> url = new_url(std::string(trim(logo.own_text())));
        if (!url.has_value()) {
            continue;
        }
        // xmlNodeSetContent with no content removes the children. xmlNodeAddContentLen adds
        // the URL as text: it does not read "&" as the start of an entity.
        xmlNodeSetContent(logo.raw, nullptr);
        xmlNodeAddContentLen(logo.raw, BAD_CAST url.value().data(),
                             static_cast<int32_t>(url.value().size()));
    }
}

void put_root_signature(xmlDoc *document, xmlNode *signature) {
    Node root = root_of(document);
    for (Node child : root.children()) {
        xmlAddPrevSibling(child.raw, signature);
        return;
    }
    xmlAddChild(root.raw, signature);
}

// The SAML 2.0 role element of `role` in `document`, or nothing.
static std::optional<Node> role_element_for(xmlDoc *document, Role role) {
    const Name wanted = role == Role::IDP ? MD.IDPSSODescriptor : MD.SPSSODescriptor;
    for (Node child : root_of(document).children(wanted)) {
        std::string protocols = child.attr("protocolSupportEnumeration")
                                    .transform(trim)
                                    .transform(copy_text)
                                    .value_or("");
        for (const std::string &word : split_words(protocols)) {
            if (word == NS_SAMLP) {
                return child;
            }
        }
    }
    return std::nullopt;
}

// The md:Extensions child of the role element `parent`. Makes it after each ds:Signature
// child and before each other child, as the metadata schema orders it.
static xmlNode *ensure_role_extensions(xmlDoc *document, Node parent) {
    std::optional<Node> existing = parent.find_child(MD.Extensions);
    if (existing.has_value()) {
        return existing.value().raw;
    }
    xmlNode *extensions = xmlNewDocNode(document, parent.raw->ns, BAD_CAST "Extensions", nullptr);
    if (extensions == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::EXTENSIONS,
            .message = "libxml2 cannot make an element",
        };
    }
    xmlNode *last_signature = nullptr;
    xmlNode *first_other = nullptr;
    for (Node child : parent.children()) {
        if (first_other != nullptr) {
            break;
        }
        if (child.name() == DSIG.Signature) {
            last_signature = child.raw;
        } else {
            first_other = child.raw;
        }
    }
    if (last_signature != nullptr) {
        xmlAddNextSibling(last_signature, extensions);
    } else if (first_other != nullptr) {
        xmlAddPrevSibling(first_other, extensions);
    } else {
        xmlAddChild(parent.raw, extensions);
    }
    return extensions;
}

void remove_conformance_claims(xmlDoc *document) {
    std::vector<xmlNode *> remove;
    for (Role role : {Role::IDP, Role::SP}) {
        std::optional<Node> role_element = role_element_for(document, role);
        if (!role_element.has_value()) {
            continue;
        }
        for (Node extensions : role_element.value().children(MD.Extensions)) {
            for (Node claim : extensions.children(SG_METADATA.ConformsTo)) {
                remove.push_back(claim.raw);
            }
            if (extensions.count() == extensions.count(SG_METADATA.ConformsTo)) {
                remove.push_back(extensions.raw);
            }
        }
    }
    for (xmlNode *node : remove) {
        remove_node(node);
    }
}

void add_conformance_claim(xmlDoc *document, Role role, const std::vector<std::string> &profiles) {
    std::optional<Node> role_element = role_element_for(document, role);
    if (!role_element.has_value()) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NO_ROLE,
            .message = "the entity descriptor has no SAML 2.0 role descriptor",
        };
    }
    xmlNode *extensions = ensure_role_extensions(document, role_element.value());
    XmlNodeOwner claim_owner(xmlNewDocNode(document, nullptr, BAD_CAST "ConformsTo", nullptr));
    if (claim_owner == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::EXTENSIONS,
            .message = "libxml2 cannot make an element",
        };
    }
    xmlNode *claim = claim_owner.get();
    xmlNs *ns = xmlNewNs(claim, BAD_CAST NS_SG_METADATA, BAD_CAST "sg");
    if (ns == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::EXTENSIONS,
            .message = "libxml2 cannot declare a namespace",
        };
    }
    xmlSetNs(claim, ns);
    if (xmlSetProp(claim, BAD_CAST "version", BAD_CAST "1") == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::EXTENSIONS,
            .message = "libxml2 cannot set the version attribute",
        };
    }
    for (const std::string &profile : profiles) {
        xmlNode *child = xmlNewDocNode(document, ns, BAD_CAST "Profile", nullptr);
        if (child == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::EXTENSIONS,
                .message = "libxml2 cannot make an element",
            };
        }
        xmlNodeAddContentLen(child, BAD_CAST profile.data(), static_cast<int32_t>(profile.size()));
        xmlAddChild(claim, child);
    }
    xmlAddChild(extensions, claim_owner.release());
}

} // namespace xml
