// The facts of a published entity: descriptors/<descriptor_sha256>.json of feed.verify and the
// facts of result.json of descriptor.sign (SPECIFICATION.md, sections 13.5.1 and 13.5.2). They
// have the structs of descriptor_model.hpp, so they are not in types.hpp: only the files that
// make or write them include this header.
#pragma once

#include <string>
#include <variant>
#include <vector>

#include "descriptor_model.hpp"
#include "words.hpp"
#include "xml/xml.hpp"

// An endpoint of a role whose binding the endpoint list of the model for its kind does not
// have: for example an md:SingleSignOnService with the binding HTTP-Artifact, or an
// md:AssertionConsumerService with the binding HTTP-Redirect.
struct OtherEndpoint {
    EndpointKind kind = EndpointKind::SINGLE_LOGOUT_SERVICE;
    // An absolute URI.
    std::string binding_uri;
    // An http or https URL.
    std::string location;
};

// One SAML 2.0 role of a published entity. `descriptor` is the content of metadata.describe
// for the role: it has no keys, no profiles and no extension element with no type. Its
// members of the entity level are the same for the two roles of an entity.
struct PublishedRole {
    SamlDescriptor descriptor;
    // The conformance claim of the role, from the peer metadata rules.
    std::vector<profiles::Profile> conforms_to;
    std::vector<OtherEndpoint> other_endpoints;
};

// The roles of an entity: an identity provider, a service provider, or both. The three
// cases are the only values, so that an entity with no role cannot be made.
struct EntityIdpOnly {
    PublishedRole idp;
};
struct EntitySpOnly {
    PublishedRole sp;
};
struct EntityIdpAndSp {
    PublishedRole idp;
    PublishedRole sp;
};
using EntityRoles = std::variant<EntityIdpOnly, EntitySpOnly, EntityIdpAndSp>;

// The facts of an md:EntityDescriptor for discovery and display.
struct EntityFacts {
    EntityRoles roles;
};

// The facts of the md:EntityDescriptor `root`, the root of a signed descriptor that
// `descriptor.sign` wrote for `entity_id` (content_metadata.cpp). Each SAML 2.0 role is read
// with the reader of metadata_description, with no extension name, so a value that does
// not have the form of the descriptor is not in the result. Throws a Refusal ("malformed")
// if the root is not the md:EntityDescriptor of `entity_id`, or has no SAML 2.0 role
// descriptor: the checks of the signed file (check_metadata_document) refuse such a
// document first.
EntityFacts entity_facts(xml::Node root, const std::string &entity_id);
