// The part of a SAML metadata document (an md:EntityDescriptor) that the process uses:
// the entity ID, one role, its endpoints, its certificates and its signature flags.
// SPECIFICATION.md, sections 9.6 and 13.1. All other content of a document is ignored.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <libxml/tree.h>

#include "words.hpp"
#include "xml/forward.hpp"

struct Endpoint {
    EndpointKind kind = EndpointKind::ASSERTION_CONSUMER_SERVICE;
    Binding binding = Binding::POST;
    std::string location;
    std::optional<std::string> response_location;
    std::optional<int64_t> index;
    // The isDefault attribute: nothing if the element has none. SAML Metadata 2.2.3 tells
    // "false" and an absent attribute apart, so this is not a bool.
    std::optional<bool> is_default;
};

struct Certificate {
    // The certificate as base64 text of its DER form, with no white space: the content of
    // ds:X509Certificate.
    std::string base64;
    // The same certificate as DER bytes.
    std::string der;
    // The SHA-256 of the DER bytes, 64 hexadecimal digits.
    std::string sha256;
    // The start of its validity in UTC, for example "2026-01-01T00:00:00Z".
    std::string not_before;
    // The end of its validity in UTC, for example "2030-01-01T00:00:00Z".
    std::string not_after;
    // KeyDescriptor use="signing", or no use.
    bool for_signing = false;
    // KeyDescriptor use="encryption", or no use.
    bool for_encryption = false;
    // For the local entity: true if the process has the private key of this certificate.
    bool has_key = false;
};

// Makes a Certificate from the DER bytes of a certificate. `base64` is not set. Throws a
// Refusal ("malformed") if OpenSSL cannot read the bytes as one certificate.
Certificate certificate_from_der(const std::string &der);
struct RoleDescriptor {
    std::string entity_id;
    Role role = Role::SP;
    std::vector<Endpoint> endpoints;
    // The certificates in document order. One certificate is in the list one time.
    std::vector<Certificate> certificates;
    // AuthnRequestsSigned and WantAssertionsSigned (sp), WantAuthnRequestsSigned (idp).
    bool authn_requests_signed = false;
    bool want_assertions_signed = false;
    bool want_authn_requests_signed = false;
    // The shibmd:Scope values of the role descriptor, and true if one of them has
    // regexp="true". saml2int SDP-IDP14.
    std::vector<std::string> scopes;
    bool scope_regexp = false;
    // The eIDAS extension of the role descriptor. `node_country` is an ISO 3166-1 alpha-2
    // code from the metadata.
    std::optional<SpType> sp_type;
    std::optional<std::string> node_country;
    // The number of md:KeyDescriptor elements with no ds:X509Certificate. saml2int
    // SDP-MD05.
    std::size_t key_descriptors_without_x509 = 0;
    // The number of md:KeyDescriptor elements with no use. eidas-MD-02.
    std::size_t key_descriptors_without_use = 0;
};

// Reads the role `role` from an md:EntityDescriptor. If `role` is nothing, the document
// must have exactly one of the two roles, and that one is read. Throws a Refusal
// ("malformed") if the document is not an entity descriptor with that role, or if a
// certificate cannot be read.
RoleDescriptor read_role_descriptor(xml::Node root, std::optional<Role> role);

// The role descriptors for SAML 2.0 with the element name `name` (md:SPSSODescriptor or
// md:IDPSSODescriptor), in document order. An entity can have a descriptor for a different
// protocol with the same element name: it is not in the result.
std::vector<xml::Node> saml2_role_elements(xml::Node root, const xml::Name &name);

// The first role descriptor of `role` in an md:EntityDescriptor: md:SPSSODescriptor or
// md:IDPSSODescriptor for SAML 2.0. Throws a Refusal ("malformed", detail "no_role") if
// the document has none. read_role_descriptor refuses a document with two descriptors of one role.
xml::Node expect_role_element(xml::Node root, Role role);

// The position of the default item of an indexed list (SAML Metadata 2.2.3): the first
// item with isDefault true; else the first one with no isDefault; else the first one.
// `defaults` has the isDefault attribute of each item, in the order of the list. Nothing
// if the list is empty.
std::optional<size_t> default_position(const std::vector<std::optional<bool>> &defaults);

// The default endpoint of `endpoints`: the endpoint at the default_position of their
// isDefault attributes. Nothing if `endpoints` is empty. The caller gives only the
// endpoints of one kind and binding.
std::optional<Endpoint> default_endpoint(const std::vector<Endpoint> &endpoints);
