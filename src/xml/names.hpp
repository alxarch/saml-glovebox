// The XML namespaces of the process, and the names of the XML elements that the code reads or
// writes, as named constants: one constant for each XML namespace, with one field for each element
// name. The use is as an enum in Python:
//
//     root.find_child(SAMLP.Status)        the child samlp:Status of the root
//     element.name() == SAML.Assertion     true if the element is a saml:Assertion
//
// Each field name is the local name of the element, as XML writes it. A name that is not
// in a list does not compile: add it to its list.
//
// All of it is constexpr: the compiler makes the values, so no code runs at the start of
// the process to make them, and each other constant can use them.
#pragma once

#include <string>
#include <string_view>

namespace xml {

// The name of an element or of an attribute: its local name and its namespace URI. The two
// are always together, so that code cannot match an element by its local name only.
//
// The name of an element is always a constant of this file. A name that is written in its
// place is only for an attribute with no namespace, which is each attribute of SAML:
// `{"Format"}`.
struct Name {
    std::string_view local_name;
    // "" for a name with no namespace.
    std::string_view namespace_uri = "";

    // Two names are equal if their namespace URIs are equal and their local names are
    // equal. The compiler writes the comparison (`= default`): it compares the texts, field
    // by field. `!=` is the opposite of `==`.
    bool operator==(const Name &other) const = default;
};

// The text of a name in Clark notation, for a message or a result:
// "{urn:oasis:names:tc:SAML:2.0:assertion}Issuer". A name with no namespace is its local
// name. It is the only text form of a name: a prefix has a meaning only in its document, and
// a local name alone can be that of an element in a different namespace.
std::string clark_name(const Name &name);

// The XML namespaces.
inline constexpr char NS_SAML[] = "urn:oasis:names:tc:SAML:2.0:assertion";
inline constexpr char NS_SAMLP[] = "urn:oasis:names:tc:SAML:2.0:protocol";
inline constexpr char NS_METADATA[] = "urn:oasis:names:tc:SAML:2.0:metadata";
inline constexpr char NS_DSIG[] = "http://www.w3.org/2000/09/xmldsig#";
inline constexpr char NS_DSIG11[] = "http://www.w3.org/2009/xmldsig11#";
inline constexpr char NS_PSS[] = "http://www.w3.org/2007/05/xmldsig-more#";
inline constexpr char NS_XENC[] = "http://www.w3.org/2001/04/xmlenc#";
inline constexpr char NS_XENC11[] = "http://www.w3.org/2009/xmlenc11#";
inline constexpr char NS_EXC_C14N[] = "http://www.w3.org/2001/10/xml-exc-c14n#";
inline constexpr char NS_XSI[] = "http://www.w3.org/2001/XMLSchema-instance";
inline constexpr char NS_XML[] = "http://www.w3.org/XML/1998/namespace";
inline constexpr char NS_SHIBMD[] = "urn:mace:shibboleth:metadata:1.0";
inline constexpr char NS_EIDAS[] = "http://eidas.europa.eu/saml-extensions";
inline constexpr char NS_ALG[] = "urn:oasis:names:tc:SAML:metadata:algsupport";
inline constexpr char NS_MDRPI[] = "urn:oasis:names:tc:SAML:metadata:rpi";
inline constexpr char NS_MDUI[] = "urn:oasis:names:tc:SAML:metadata:ui";
inline constexpr char NS_MDATTR[] = "urn:oasis:names:tc:SAML:metadata:attribute";
inline constexpr char NS_IDPDISC[] = "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";
inline constexpr char NS_SG_METADATA[] = "urn:saml-glovebox:metadata:1";
inline constexpr char NS_XS[] = "http://www.w3.org/2001/XMLSchema";

// The elements of SAML assertions (saml:) that the code reads or writes.
struct SamlNames {
    Name Advice = {"Advice", NS_SAML};
    Name Assertion = {"Assertion", NS_SAML};
    Name AssertionIDRef = {"AssertionIDRef", NS_SAML};
    Name AssertionURIRef = {"AssertionURIRef", NS_SAML};
    Name Attribute = {"Attribute", NS_SAML};
    Name AttributeStatement = {"AttributeStatement", NS_SAML};
    Name AttributeValue = {"AttributeValue", NS_SAML};
    Name Audience = {"Audience", NS_SAML};
    Name AudienceRestriction = {"AudienceRestriction", NS_SAML};
    Name AuthenticatingAuthority = {"AuthenticatingAuthority", NS_SAML};
    Name AuthnContext = {"AuthnContext", NS_SAML};
    Name AuthnContextClassRef = {"AuthnContextClassRef", NS_SAML};
    Name AuthnContextDecl = {"AuthnContextDecl", NS_SAML};
    Name AuthnContextDeclRef = {"AuthnContextDeclRef", NS_SAML};
    Name AuthnStatement = {"AuthnStatement", NS_SAML};
    Name AuthzDecisionStatement = {"AuthzDecisionStatement", NS_SAML};
    Name BaseID = {"BaseID", NS_SAML};
    Name Conditions = {"Conditions", NS_SAML};
    Name EncryptedAssertion = {"EncryptedAssertion", NS_SAML};
    Name EncryptedAttribute = {"EncryptedAttribute", NS_SAML};
    Name EncryptedID = {"EncryptedID", NS_SAML};
    Name Issuer = {"Issuer", NS_SAML};
    Name NameID = {"NameID", NS_SAML};
    Name OneTimeUse = {"OneTimeUse", NS_SAML};
    Name ProxyRestriction = {"ProxyRestriction", NS_SAML};
    Name Subject = {"Subject", NS_SAML};
    Name SubjectConfirmation = {"SubjectConfirmation", NS_SAML};
    Name SubjectConfirmationData = {"SubjectConfirmationData", NS_SAML};
    Name SubjectLocality = {"SubjectLocality", NS_SAML};
};
inline constexpr SamlNames SAML = {};

// The elements of the SAML protocol (samlp:) that the code reads or writes.
struct SamlpNames {
    Name AuthnRequest = {"AuthnRequest", NS_SAMLP};
    Name Extensions = {"Extensions", NS_SAMLP};
    Name IDPEntry = {"IDPEntry", NS_SAMLP};
    Name IDPList = {"IDPList", NS_SAMLP};
    Name LogoutRequest = {"LogoutRequest", NS_SAMLP};
    Name LogoutResponse = {"LogoutResponse", NS_SAMLP};
    Name NameIDPolicy = {"NameIDPolicy", NS_SAMLP};
    Name NewEncryptedID = {"NewEncryptedID", NS_SAMLP};
    Name NewID = {"NewID", NS_SAMLP};
    Name RequestedAuthnContext = {"RequestedAuthnContext", NS_SAMLP};
    Name RequesterID = {"RequesterID", NS_SAMLP};
    Name Response = {"Response", NS_SAMLP};
    Name Scoping = {"Scoping", NS_SAMLP};
    Name SessionIndex = {"SessionIndex", NS_SAMLP};
    Name Status = {"Status", NS_SAMLP};
    Name StatusCode = {"StatusCode", NS_SAMLP};
    Name StatusDetail = {"StatusDetail", NS_SAMLP};
    Name StatusMessage = {"StatusMessage", NS_SAMLP};
};
inline constexpr SamlpNames SAMLP = {};

// The elements of SAML metadata (md:) that the code reads or writes.
struct MdNames {
    Name AffiliationDescriptor = {"AffiliationDescriptor", NS_METADATA};
    Name AssertionConsumerService = {"AssertionConsumerService", NS_METADATA};
    Name AttributeAuthorityDescriptor = {"AttributeAuthorityDescriptor", NS_METADATA};
    Name AttributeConsumingService = {"AttributeConsumingService", NS_METADATA};
    Name AuthnAuthorityDescriptor = {"AuthnAuthorityDescriptor", NS_METADATA};
    Name Company = {"Company", NS_METADATA};
    Name ContactPerson = {"ContactPerson", NS_METADATA};
    Name EmailAddress = {"EmailAddress", NS_METADATA};
    Name EncryptionMethod = {"EncryptionMethod", NS_METADATA};
    Name EntitiesDescriptor = {"EntitiesDescriptor", NS_METADATA};
    Name EntityDescriptor = {"EntityDescriptor", NS_METADATA};
    Name Extensions = {"Extensions", NS_METADATA};
    Name GivenName = {"GivenName", NS_METADATA};
    Name IDPSSODescriptor = {"IDPSSODescriptor", NS_METADATA};
    Name KeyDescriptor = {"KeyDescriptor", NS_METADATA};
    Name NameIDFormat = {"NameIDFormat", NS_METADATA};
    Name Organization = {"Organization", NS_METADATA};
    Name OrganizationDisplayName = {"OrganizationDisplayName", NS_METADATA};
    Name OrganizationName = {"OrganizationName", NS_METADATA};
    Name OrganizationURL = {"OrganizationURL", NS_METADATA};
    Name PDPDescriptor = {"PDPDescriptor", NS_METADATA};
    Name RequestedAttribute = {"RequestedAttribute", NS_METADATA};
    Name RoleDescriptor = {"RoleDescriptor", NS_METADATA};
    Name SPSSODescriptor = {"SPSSODescriptor", NS_METADATA};
    Name ServiceDescription = {"ServiceDescription", NS_METADATA};
    Name ServiceName = {"ServiceName", NS_METADATA};
    Name SingleLogoutService = {"SingleLogoutService", NS_METADATA};
    Name SingleSignOnService = {"SingleSignOnService", NS_METADATA};
    Name SurName = {"SurName", NS_METADATA};
    Name TelephoneNumber = {"TelephoneNumber", NS_METADATA};
};
inline constexpr MdNames MD = {};

// The algorithm-support extension of SAML metadata. It has only these two elements: the
// encryption methods are md:EncryptionMethod in an md:KeyDescriptor (sections 2.2 and 2.3).
struct AlgNames {
    Name DigestMethod = {"DigestMethod", NS_ALG};
    Name SigningMethod = {"SigningMethod", NS_ALG};
};
inline constexpr AlgNames ALG = {};

// The entity-attribute extension of SAML metadata.
struct MdattrNames {
    Name EntityAttributes = {"EntityAttributes", NS_MDATTR};
};
inline constexpr MdattrNames MDATTR = {};

// The metadata UI extension.
struct MduiNames {
    Name Description = {"Description", NS_MDUI};
    Name DiscoHints = {"DiscoHints", NS_MDUI};
    Name DisplayName = {"DisplayName", NS_MDUI};
    Name DomainHint = {"DomainHint", NS_MDUI};
    Name GeolocationHint = {"GeolocationHint", NS_MDUI};
    Name IPHint = {"IPHint", NS_MDUI};
    Name InformationURL = {"InformationURL", NS_MDUI};
    Name Keywords = {"Keywords", NS_MDUI};
    Name Logo = {"Logo", NS_MDUI};
    Name PrivacyStatementURL = {"PrivacyStatementURL", NS_MDUI};
    Name UIInfo = {"UIInfo", NS_MDUI};
};
inline constexpr MduiNames MDUI = {};

// The registration and publication extension of SAML metadata.
struct MdrpiNames {
    Name Publication = {"Publication", NS_MDRPI};
    Name PublicationInfo = {"PublicationInfo", NS_MDRPI};
    Name PublicationPath = {"PublicationPath", NS_MDRPI};
    Name RegistrationInfo = {"RegistrationInfo", NS_MDRPI};
    Name RegistrationPolicy = {"RegistrationPolicy", NS_MDRPI};
};
inline constexpr MdrpiNames MDRPI = {};

// The discovery protocol of SAML metadata.
struct IdpdiscNames {
    Name DiscoveryResponse = {"DiscoveryResponse", NS_IDPDISC};
};
inline constexpr IdpdiscNames IDPDISC = {};

// The saml-glovebox metadata extension of a role descriptor.
struct SgMetadataNames {
    Name ConformsTo = {"ConformsTo", NS_SG_METADATA};
    Name Profile = {"Profile", NS_SG_METADATA};
};
inline constexpr SgMetadataNames SG_METADATA = {};

// The shibmd:Scope element of the SAML metadata extension of Shibboleth.
struct ShibmdNames {
    Name Scope = {"Scope", NS_SHIBMD};
};
inline constexpr ShibmdNames SHIBMD = {};

// The elements of the eIDAS extension of a request and of metadata.
struct EidasNames {
    Name NodeCountry = {"NodeCountry", NS_EIDAS};
    Name RequestedAttribute = {"RequestedAttribute", NS_EIDAS};
    Name RequestedAttributes = {"RequestedAttributes", NS_EIDAS};
    Name SPType = {"SPType", NS_EIDAS};
};
inline constexpr EidasNames EIDAS = {};
// The elements of XML Signature (ds:) that the code reads or writes.
struct DsigNames {
    Name CanonicalizationMethod = {"CanonicalizationMethod", NS_DSIG};
    Name DigestMethod = {"DigestMethod", NS_DSIG};
    Name DigestValue = {"DigestValue", NS_DSIG};
    Name Exponent = {"Exponent", NS_DSIG};
    Name KeyInfo = {"KeyInfo", NS_DSIG};
    Name KeyName = {"KeyName", NS_DSIG};
    Name KeyValue = {"KeyValue", NS_DSIG};
    Name Modulus = {"Modulus", NS_DSIG};
    Name RSAKeyValue = {"RSAKeyValue", NS_DSIG};
    Name Reference = {"Reference", NS_DSIG};
    Name RetrievalMethod = {"RetrievalMethod", NS_DSIG};
    Name Signature = {"Signature", NS_DSIG};
    Name SignatureMethod = {"SignatureMethod", NS_DSIG};
    Name SignatureValue = {"SignatureValue", NS_DSIG};
    Name SignedInfo = {"SignedInfo", NS_DSIG};
    Name Transform = {"Transform", NS_DSIG};
    Name Transforms = {"Transforms", NS_DSIG};
    Name X509Certificate = {"X509Certificate", NS_DSIG};
    Name X509Data = {"X509Data", NS_DSIG};
    Name X509IssuerName = {"X509IssuerName", NS_DSIG};
    Name X509IssuerSerial = {"X509IssuerSerial", NS_DSIG};
    Name X509SKI = {"X509SKI", NS_DSIG};
    Name X509SerialNumber = {"X509SerialNumber", NS_DSIG};
    Name X509SubjectName = {"X509SubjectName", NS_DSIG};
};
inline constexpr DsigNames DSIG = {};

// The elements of XML Signature 1.1 (dsig11:) that the code reads.
struct Dsig11Names {
    Name ECKeyValue = {"ECKeyValue", NS_DSIG11};
    Name NamedCurve = {"NamedCurve", NS_DSIG11};
    Name PublicKey = {"PublicKey", NS_DSIG11};
};
inline constexpr Dsig11Names DSIG11 = {};

// The elements of the RSA-PSS parameter set (pss:), from RFC 9231, section 2.3.9. The
// namespace is the one of the algorithm URIs, not the XML Signature 1.1 one.
struct PssNames {
    Name MaskGenerationFunction = {"MaskGenerationFunction", NS_PSS};
    Name RSAPSSParams = {"RSAPSSParams", NS_PSS};
    Name SaltLength = {"SaltLength", NS_PSS};
    Name TrailerField = {"TrailerField", NS_PSS};
};
inline constexpr PssNames PSS = {};

// The elements of XML Encryption (xenc:) that the code reads or writes.
struct XencNames {
    Name AgreementMethod = {"AgreementMethod", NS_XENC};
    Name CarriedKeyName = {"CarriedKeyName", NS_XENC};
    Name CipherData = {"CipherData", NS_XENC};
    Name CipherValue = {"CipherValue", NS_XENC};
    Name DataReference = {"DataReference", NS_XENC};
    Name EncryptedData = {"EncryptedData", NS_XENC};
    Name EncryptedKey = {"EncryptedKey", NS_XENC};
    Name EncryptionMethod = {"EncryptionMethod", NS_XENC};
    Name KeyReference = {"KeyReference", NS_XENC};
    Name KeySize = {"KeySize", NS_XENC};
    Name OAEPparams = {"OAEPparams", NS_XENC};
    Name OriginatorKeyInfo = {"OriginatorKeyInfo", NS_XENC};
    Name RecipientKeyInfo = {"RecipientKeyInfo", NS_XENC};
    Name ReferenceList = {"ReferenceList", NS_XENC};
};
inline constexpr XencNames XENC = {};

// The elements of XML Encryption 1.1 (xenc11:) that the code reads or writes.
struct Xenc11Names {
    Name ConcatKDFParams = {"ConcatKDFParams", NS_XENC11};
    Name KeyDerivationMethod = {"KeyDerivationMethod", NS_XENC11};
    Name MGF = {"MGF", NS_XENC11};
};
inline constexpr Xenc11Names XENC11 = {};

// The attributes of XML Schema instance (xsi:) on a saml:AttributeValue.
struct XsiNames {
    Name nil = {"nil", NS_XSI};
    Name type = {"type", NS_XSI};
};
inline constexpr XsiNames XSI = {};

// The attributes of the XML namespace (xml:), which each document has without a declaration.
struct XmlNames {
    Name lang = {"lang", NS_XML};
};
inline constexpr XmlNames XML = {};

// The elements of exclusive canonicalization (ec:) that the code reads or writes.
struct ExcC14nNames {
    Name InclusiveNamespaces = {"InclusiveNamespaces", NS_EXC_C14N};
};
inline constexpr ExcC14nNames EXC_C14N = {};

} // namespace xml
