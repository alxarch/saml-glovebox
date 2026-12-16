// The SAML messages, metadata, certificates, descriptor and key of the C++ tests.
// The bytes are in src/testing/fixtures/ and are embedded with #embed in
// signature_fixtures.cpp. The file name of each fixture tells what it is; the comments
// here name the cases in the tests.
#pragma once

#include <string>

// A Response signed by the fixture IdP with RSA-SHA256. (signed_response_rsa_sha256.xml)
extern const char SIGNED_RESPONSE[];

// A Response with one assertion signed by the fixture IdP with RSA-SHA256.
// (signed_assertion_rsa_sha256.xml)
extern const char SIGNED_ASSERTION[];

// A signed Response whose assertion has another issuer.
// (signed_response_assertion_other_issuer.xml)
extern const char SIGNED_RESPONSE_OTHER_ASSERTION[];

// A signed Response with an Issuer Format attribute. (signed_response_issuer_with_format.xml)
extern const char SIGNED_RESPONSE_ISSUER_FORMAT[];

// A signed assertion with another assertion in its Advice. (signed_assertion_with_advice.xml)
extern const char SIGNED_ASSERTION_ADVICE[];

// A signed assertion with an Advice assertion that does not verify.
// (signed_assertion_with_invalid_advice_signature.xml)
extern const char SIGNED_ASSERTION_BAD_ADVICE[];

// A signed Response with a non-SAML assertion in a prefixed namespace.
// (signed_response_evil_assertion_prefixed_namespace.xml)
extern const char SIGNED_RESPONSE_EVIL_PREFIX[];

// A signed Response with a non-SAML assertion in a default namespace.
// (signed_response_evil_assertion_default_namespace.xml)
extern const char SIGNED_RESPONSE_EVIL_DEFAULT[];

// A signed Response with a non-SAML assertion without a namespace.
// (signed_response_evil_assertion_no_namespace.xml)
extern const char SIGNED_RESPONSE_EVIL_NO_NS[];

// A signed Response with two nested signed elements. (signed_nested_elements.xml)
extern const char SIGNED_NESTED[];

// IDP metadata with another certificate before the fixture IdP certificate.
// (idp_metadata_other_and_idp_certificates.xml)
extern const char IDP_METADATA_TWO_CERTS[];

// IDP metadata signed by the federation key, with an ID. (signed_idp_metadata_by_federation.xml)
extern const char SIGNED_METADATA[];

// IDP metadata signed by the federation key as a whole document, without an ID.
// (signed_idp_metadata_by_federation_without_id.xml)
extern const char SIGNED_METADATA_WITHOUT_ID[];

// IDP metadata signed by a key that is not the federation key.
// (signed_idp_metadata_by_other_signer.xml)
extern const char SIGNED_METADATA_OTHER_SIGNER[];

// A signed Response with an EncryptedAssertion that has no EncryptedData.
// (signed_response_encrypted_assertion_without_data.xml)
extern const char SIGNED_RESPONSE_ENCRYPTED_PLAIN[];

// A Response signed on the root and on its assertion. (signed_response_with_signed_assertion.xml)
extern const char SIGNED_RESPONSE_SIGNED_ASSERTION[];

// A Response signed by another key. (signed_response_by_other_signer.xml)
extern const char SIGNED_RESPONSE_OTHER_SIGNER[];

// A Response signed by another key, with its certificate in KeyInfo.
// (signed_response_by_other_signer_with_key_info_certificate.xml)
extern const char SIGNED_RESPONSE_OTHER_SIGNER_CERT[];

// A Response signed with ECDSA-SHA256. (signed_response_ecdsa_sha256.xml)
extern const char SIGNED_RESPONSE_EC[];

// IDP metadata with the ECDSA pinning certificate. (idp_metadata_ec_signing_certificate.xml)
extern const char IDP_METADATA_EC[];

// IDP metadata with eight certificates, the fixture IdP certificate last.
// (idp_metadata_eight_certificates_idp_last.xml)
extern const char IDP_METADATA_EIGHT_IDP_LAST[];

// IDP metadata with nine certificates, the fixture IdP certificate in the first eight.
// (idp_metadata_eight_used_and_one_ignored.xml)
extern const char IDP_METADATA_EIGHT_IGNORED[];

// IDP metadata with nine certificates, the fixture IdP certificate ninth.
// (idp_metadata_nine_certificates_idp_ninth.xml)
extern const char IDP_METADATA_NINE_IDP_IGNORED[];

// A signed Response with an InclusiveNamespaces PrefixList.
// (signed_response_inclusive_namespaces_transform.xml)
extern const char SIGNED_INCLUSIVE[];

// A signed Response whose reference URI is empty. (signed_response_empty_reference_uri.xml)
extern const char SIGNED_EMPTY_URI[];

// IDP metadata with the RSA-PSS signing certificate. (idp_metadata_pss_signing_certificate.xml)
extern const char IDP_METADATA_PSS[];

// A Response signed with RSA-SHA1. (signed_response_rsa_sha1.xml)
extern const char SIGNED_SHA1[];

// A Response signed with RSA-SHA512. (signed_response_rsa_sha512.xml)
extern const char SIGNED_SHA512[];

// A Response signed with RSA-PSS-SHA256. (signed_response_rsa_pss_sha256.xml)
extern const char SIGNED_PSS_DEFAULT[];

// An RSA-PSS Response with explicit default parameters.
// (signed_response_rsa_pss_sha256_explicit_parameters.xml)
extern const char SIGNED_PSS_EXPLICIT[];

// An RSA-PSS Response with minimal explicit parameters.
// (signed_response_rsa_pss_sha256_minimal_parameters.xml)
extern const char SIGNED_PSS_MINIMAL[];

// An RSA-PSS Response with a salt length the URI does not mean.
// (signed_response_rsa_pss_wrong_salt_length.xml)
extern const char SIGNED_PSS_SALT[];

// An RSA-PSS Response with a trailer field the URI does not mean.
// (signed_response_rsa_pss_wrong_trailer_field.xml)
extern const char SIGNED_PSS_TRAILER[];

// An RSA-PSS Response with MGF1-SHA1. (signed_response_rsa_pss_mgf1_sha1.xml)
extern const char SIGNED_PSS_MGF1_SHA1[];

// An RSA-PSS Response with a SHA-512 digest. (signed_response_rsa_pss_digest_sha512.xml)
extern const char SIGNED_PSS_DIGEST_SHA512[];

// An RSA-PSS Response with explicit MGF1-SHA256. (signed_response_rsa_pss_explicit_mgf1_sha256.xml)
extern const char SIGNED_PSS_MGF1_SHA256[];

// An RSA-PSS Response with an unknown mask generation function.
// (signed_response_rsa_pss_other_mgf.xml)
extern const char SIGNED_PSS_OTHER_MGF[];

// A signed Response with an exclusive canonicalization comment.
// (signed_response_canonical_exclusive.xml)
extern const char SIGNED_CANONICAL_EXCLUSIVE[];

// An exclusive-canonicalized Response with a PrefixList.
// (signed_response_canonical_exclusive_prefix_list.xml)
extern const char SIGNED_CANONICAL_EXCLUSIVE_PREFIX[];

// A signed Response with exclusive canonicalization that includes comments.
// (signed_response_canonical_exclusive_with_comments.xml)
extern const char SIGNED_CANONICAL_COMMENTS[];

// A comments-inclusive canonicalization Response with a PrefixList.
// (signed_response_canonical_exclusive_with_comments_prefix_list.xml)
extern const char SIGNED_CANONICAL_COMMENTS_PREFIX[];

// The PEM certificate that signs trusted metadata. (federation_certificate.pem)
extern const char FEDERATION_CERTIFICATE[];

// Another PEM certificate for the trust-certificate tests. (other_certificate.pem)
extern const char OTHER_CERTIFICATE_PEM[];

// The fixture IdP certificate as base64 DER. (fixture_idp_certificate.b64)
extern const char CERTIFICATE[];

// Another fixture certificate as base64 DER. (fixture_other_certificate.b64)
extern const char OTHER_CERTIFICATE[];

// The local service-provider descriptor for the process fixture. (local_sp_descriptor.json)
extern const char LOCAL_DESCRIPTOR[];

// The private key of the local service-provider descriptor. (local_sp_key.pem)
extern const char LOCAL_KEY[];

// The IDP metadata with the fixture IdP signing certificate. (idp_metadata.xml)
extern const char IDP_METADATA[];

// The fixture IDP entity ID. (idp_entity_id.txt)
extern const char IDP_ENTITY_ID[];

// An unsigned Response with another protocol namespace. (response_other_protocol.xml)
extern const char SIGNATURE_RESPONSE_OTHER_PROTOCOL[];

// A document type declaration before an unsigned Response. (doctype_response.xml)
extern const char SIGNATURE_DOCTYPE_RESPONSE[];

// Text that is not XML. (not_xml.txt)
extern const char SIGNATURE_NOT_XML[];

// A saml:AttributeValue with an xs prefix. (attribute_value.xml)
extern const char SIGNATURE_ATTRIBUTE_VALUE[];

// A fragment with an undeclared element prefix. (fragment_undeclared_element.xml)
extern const char SIGNATURE_FRAGMENT_UNDECLARED_ELEMENT[];

// A fragment with an undeclared attribute prefix. (fragment_undeclared_attribute.xml)
extern const char SIGNATURE_FRAGMENT_UNDECLARED_ATTRIBUTE[];

// A signature object with an evil assertion. (fragment_evil_object.xml)
extern const char SIGNATURE_FRAGMENT_EVIL_OBJECT[];

// The IdP entity ID with a comment in the text. (issuer_id_with_comment.txt)
extern const char SIGNATURE_ISSUER_WITH_COMMENT[];

// A second reference to the signed response. (fragment_duplicate_reference.xml)
extern const char SIGNATURE_FRAGMENT_DUPLICATE_REFERENCE[];

// An element with two prefixes for the same namespace. (fragment_duplicate_namespace_attribute.xml)
extern const char SIGNATURE_FRAGMENT_DUPLICATE_NAMESPACE_ATTRIBUTE[];

// An element with a long default namespace. (fragment_default_namespace_long.xml)
extern const char SIGNATURE_FRAGMENT_DEFAULT_NAMESPACE_LONG[];

// A fake signature in another namespace. (fragment_wrong_namespace_signature.xml)
extern const char SIGNATURE_FRAGMENT_WRONG_NAMESPACE_SIGNATURE[];

// A signed Response with default namespace declarations. (signed_response_default_namespace.xml)
extern const std::string SIGNATURE_RESPONSE_DEFAULT_NAMESPACE;

// Canonicalization fixtures with a changed comment. (signed_response_canonical_*.xml)
extern const std::string SIGNATURE_CANONICAL_EXCLUSIVE_DOUBLE_COMMENT;
extern const std::string SIGNATURE_CANONICAL_EXCLUSIVE_PREFIX_DOUBLE_COMMENT;
extern const std::string SIGNATURE_CANONICAL_COMMENTS_DOUBLE_COMMENT;
extern const std::string SIGNATURE_CANONICAL_COMMENTS_PREFIX_DOUBLE_COMMENT;

// Signature wrapping inputs. (wrapping_*.xml)
extern const std::string SIGNATURE_WRAPPING_EVIL_BEFORE_SIGNED;
extern const std::string SIGNATURE_WRAPPING_EVIL_AFTER_SIGNED;
extern const std::string SIGNATURE_WRAPPING_DUPLICATE_ID;
extern const std::string SIGNATURE_WRAPPING_ASSERTION_IN_EXTENSIONS;
extern const std::string SIGNATURE_WRAPPING_ADVICE_WITH_EVIL;
extern const std::string SIGNATURE_WRAPPING_ADVICE_CHANGED;
extern const std::string SIGNATURE_WRAPPING_OBJECT_WITH_EVIL;
extern const std::string SIGNATURE_WRAPPING_NESTED_RESPONSE_NO_STATUS;
extern const std::string SIGNATURE_WRAPPING_COMMENT_IN_TEXT;
extern const std::string SIGNATURE_WRAPPING_MOVED_SIGNATURE;
