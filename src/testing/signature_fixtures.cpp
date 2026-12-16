// The fixture bytes are embedded with #embed. A change to a file under fixtures/
// rebuilds this object; the Makefile keeps ccache away from it.
#include "signature_fixtures.hpp"

#include "xml_test_support.hpp"

const char SIGNED_RESPONSE[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
};

const char SIGNED_ASSERTION[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_OTHER_ASSERTION[] = {
#embed "fixtures/signed_response_assertion_other_issuer.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_ISSUER_FORMAT[] = {
#embed "fixtures/signed_response_issuer_with_format.xml" suffix(, '\0')
};

const char SIGNED_ASSERTION_ADVICE[] = {
#embed "fixtures/signed_assertion_with_advice.xml" suffix(, '\0')
};

const char SIGNED_ASSERTION_BAD_ADVICE[] = {
#embed "fixtures/signed_assertion_with_invalid_advice_signature.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_EVIL_PREFIX[] = {
#embed "fixtures/signed_response_evil_assertion_prefixed_namespace.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_EVIL_DEFAULT[] = {
#embed "fixtures/signed_response_evil_assertion_default_namespace.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_EVIL_NO_NS[] = {
#embed "fixtures/signed_response_evil_assertion_no_namespace.xml" suffix(, '\0')
};

const char SIGNED_NESTED[] = {
#embed "fixtures/signed_nested_elements.xml" suffix(, '\0')
};

const char IDP_METADATA_TWO_CERTS[] = {
#embed "fixtures/idp_metadata_other_and_idp_certificates.xml" suffix(, '\0')
};

const char SIGNED_METADATA[] = {
#embed "fixtures/signed_idp_metadata_by_federation.xml" suffix(, '\0')
};

const char SIGNED_METADATA_WITHOUT_ID[] = {
#embed "fixtures/signed_idp_metadata_by_federation_without_id.xml" suffix(, '\0')
};

const char SIGNED_METADATA_OTHER_SIGNER[] = {
#embed "fixtures/signed_idp_metadata_by_other_signer.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_ENCRYPTED_PLAIN[] = {
#embed "fixtures/signed_response_encrypted_assertion_without_data.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_SIGNED_ASSERTION[] = {
#embed "fixtures/signed_response_with_signed_assertion.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_OTHER_SIGNER[] = {
#embed "fixtures/signed_response_by_other_signer.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_OTHER_SIGNER_CERT[] = {
#embed "fixtures/signed_response_by_other_signer_with_key_info_certificate.xml" suffix(, '\0')
};

const char SIGNED_RESPONSE_EC[] = {
#embed "fixtures/signed_response_ecdsa_sha256.xml" suffix(, '\0')
};

const char IDP_METADATA_EC[] = {
#embed "fixtures/idp_metadata_ec_signing_certificate.xml" suffix(, '\0')
};

const char IDP_METADATA_EIGHT_IDP_LAST[] = {
#embed "fixtures/idp_metadata_eight_certificates_idp_last.xml" suffix(, '\0')
};

const char IDP_METADATA_EIGHT_IGNORED[] = {
#embed "fixtures/idp_metadata_eight_used_and_one_ignored.xml" suffix(, '\0')
};

const char IDP_METADATA_NINE_IDP_IGNORED[] = {
#embed "fixtures/idp_metadata_nine_certificates_idp_ninth.xml" suffix(, '\0')
};

const char SIGNED_INCLUSIVE[] = {
#embed "fixtures/signed_response_inclusive_namespaces_transform.xml" suffix(, '\0')
};

const char SIGNED_EMPTY_URI[] = {
#embed "fixtures/signed_response_empty_reference_uri.xml" suffix(, '\0')
};

const char IDP_METADATA_PSS[] = {
#embed "fixtures/idp_metadata_pss_signing_certificate.xml" suffix(, '\0')
};

const char SIGNED_SHA1[] = {
#embed "fixtures/signed_response_rsa_sha1.xml" suffix(, '\0')
};

const char SIGNED_SHA512[] = {
#embed "fixtures/signed_response_rsa_sha512.xml" suffix(, '\0')
};

const char SIGNED_PSS_DEFAULT[] = {
#embed "fixtures/signed_response_rsa_pss_sha256.xml" suffix(, '\0')
};

const char SIGNED_PSS_EXPLICIT[] = {
#embed "fixtures/signed_response_rsa_pss_sha256_explicit_parameters.xml" suffix(, '\0')
};

const char SIGNED_PSS_MINIMAL[] = {
#embed "fixtures/signed_response_rsa_pss_sha256_minimal_parameters.xml" suffix(, '\0')
};

const char SIGNED_PSS_SALT[] = {
#embed "fixtures/signed_response_rsa_pss_wrong_salt_length.xml" suffix(, '\0')
};

const char SIGNED_PSS_TRAILER[] = {
#embed "fixtures/signed_response_rsa_pss_wrong_trailer_field.xml" suffix(, '\0')
};

const char SIGNED_PSS_MGF1_SHA1[] = {
#embed "fixtures/signed_response_rsa_pss_mgf1_sha1.xml" suffix(, '\0')
};

const char SIGNED_PSS_DIGEST_SHA512[] = {
#embed "fixtures/signed_response_rsa_pss_digest_sha512.xml" suffix(, '\0')
};

const char SIGNED_PSS_MGF1_SHA256[] = {
#embed "fixtures/signed_response_rsa_pss_explicit_mgf1_sha256.xml" suffix(, '\0')
};

const char SIGNED_PSS_OTHER_MGF[] = {
#embed "fixtures/signed_response_rsa_pss_other_mgf.xml" suffix(, '\0')
};

const char SIGNED_CANONICAL_EXCLUSIVE[] = {
#embed "fixtures/signed_response_canonical_exclusive.xml" suffix(, '\0')
};

const char SIGNED_CANONICAL_EXCLUSIVE_PREFIX[] = {
#embed "fixtures/signed_response_canonical_exclusive_prefix_list.xml" suffix(, '\0')
};

const char SIGNED_CANONICAL_COMMENTS[] = {
#embed "fixtures/signed_response_canonical_exclusive_with_comments.xml" suffix(, '\0')
};

const char SIGNED_CANONICAL_COMMENTS_PREFIX[] = {
#embed "fixtures/signed_response_canonical_exclusive_with_comments_prefix_list.xml" suffix(, '\0')
};

const char FEDERATION_CERTIFICATE[] = {
#embed "fixtures/federation_certificate.pem" suffix(, '\0')
};

const char OTHER_CERTIFICATE_PEM[] = {
#embed "fixtures/other_certificate.pem" suffix(, '\0')
};

const char CERTIFICATE[] = {
#embed "fixtures/fixture_idp_certificate.b64" suffix(, '\0')
};

const char OTHER_CERTIFICATE[] = {
#embed "fixtures/fixture_other_certificate.b64" suffix(, '\0')
};

const char LOCAL_DESCRIPTOR[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
};

const char LOCAL_KEY[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
};

const char IDP_METADATA[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
};

const char IDP_ENTITY_ID[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
};

const char SIGNATURE_RESPONSE_OTHER_PROTOCOL[] = {
#embed "fixtures/signature/response_other_protocol.xml" suffix(, '\0')
};

const char SIGNATURE_DOCTYPE_RESPONSE[] = {
#embed "fixtures/signature/doctype_response.xml" suffix(, '\0')
};

const char SIGNATURE_NOT_XML[] = {
#embed "fixtures/signature/not_xml.txt" suffix(, '\0')
};

const char SIGNATURE_ATTRIBUTE_VALUE[] = {
#embed "fixtures/signature/attribute_value.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_UNDECLARED_ELEMENT[] = {
#embed "fixtures/signature/fragment_undeclared_element.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_UNDECLARED_ATTRIBUTE[] = {
#embed "fixtures/signature/fragment_undeclared_attribute.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_EVIL_OBJECT[] = {
#embed "fixtures/signature/fragment_evil_object.xml" suffix(, '\0')
};

const char SIGNATURE_ISSUER_WITH_COMMENT[] = {
#embed "fixtures/signature/issuer_id_with_comment.txt" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_DUPLICATE_REFERENCE[] = {
#embed "fixtures/signature/fragment_duplicate_reference.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_DUPLICATE_NAMESPACE_ATTRIBUTE[] = {
#embed "fixtures/signature/fragment_duplicate_namespace_attribute.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_DEFAULT_NAMESPACE_LONG[] = {
#embed "fixtures/signature/fragment_default_namespace_long.xml" suffix(, '\0')
};

const char SIGNATURE_FRAGMENT_WRONG_NAMESPACE_SIGNATURE[] = {
#embed "fixtures/signature/fragment_wrong_namespace_signature.xml" suffix(, '\0')
};

static const char SIGNATURE_RESPONSE_DEFAULT_NAMESPACE_BYTES[] = {
#embed "fixtures/signature/signed_response_default_namespace.xml" suffix(, '\0')
};
const std::string SIGNATURE_RESPONSE_DEFAULT_NAMESPACE =
    compact_xml(SIGNATURE_RESPONSE_DEFAULT_NAMESPACE_BYTES);

static const char SIGNATURE_CANONICAL_EXCLUSIVE_DOUBLE_COMMENT_BYTES[] = {
#embed "fixtures/signature/signed_response_canonical_exclusive_double_comment.xml" suffix(, '\0')
};
const std::string SIGNATURE_CANONICAL_EXCLUSIVE_DOUBLE_COMMENT =
    compact_xml(SIGNATURE_CANONICAL_EXCLUSIVE_DOUBLE_COMMENT_BYTES);

static const char SIGNATURE_CANONICAL_EXCLUSIVE_PREFIX_DOUBLE_COMMENT_BYTES[] = {
#embed "fixtures/signature/canonical_exclusive_prefix_double_comment.xml" suffix(, '\0')
};
const std::string SIGNATURE_CANONICAL_EXCLUSIVE_PREFIX_DOUBLE_COMMENT =
    compact_xml(SIGNATURE_CANONICAL_EXCLUSIVE_PREFIX_DOUBLE_COMMENT_BYTES);

static const char SIGNATURE_CANONICAL_COMMENTS_DOUBLE_COMMENT_BYTES[] = {
#embed "fixtures/signature/signed_response_canonical_comments_double_comment.xml" suffix(, '\0')
};
const std::string SIGNATURE_CANONICAL_COMMENTS_DOUBLE_COMMENT =
    compact_xml(SIGNATURE_CANONICAL_COMMENTS_DOUBLE_COMMENT_BYTES);

static const char SIGNATURE_CANONICAL_COMMENTS_PREFIX_DOUBLE_COMMENT_BYTES[] = {
#embed "fixtures/signature/canonical_comments_prefix_double_comment.xml" suffix(, '\0')
};
const std::string SIGNATURE_CANONICAL_COMMENTS_PREFIX_DOUBLE_COMMENT =
    compact_xml(SIGNATURE_CANONICAL_COMMENTS_PREFIX_DOUBLE_COMMENT_BYTES);

static const char SIGNATURE_WRAPPING_EVIL_BEFORE_SIGNED_BYTES[] = {
#embed "fixtures/signature/wrapping_evil_before_signed.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_EVIL_BEFORE_SIGNED =
    compact_xml(SIGNATURE_WRAPPING_EVIL_BEFORE_SIGNED_BYTES);

static const char SIGNATURE_WRAPPING_EVIL_AFTER_SIGNED_BYTES[] = {
#embed "fixtures/signature/wrapping_evil_after_signed.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_EVIL_AFTER_SIGNED =
    compact_xml(SIGNATURE_WRAPPING_EVIL_AFTER_SIGNED_BYTES);

static const char SIGNATURE_WRAPPING_DUPLICATE_ID_BYTES[] = {
#embed "fixtures/signature/wrapping_duplicate_id.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_DUPLICATE_ID =
    compact_xml(SIGNATURE_WRAPPING_DUPLICATE_ID_BYTES);

static const char SIGNATURE_WRAPPING_ASSERTION_IN_EXTENSIONS_BYTES[] = {
#embed "fixtures/signature/wrapping_assertion_in_extensions.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_ASSERTION_IN_EXTENSIONS =
    compact_xml(SIGNATURE_WRAPPING_ASSERTION_IN_EXTENSIONS_BYTES);

static const char SIGNATURE_WRAPPING_ADVICE_WITH_EVIL_BYTES[] = {
#embed "fixtures/signature/wrapping_advice_with_evil.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_ADVICE_WITH_EVIL =
    compact_xml(SIGNATURE_WRAPPING_ADVICE_WITH_EVIL_BYTES);

static const char SIGNATURE_WRAPPING_ADVICE_CHANGED_BYTES[] = {
#embed "fixtures/signature/wrapping_advice_changed.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_ADVICE_CHANGED =
    compact_xml(SIGNATURE_WRAPPING_ADVICE_CHANGED_BYTES);

static const char SIGNATURE_WRAPPING_OBJECT_WITH_EVIL_BYTES[] = {
#embed "fixtures/signature/wrapping_object_with_evil.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_OBJECT_WITH_EVIL =
    compact_xml(SIGNATURE_WRAPPING_OBJECT_WITH_EVIL_BYTES);

static const char SIGNATURE_WRAPPING_NESTED_RESPONSE_NO_STATUS_BYTES[] = {
#embed "fixtures/signature/wrapping_nested_response_no_status.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_NESTED_RESPONSE_NO_STATUS =
    compact_xml(SIGNATURE_WRAPPING_NESTED_RESPONSE_NO_STATUS_BYTES);

static const char SIGNATURE_WRAPPING_COMMENT_IN_TEXT_BYTES[] = {
#embed "fixtures/signature/wrapping_comment_in_text.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_COMMENT_IN_TEXT =
    compact_xml(SIGNATURE_WRAPPING_COMMENT_IN_TEXT_BYTES);

static const char SIGNATURE_WRAPPING_MOVED_SIGNATURE_BYTES[] = {
#embed "fixtures/signature/wrapping_moved_signature.xml" suffix(, '\0')
};
const std::string SIGNATURE_WRAPPING_MOVED_SIGNATURE =
    compact_xml(SIGNATURE_WRAPPING_MOVED_SIGNATURE_BYTES);
