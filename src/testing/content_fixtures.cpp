// The content fixture bytes are embedded with #embed. A change to a file under fixtures/
// rebuilds this object; the Makefile keeps ccache away from it.
#include "content_fixtures.hpp"

const char CONTENT_AUTHN_REQUEST[] = {
#embed "fixtures/content/authn_request.xml" suffix(, '\0')
};

const char CONTENT_LOGOUT_REQUEST[] = {
#embed "fixtures/content/logout_request.xml" suffix(, '\0')
};

const char CONTENT_RESPONSE_ASSERTION[] = {
#embed "fixtures/content/response_assertion.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_AUTHN_SUBJECT_BASE_ID[] = {
#embed "fixtures/content/fragments/authn_subject_base_id.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_AUTHN_SUBJECT_EMPTY[] = {
#embed "fixtures/content/fragments/authn_subject_empty.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_AUTHN_SUBJECT_EXTRA_ATTRIBUTE[] = {
#embed "fixtures/content/fragments/authn_subject_extra_attribute.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_AUTHN_CONDITIONS[] = {
#embed "fixtures/content/fragments/authn_conditions.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_LOGOUT_BASE_ID[] = {
#embed "fixtures/content/fragments/logout_base_id.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_LOGOUT_ISSUER_AND_NAME_ID[] = {
#embed "fixtures/content/fragments/logout_issuer_and_name_id.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_SUBJECT_BASE_ID[] = {
#embed "fixtures/content/fragments/response_subject_base_id.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_SUBJECT_BASE_ID_WITH_NAME_ID[] = {
#embed "fixtures/content/fragments/response_subject_base_id_with_name_id.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_AUTHZ_DECISION_STATEMENT[] = {
#embed "fixtures/content/fragments/response_authz_decision_statement.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ASSERTION_CHILD[] = {
#embed "fixtures/content/fragments/response_unknown_assertion_child.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_SUBJECT_CHILD[] = {
#embed "fixtures/content/fragments/response_unknown_subject_child.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE[] = {
#embed "fixtures/content/fragments/response_unknown_attribute.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE_STATEMENT_CHILD[] = {
#embed "fixtures/content/fragments/response_unknown_attribute_statement_child.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_AUTHN_STATEMENT_CHILD[] = {
#embed "fixtures/content/fragments/response_unknown_authn_statement_child.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_AUTHN_CONTEXT_DECLARATION[] = {
#embed "fixtures/content/fragments/response_authn_context_declaration.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_AUTHN_CONTEXT_CLASS_AND_DECL_REF[] = {
#embed "fixtures/content/fragments/response_authn_context_class_and_decl_ref.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE_VALUE_ATTRIBUTE[] = {
#embed "fixtures/content/fragments/response_unknown_attribute_value_attribute.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_ADVICE_UNSUPPORTED_ASSERTION[] = {
#embed "fixtures/content/fragments/advice_unsupported_assertion.xml" suffix(, '\0')
};

const char CONTENT_FRAGMENT_ADVICE_ENCRYPTED_ELEMENT[] = {
#embed "fixtures/content/fragments/advice_encrypted_element.xml" suffix(, '\0')
};
