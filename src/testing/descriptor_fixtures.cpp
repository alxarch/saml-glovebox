// The descriptor fixture bytes are embedded with #embed. A change to a file under
// fixtures/ rebuilds this object; the Makefile keeps ccache away from it.
#include "descriptor_fixtures.hpp"

const char VALID_SP_WEB_SSO_JSON[] = {
#embed "fixtures/descriptor_web_sso_sp.json" suffix(, '\0')
};

const char VALID_IDP_WEB_SSO_JSON[] = {
#embed "fixtures/descriptor_web_sso_idp.json" suffix(, '\0')
};

const char VALID_SP_SAML2INT_JSON[] = {
#embed "fixtures/descriptor_saml2int_sp.json" suffix(, '\0')
};

const char VALID_IDP_SAML2INT_JSON[] = {
#embed "fixtures/descriptor_saml2int_idp.json" suffix(, '\0')
};

const char VALID_SP_EIDAS_JSON[] = {
#embed "fixtures/descriptor_eidas_sp.json" suffix(, '\0')
};

const char VALID_IDP_EIDAS_JSON[] = {
#embed "fixtures/descriptor_eidas_idp.json" suffix(, '\0')
};

const char VALID_SP_SAML2INT_EIDAS_JSON[] = {
#embed "fixtures/descriptor_saml2int_eidas_sp.json" suffix(, '\0')
};

const char VALID_IDP_SAML2INT_EIDAS_JSON[] = {
#embed "fixtures/descriptor_saml2int_eidas_idp.json" suffix(, '\0')
};

const char ROUNDTRIP_SP_ALL_MEMBERS_JSON[] = {
#embed "fixtures/descriptor_roundtrip_sp_all_members.json" suffix(, '\0')
};

const char ROUNDTRIP_IDP_ALL_MEMBERS_JSON[] = {
#embed "fixtures/descriptor_roundtrip_idp_all_members.json" suffix(, '\0')
};
