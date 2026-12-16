// The SAML content fixture bytes are embedded with #embed. A change to a file under
// fixtures/ rebuilds this object; the Makefile keeps ccache away from it.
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
