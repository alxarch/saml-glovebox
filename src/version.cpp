#include "version.hpp"

// The Makefile gives SAML_GLOVEBOX_VERSION to this file only, so a different version compiles
// this file and no other file.
const char *saml_glovebox_version() {
    return SAML_GLOVEBOX_VERSION;
}
