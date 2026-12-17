// The offline metadata command of SPECIFICATION.md, section 13.4:
// `saml-glovebox sp|idp sign-metadata`.
#pragma once

#include <cstdint>

#include "command.hpp"

// Does the work of `saml-glovebox sp|idp sign-metadata`. Writes the signed XML to stdout and
// returns the exit status: 1 for a failure of a file operation. Throws StartError for a
// refused input, and a std::exception for a defect or an unexpected failure. The caller
// starts the libraries first. It reads no settings and starts no request loop.
int32_t run_sign_metadata(const ModeSignMetadata &sign);
