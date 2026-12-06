// Two functions of the Fil-C runtime (stdfil.h), for `saml-glovebox publish`. The collector of
// Fil-C frees memory some time after it is free; after the DOM of a large feed is freed,
// the process asks for a collection, so that the next feed does not add to the peak.
// SPECIFICATION.md, section 13.5.5.
#pragma once

extern "C" {
// Starts a collection and waits for its end.
void zgc_request_and_wait(void);
// Gives the free pages back to the system.
void zscavenge_synchronously(void);
}
