// A known-answer check of the actual Fil-C build: verify a fixed XML signature with a
// fixed certificate, and sign one message with the local key and verify it.
#pragma once

// Runs both checks. Throws StartError if one fails.
void run_self_test();
