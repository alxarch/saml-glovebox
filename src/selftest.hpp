// A known-answer check of the actual Fil-C build: verify a fixed XML signature with a
// fixed certificate, and sign one message with the local key and verify it.
#pragma once

// Runs both checks. Throws StartError if one fails.
void run_self_test();

// Runs the fixed signature check and signs and verifies a fixed document with the
// publisher key and certificate. Throws StartError if one fails.
void run_publisher_self_test();
