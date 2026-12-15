// The checks of the C++ unit tests.
#pragma once

void check(bool condition, const char *expression, int line);
void run_signature_tests();
void run_content_tests();

#define CHECK(expression) check((expression), #expression, __LINE__)
