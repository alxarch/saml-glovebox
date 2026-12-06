// The real executable has no test methods.
#include "test_methods.hpp"

yyjson_mut_val *call_test_method(const std::string &name, yyjson_val *params,
                                 yyjson_mut_doc *response) {
    (void)name;
    (void)params;
    (void)response;
    return nullptr;
}
