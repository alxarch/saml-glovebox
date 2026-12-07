// The endpoints of a role, and the attribute consuming services of a service provider.
//
// The parts of this group of the model (descriptor_endpoints.hpp), and the word of the
// binding of an assertion consumer service.
#include "descriptor_endpoints.hpp"

namespace json {

std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding) {
    switch (binding) {
    case AssertionConsumerBinding::POST:
        return "post";
    }
}

template struct NumberPart<EndpointIndex, 0, 65535>;
template struct ListPart<RequestedAttributes>;
template struct ListPart<AttributeConsumingServiceList>;
template struct ListPart<AssertionConsumerServiceList>;
template struct ListPart<DiscoveryResponseList>;
template struct ListPart<SingleSignOnServices>;
template struct ListPart<SingleLogoutServices>;
template struct ListPart<NameIdFormats>;

template struct StructPart<RequestedAttribute>;
template struct StructPart<AttributeConsumingService>;
template struct StructPart<AttributeConsumingServices>;
template struct StructPart<AssertionConsumerService>;
template struct StructPart<AssertionConsumerServices>;
template struct StructPart<SingleSignOnService>;
template struct StructPart<SingleLogoutService>;
template struct StructPart<DiscoveryResponse>;
template struct StructPart<DiscoveryResponses>;

} // namespace json
