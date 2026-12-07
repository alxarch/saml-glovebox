// The endpoints of a role, and the attribute consuming services of a service provider.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

template struct TextPart<Uri, UriPattern, 1, 2048>;
template struct NumberPart<EndpointIndex, 0, 65535>;
template struct ListPart<Items<RequestedAttribute, 1, 64>>;
template struct ListPart<Items<AttributeConsumingService, 1, 64>>;
template struct ListPart<Items<AssertionConsumerService, 1, 64>>;
template struct ListPart<Items<DiscoveryResponse, 1, 64>>;
template struct ListPart<Items<SingleSignOnService, 1, 16>>;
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
