// The keys of a role and their certificates, and the scopes of an identity provider.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

template struct UnionPart<DescriptorCertificate, JsonCertificate>;
template struct UnionPart<DescriptorKey, JsonKey>;
template struct ListPart<Items<DescriptorKey, 1, 8>>;
template struct UnionPart<Scope, JsonScope>;

} // namespace json
