// The keys of a role and their certificates, and the scopes of an identity provider.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

template struct UnionPart<DescriptorCertificate, JsonCertificate>;
template struct UnionPart<DescriptorKey, JsonKey>;
template struct ListPart<DescriptorKeys>;
template struct UnionPart<Scope, JsonScope>;
template struct TextPart<ScopeText, TokenPattern, 1, 255>;
template struct TextPart<ScopeRegexp, TokenPattern, 1, 1024>;
template struct ListPart<Items<Scope, 1, 64>>;

} // namespace json
