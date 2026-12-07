// The keys of a role and their certificates, the sizes of the keys and the lists of the
// algorithms of the entity, and the scopes of an identity provider.
//
// The parts of this group of the model (descriptor_keys.hpp).
#include "descriptor_keys.hpp"

namespace json {

template struct UnionPart<DescriptorCertificate, JsonCertificate>;
template struct UnionPart<DescriptorKey, JsonKey>;
template struct ListPart<DescriptorKeys>;
template struct TextPart<CertificatePath, PathPattern, 1, 4096>;
template struct TextPart<DerBase64, DerBase64Pattern, 1, 16384>;
template struct ListPart<ContentEncryptionMethods>;
template struct ListPart<KeyTransportMethods>;
template struct NumberPart<KeyBits, 256, 16384>;
template struct ListPart<DigestMethods>;
template struct ListPart<SigningMethods>;
template struct StructPart<SigningMethodSupport>;
template struct StructPart<AlgorithmSupport>;
template struct UnionPart<Scope, JsonScope>;
template struct TextPart<ScopeText, TokenPattern, 1, 255>;
template struct TextPart<ScopeRegexp, TokenPattern, 1, 1024>;
template struct ListPart<Scopes>;

} // namespace json
