// The information for a user interface, the discovery hints, eIDAS and the algorithms.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

template struct StructPart<Logo>;
template struct StructPart<Keywords>;
template struct StructPart<UiInfo>;
template struct StructPart<DiscoHints>;
template struct StructPart<SpEidas>;
template struct StructPart<IdpEidas>;
template struct StructPart<SigningMethodSupport>;
template struct StructPart<AlgorithmSupport>;

} // namespace json
