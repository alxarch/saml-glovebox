// The information for a user interface, the discovery hints, eIDAS and the algorithms.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

template struct TextPart<LogoUrl, LogoUrlPattern, 1, 65536>;
template struct NumberPart<Pixels, 1, 100000>;
template struct TextPart<Keyword, KeywordPattern, 1, 256>;
template struct TextPart<IpHint, TokenPattern, 1, 64>;
template struct TextPart<DomainHint, TokenPattern, 1, 255>;
template struct TextPart<GeolocationHint, UriPattern, 1, 255>;
template struct ListPart<KeywordTexts>;
template struct ListPart<KeywordLists>;
template struct ListPart<Logos>;
template struct ListPart<IpHints>;
template struct ListPart<DomainHints>;
template struct ListPart<GeolocationHints>;

template struct StructPart<Logo>;
template struct StructPart<Keywords>;
template struct StructPart<UiInfo>;
template struct StructPart<DiscoHints>;
template struct StructPart<SpEidas>;
template struct StructPart<IdpEidas>;
template struct TextPart<NodeCountry, NodeCountryPattern, 1, 2>;
template struct StructPart<SigningMethodSupport>;
template struct StructPart<AlgorithmSupport>;

} // namespace json
