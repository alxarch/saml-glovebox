// The parsers of the information for a user interface, the discovery hints and eIDAS.
// descriptor_ui.cpp has the parts (descriptor_parts.hpp).
#pragma once

#include <rfl.hpp>

#include "../descriptor_model_ui.hpp"
#include "descriptor_parts.hpp"
#include "descriptor_texts.hpp"
#include "reflect.hpp"

namespace json {

// The parts of this group, in descriptor_ui.cpp. These declarations stop each other file
// from making their code.
extern template struct TextPart<LogoUrl, LogoUrlPattern, 1, 65536>;
extern template struct NumberPart<Pixels, 1, 100000>;
extern template struct TextPart<Keyword, KeywordPattern, 1, 256>;
extern template struct TextPart<IpHint, TokenPattern, 1, 64>;
extern template struct TextPart<DomainHint, TokenPattern, 1, 255>;
extern template struct TextPart<GeolocationHint, UriPattern, 1, 255>;
extern template struct ListPart<KeywordTexts>;
extern template struct ListPart<KeywordLists>;
extern template struct ListPart<Logos>;
extern template struct ListPart<IpHints>;
extern template struct ListPart<DomainHints>;
extern template struct ListPart<GeolocationHints>;
extern template struct StructPart<Logo>;
extern template struct StructPart<Keywords>;
extern template struct StructPart<UiInfo>;
extern template struct StructPart<DiscoHints>;
extern template struct StructPart<SpEidas>;
extern template struct StructPart<IdpEidas>;
extern template struct TextPart<NodeCountry, NodeCountryPattern, 1, 2>;

} // namespace json

namespace rfl::parsing {

// The parts: one full specialization for each struct, for the reader, the writer and the
// processors of the descriptor.

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, LogoUrl, ::json::ReflectProcessors>
    : ::json::TextPart<LogoUrl, ::json::LogoUrlPattern, 1, 65536> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Pixels, ::json::ReflectProcessors>
    : ::json::NumberPart<Pixels, 1, 100000> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Keyword, ::json::ReflectProcessors>
    : ::json::TextPart<Keyword, ::json::KeywordPattern, 1, 256> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, IpHint, ::json::ReflectProcessors>
    : ::json::TextPart<IpHint, ::json::TokenPattern, 1, 64> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DomainHint, ::json::ReflectProcessors>
    : ::json::TextPart<DomainHint, ::json::TokenPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, GeolocationHint,
              ::json::ReflectProcessors>
    : ::json::TextPart<GeolocationHint, ::json::UriPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, NodeCountry, ::json::ReflectProcessors>
    : ::json::TextPart<NodeCountry, ::json::NodeCountryPattern, 1, 2> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Logo, ::json::ReflectProcessors>
    : ::json::StructPart<Logo> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Keywords, ::json::ReflectProcessors>
    : ::json::StructPart<Keywords> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, UiInfo, ::json::ReflectProcessors>
    : ::json::StructPart<UiInfo> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoHints, ::json::ReflectProcessors>
    : ::json::StructPart<DiscoHints> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SpEidas, ::json::ReflectProcessors>
    : ::json::StructPart<SpEidas> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, IdpEidas, ::json::ReflectProcessors>
    : ::json::StructPart<IdpEidas> {};

} // namespace rfl::parsing
