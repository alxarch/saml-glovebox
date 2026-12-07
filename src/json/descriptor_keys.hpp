// The parsers of the keys of a role and their certificates, the sizes of the keys and the
// algorithms of the entity, and the scopes of an identity provider.
// descriptor_keys.cpp has the parts (descriptor_parts.hpp).
#pragma once

#include <rfl.hpp>

#include "../descriptor_model_keys.hpp"
#include "descriptor_parts.hpp"
#include "reflect.hpp"

// ---- The word of the tag of each form of a union ----
//
// A TaggedUnion gets the word of a form from rfl::internal::make_tag. The forms of the model
// have their tag as a constant of an enum, and no type for the word, so this header gives
// the word of each form here. The model has no type of reflect-cpp.

namespace rfl::internal {

template <>
inline auto make_tag<"source", CertificateFile>(const CertificateFile & /*form*/) noexcept {
    return Literal<"file">();
}

template <>
inline auto make_tag<"source", CertificateInline>(const CertificateInline & /*form*/) noexcept {
    return Literal<"inline">();
}

template <> inline auto make_tag<"use", SigningKey>(const SigningKey & /*form*/) noexcept {
    return Literal<"signing">();
}

template <> inline auto make_tag<"use", EncryptionKey>(const EncryptionKey & /*form*/) noexcept {
    return Literal<"encryption">();
}

template <>
inline auto
make_tag<"use", SigningAndEncryptionKey>(const SigningAndEncryptionKey & /*form*/) noexcept {
    return Literal<"signing_and_encryption">();
}

template <> inline auto make_tag<"match", LiteralScope>(const LiteralScope & /*form*/) noexcept {
    return Literal<"literal">();
}

template <> inline auto make_tag<"match", RegexpScope>(const RegexpScope & /*form*/) noexcept {
    return Literal<"regexp">();
}

} // namespace rfl::internal

namespace json {

// The JSON type of each union of this group: its forms, and the name of its tag member.
using JsonCertificate = rfl::TaggedUnion<"source", CertificateFile, CertificateInline>;
using JsonKey = rfl::TaggedUnion<"use", SigningKey, EncryptionKey, SigningAndEncryptionKey>;
using JsonScope = rfl::TaggedUnion<"match", LiteralScope, RegexpScope>;

// The parts of this group, in descriptor_keys.cpp. These declarations stop each other file
// from making their code.
extern template struct UnionPart<DescriptorCertificate, JsonCertificate>;
extern template struct UnionPart<DescriptorKey, JsonKey>;
extern template struct ListPart<DescriptorKeys>;
extern template struct TextPart<CertificatePath, PathPattern, 1, 4096>;
extern template struct TextPart<DerBase64, DerBase64Pattern, 1, 16384>;
extern template struct ListPart<ContentEncryptionMethods>;
extern template struct ListPart<KeyTransportMethods>;
extern template struct NumberPart<KeyBits, 256, 16384>;
extern template struct ListPart<DigestMethods>;
extern template struct ListPart<SigningMethods>;
extern template struct StructPart<SigningMethodSupport>;
extern template struct StructPart<AlgorithmSupport>;
extern template struct UnionPart<Scope, JsonScope>;
extern template struct TextPart<ScopeText, TokenPattern, 1, 255>;
extern template struct TextPart<ScopeRegexp, TokenPattern, 1, 1024>;
extern template struct ListPart<Scopes>;

} // namespace json

namespace rfl::parsing {

// The parts: one full specialization for each struct and each union, for the reader, the
// writer and the processors of the descriptor.

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, CertificatePath,
              ::json::ReflectProcessors>
    : ::json::TextPart<CertificatePath, ::json::PathPattern, 1, 4096> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DerBase64, ::json::ReflectProcessors>
    : ::json::TextPart<DerBase64, ::json::DerBase64Pattern, 1, 16384> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, KeyBits, ::json::ReflectProcessors>
    : ::json::NumberPart<KeyBits, 256, 16384> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ScopeText, ::json::ReflectProcessors>
    : ::json::TextPart<ScopeText, ::json::TokenPattern, 1, 255> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ScopeRegexp, ::json::ReflectProcessors>
    : ::json::TextPart<ScopeRegexp, ::json::TokenPattern, 1, 1024> {};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorCertificate,
              ::json::ReflectProcessors>
    : ::json::UnionPart<DescriptorCertificate, ::json::JsonCertificate> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DescriptorKey,
              ::json::ReflectProcessors> : ::json::UnionPart<DescriptorKey, ::json::JsonKey> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SigningMethodSupport,
              ::json::ReflectProcessors> : ::json::StructPart<SigningMethodSupport> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AlgorithmSupport,
              ::json::ReflectProcessors> : ::json::StructPart<AlgorithmSupport> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, Scope, ::json::ReflectProcessors>
    : ::json::UnionPart<Scope, ::json::JsonScope> {};

} // namespace rfl::parsing
