// The parsers of the endpoints of a role and of the attribute consuming services of a
// service provider. descriptor_endpoints.cpp has the parts (descriptor_parts.hpp).
#pragma once

#include <string_view>

#include <rfl.hpp>

#include "../descriptor_model_endpoints.hpp"
#include "descriptor_parts.hpp"
#include "descriptor_texts.hpp"
#include "reflect.hpp"

namespace json {

// The word of the binding of an assertion consumer service: "post".
std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding);

// The parts of this group, in descriptor_endpoints.cpp. These declarations stop each other
// file from making their code.
extern template struct NumberPart<EndpointIndex, 0, 65535>;
extern template struct ListPart<RequestedAttributes>;
extern template struct ListPart<AttributeConsumingServiceList>;
extern template struct ListPart<AssertionConsumerServiceList>;
extern template struct ListPart<DiscoveryResponseList>;
extern template struct ListPart<SingleSignOnServices>;
extern template struct ListPart<SingleLogoutServices>;
extern template struct ListPart<NameIdFormats>;
extern template struct StructPart<RequestedAttribute>;
extern template struct StructPart<AttributeConsumingService>;
extern template struct StructPart<AttributeConsumingServices>;
extern template struct StructPart<AssertionConsumerService>;
extern template struct StructPart<AssertionConsumerServices>;
extern template struct StructPart<SingleSignOnService>;
extern template struct StructPart<SingleLogoutService>;
extern template struct StructPart<DiscoveryResponse>;
extern template struct StructPart<DiscoveryResponses>;

} // namespace json

namespace rfl::parsing {

// The binding of an assertion consumer service: one word, so the read has no list to
// compare with.
template <class R, class W, class ProcessorsType>
struct Parser<R, W, AssertionConsumerBinding, ProcessorsType> {
    using InputVarType = typename R::InputVarType;

    static Result<AssertionConsumerBinding> read(const R &reader, const InputVarType &var) {
        using Node = Result<AssertionConsumerBinding>;
        return Parser<R, W, std::string, ProcessorsType>::read(reader, var)
            .and_then([](const std::string &text) -> Node {
                if (text !=
                    ::json::assertion_consumer_binding_text(AssertionConsumerBinding::POST)) {
                    return error("the binding is not post");
                }
                return AssertionConsumerBinding::POST;
            });
    }

    template <class P>
    static void write(const W &writer, const AssertionConsumerBinding &value, const P &parent) {
        Parser<R, W, std::string, ProcessorsType>::write(
            writer, std::string(::json::assertion_consumer_binding_text(value)), parent);
    }
};

// The parts: one full specialization for each struct, for the reader, the writer and the
// processors of the descriptor.

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, EndpointIndex,
              ::json::ReflectProcessors> : ::json::NumberPart<EndpointIndex, 0, 65535> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, RequestedAttribute,
              ::json::ReflectProcessors> : ::json::StructPart<RequestedAttribute> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeConsumingService,
              ::json::ReflectProcessors> : ::json::StructPart<AttributeConsumingService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeConsumingServices,
              ::json::ReflectProcessors> : ::json::StructPart<AttributeConsumingServices> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AssertionConsumerService,
              ::json::ReflectProcessors> : ::json::StructPart<AssertionConsumerService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, AssertionConsumerServices,
              ::json::ReflectProcessors> : ::json::StructPart<AssertionConsumerServices> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SingleSignOnService,
              ::json::ReflectProcessors> : ::json::StructPart<SingleSignOnService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, SingleLogoutService,
              ::json::ReflectProcessors> : ::json::StructPart<SingleLogoutService> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoveryResponse,
              ::json::ReflectProcessors> : ::json::StructPart<DiscoveryResponse> {};
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, DiscoveryResponses,
              ::json::ReflectProcessors> : ::json::StructPart<DiscoveryResponses> {};

} // namespace rfl::parsing
