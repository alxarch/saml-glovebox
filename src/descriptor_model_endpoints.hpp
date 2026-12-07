// The endpoints of a role and the attribute consuming services of a service provider. A
// part of descriptor_model.hpp: the rules of the model are there.
#pragma once

#include <cstdint>
#include <optional>

#include "descriptor_model_texts.hpp"
#include "items.hpp"
#include "words.hpp"


// ---- A fixed word that is not a tag: an enum with one value ----

// The binding of an assertion consumer service: always HTTP-POST.
enum class AssertionConsumerBinding {
    POST,
};

// ---- Endpoints ----

// The definition `index`: a number from 0 to 65535 (xs:unsignedShort).
struct EndpointIndex {
    int64_t number = 0;
    bool operator==(const EndpointIndex &other) const = default;
};

// md:RequestedAttribute. The XML always has isRequired.
struct RequestedAttribute {
    Text name;
    std::optional<Uri> name_format;
    std::optional<Text> friendly_name;
    bool is_required = false;
    std::optional<AttributeValues> values;
    bool operator==(const RequestedAttribute &other) const = default;
};

// The md:RequestedAttribute elements of a service: 1 to 64.
using RequestedAttributes = Items<RequestedAttribute, 1, 64>;

// md:AttributeConsumingService.
struct AttributeConsumingService {
    EndpointIndex index;
    LocalizedTexts names;
    std::optional<LocalizedTexts> descriptions;
    RequestedAttributes requested_attributes;
    bool operator==(const AttributeConsumingService &other) const = default;
};

// The md:AttributeConsumingService elements: 1 to 64.
using AttributeConsumingServiceList = Items<AttributeConsumingService, 1, 64>;

// The md:AttributeConsumingService elements, and the index of the default one.
struct AttributeConsumingServices {
    EndpointIndex default_index;
    AttributeConsumingServiceList services;
    bool operator==(const AttributeConsumingServices &other) const = default;
};

// md:AssertionConsumerService.
struct AssertionConsumerService {
    EndpointIndex index;
    AssertionConsumerBinding binding = AssertionConsumerBinding::POST;
    HttpUrl location;
    bool operator==(const AssertionConsumerService &other) const = default;
};

// The md:AssertionConsumerService elements: 1 to 64.
using AssertionConsumerServiceList = Items<AssertionConsumerService, 1, 64>;

// The md:AssertionConsumerService elements, and the index of the default one.
struct AssertionConsumerServices {
    EndpointIndex default_index;
    AssertionConsumerServiceList endpoints;
    bool operator==(const AssertionConsumerServices &other) const = default;
};

// md:SingleSignOnService.
struct SingleSignOnService {
    Binding binding = Binding::POST;
    HttpUrl location;
    bool operator==(const SingleSignOnService &other) const = default;
};

// The md:SingleSignOnService elements of an identity provider: 1 to 16.
using SingleSignOnServices = Items<SingleSignOnService, 1, 16>;

// md:SingleLogoutService.
struct SingleLogoutService {
    Binding binding = Binding::POST;
    HttpUrl location;
    std::optional<HttpUrl> response_location;
    bool operator==(const SingleLogoutService &other) const = default;
};

// The md:SingleLogoutService elements of a role: 1 to 16.
using SingleLogoutServices = Items<SingleLogoutService, 1, 16>;

// The md:NameIDFormat elements of a role: 1 to 16 URIs. Two equal items are refused
// (descriptor_checks.cpp).
using NameIdFormats = Items<Uri, 1, 16>;

// idpdisc:DiscoveryResponse. The binding is always the one of the discovery protocol.
struct DiscoveryResponse {
    EndpointIndex index;
    HttpUrl location;
    bool operator==(const DiscoveryResponse &other) const = default;
};

// The idpdisc:DiscoveryResponse elements: 1 to 64.
using DiscoveryResponseList = Items<DiscoveryResponse, 1, 64>;

// The idpdisc:DiscoveryResponse elements, and the index of the default one.
struct DiscoveryResponses {
    EndpointIndex default_index;
    DiscoveryResponseList endpoints;
    bool operator==(const DiscoveryResponses &other) const = default;
};
