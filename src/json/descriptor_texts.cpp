// The texts with a language, the organization, the contacts, the registration and the
// attributes of the entity; and the strings of the two enums that are not words.
//
// The parts of this group of the model (descriptor_reflect.hpp).
#include "descriptor_reflect.hpp"

namespace json {

std::string_view xsi_namespace_text(XsiNamespace namespace_uri) {
    switch (namespace_uri) {
    case XsiNamespace::XML_SCHEMA:
        return "http://www.w3.org/2001/XMLSchema";
    }
}

std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding) {
    switch (binding) {
    case AssertionConsumerBinding::POST:
        return "post";
    }
}

template struct StructPart<LocalizedText>;
template struct StructPart<LocalizedUrl>;
template struct StructPart<Organization>;
template struct StructPart<Contact>;
template struct StructPart<Registration>;
template struct UnionPart<DescriptorAttributeValue, JsonAttributeValue>;
template struct StructPart<DescriptorAttribute>;
template struct StructPart<AttributeDeclaration>;

} // namespace json
