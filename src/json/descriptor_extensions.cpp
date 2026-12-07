// The extension elements, four levels of them, and the conversions of their mirror structs.
//
// The parts of this group of the model (descriptor_extensions.hpp).
#include "descriptor_extensions.hpp"

namespace json {

template struct TextPart<ExtensionNamespace, UriPattern, 1, 2048>;
template struct TextPart<ExtensionLocalName, ExtensionNamePattern, 1, 256>;
template struct TextPart<ExtensionValue, ExtensionValuePattern, 0, 4096>;
template struct TextPart<ExtensionTextValue, ExtensionValuePattern, 1, 4096>;
template struct ListPart<ExtensionList1>;
template struct ListPart<ExtensionList2>;
template struct ListPart<ExtensionList3>;
template struct ListPart<ExtensionList4>;

static_assert(rfl::num_fields<ExtensionEmpty> == rfl::num_fields<ExtensionEmptyJson>);

ExtensionEmpty to_model(const ExtensionEmptyJson &value) {
    return ExtensionEmpty{.namespace_uri = value.namespace_uri.get(),
                          .name = value.name,
                          .attributes = value.attributes};
}

ExtensionEmptyJson to_json_form(const ExtensionEmpty &value) {
    return ExtensionEmptyJson{
        .namespace_uri = value.namespace_uri, .name = value.name, .attributes = value.attributes};
}

static_assert(rfl::num_fields<ExtensionText> == rfl::num_fields<ExtensionTextJson>);

ExtensionText to_model(const ExtensionTextJson &value) {
    return ExtensionText{.namespace_uri = value.namespace_uri.get(),
                         .name = value.name,
                         .attributes = value.attributes,
                         .text = value.text};
}

ExtensionTextJson to_json_form(const ExtensionText &value) {
    return ExtensionTextJson{.namespace_uri = value.namespace_uri,
                             .name = value.name,
                             .attributes = value.attributes,
                             .text = value.text};
}

static_assert(rfl::num_fields<ExtensionLeafEmpty> == rfl::num_fields<ExtensionLeafEmptyJson>);

ExtensionLeafEmpty to_model(const ExtensionLeafEmptyJson &value) {
    return ExtensionLeafEmpty{.namespace_uri = value.namespace_uri.get(),
                              .name = value.name,
                              .attributes = value.attributes};
}

ExtensionLeafEmptyJson to_json_form(const ExtensionLeafEmpty &value) {
    return ExtensionLeafEmptyJson{
        .namespace_uri = value.namespace_uri, .name = value.name, .attributes = value.attributes};
}

static_assert(rfl::num_fields<ExtensionLeafText> == rfl::num_fields<ExtensionLeafTextJson>);

ExtensionLeafText to_model(const ExtensionLeafTextJson &value) {
    return ExtensionLeafText{.namespace_uri = value.namespace_uri.get(),
                             .name = value.name,
                             .attributes = value.attributes,
                             .text = value.text};
}

ExtensionLeafTextJson to_json_form(const ExtensionLeafText &value) {
    return ExtensionLeafTextJson{.namespace_uri = value.namespace_uri,
                                 .name = value.name,
                                 .attributes = value.attributes,
                                 .text = value.text};
}

static_assert(rfl::num_fields<ExtensionElements1> == rfl::num_fields<ExtensionElements1Json>);

ExtensionElements1 to_model(const ExtensionElements1Json &value) {
    return ExtensionElements1{.namespace_uri = value.namespace_uri.get(),
                              .name = value.name,
                              .attributes = value.attributes,
                              .elements = value.elements};
}

ExtensionElements1Json to_json_form(const ExtensionElements1 &value) {
    return ExtensionElements1Json{.namespace_uri = value.namespace_uri,
                                  .name = value.name,
                                  .attributes = value.attributes,
                                  .elements = value.elements};
}

static_assert(rfl::num_fields<ExtensionElements2> == rfl::num_fields<ExtensionElements2Json>);

ExtensionElements2 to_model(const ExtensionElements2Json &value) {
    return ExtensionElements2{.namespace_uri = value.namespace_uri.get(),
                              .name = value.name,
                              .attributes = value.attributes,
                              .elements = value.elements};
}

ExtensionElements2Json to_json_form(const ExtensionElements2 &value) {
    return ExtensionElements2Json{.namespace_uri = value.namespace_uri,
                                  .name = value.name,
                                  .attributes = value.attributes,
                                  .elements = value.elements};
}

static_assert(rfl::num_fields<ExtensionElements3> == rfl::num_fields<ExtensionElements3Json>);

ExtensionElements3 to_model(const ExtensionElements3Json &value) {
    return ExtensionElements3{.namespace_uri = value.namespace_uri.get(),
                              .name = value.name,
                              .attributes = value.attributes,
                              .elements = value.elements};
}

ExtensionElements3Json to_json_form(const ExtensionElements3 &value) {
    return ExtensionElements3Json{.namespace_uri = value.namespace_uri,
                                  .name = value.name,
                                  .attributes = value.attributes,
                                  .elements = value.elements};
}

template struct MirrorPart<ExtensionElement1, JsonExtension1>;
template struct MirrorPart<ExtensionElement2, JsonExtension2>;
template struct MirrorPart<ExtensionElement3, JsonExtension3>;
template struct MirrorPart<ExtensionElement4, JsonExtension4>;

} // namespace json
