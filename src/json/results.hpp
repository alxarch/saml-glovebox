// The JSON values of the shapes of SAML data that the results of more than one method
// have, for the files src/json/encode*.cpp only (encode_shapes.cpp has the code). Each
// function makes a value of `doc` from a struct of types.hpp, with the names and the order
// of the members of openrpc.json.
//
// A member that the JSON does not always have is not written when it has no value. Each
// function tells the other rules of its members: a list with no item that is not written,
// a flag that is only written when it is true, a word for an enum.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../publication.hpp"
#include "../types.hpp"
#include "yy.hpp"

namespace json {

// Adds the member `name` with a whole number that is not negative at the end of `object`.
void put_unsigned(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, uint64_t number);

// The shape `Element`. `attributes` and `children` are only written if they have an item.
yyjson_mut_val *element_value(yyjson_mut_doc *doc, const CallerElement &element);

// A JSON array with the shape `Element` for each element.
yyjson_mut_val *elements_value(yyjson_mut_doc *doc, const std::vector<CallerElement> &elements);

// Adds the member `name` with the elements at the end of `object`, or nothing for no
// value. A list with no item is written.
void put_optional_elements(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                           const std::optional<std::vector<CallerElement>> &elements);

// The shape `NameId`.
yyjson_mut_val *name_id_value(yyjson_mut_doc *doc, const NameId &name_id);

// The shape `Status`. `sub_codes` is only written if it has an item.
yyjson_mut_val *status_value(yyjson_mut_doc *doc, const Status &status);

// The metadata file that a method used. `valid_until` is only written if it is not "".
yyjson_mut_val *metadata_use_value(yyjson_mut_doc *doc, const MetadataInfo &metadata);

// The shape `Endpoint`.
yyjson_mut_val *endpoint_value(yyjson_mut_doc *doc, const Endpoint &endpoint);

// A JSON array with the shape `Assertion` for each assertion.
yyjson_mut_val *assertions_value(yyjson_mut_doc *doc, const std::vector<Assertion> &assertions);

// Adds the members that each verified message has at its end: `signatures`, `removed` and
// `metadata`.
void put_verification(yyjson_mut_doc *doc, yyjson_mut_val *object,
                      const Verification &verification);

// Adds the fields of the replay contract at the end of `object`. The contract is flat in
// `process.describe.replay`, and an object in `response.verify.replay_contract`.
void put_replay_contract(yyjson_mut_doc *doc, yyjson_mut_val *object,
                         const ReplayContract &contract);

// Adds the publication information of a feed or a descriptor to a CAS file. Unlike the other
// shapes, a member with no value is null, and so is an absent publication.
void put_publication_or_null(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                             const std::optional<PublicationInfoParams> &publication);

} // namespace json
