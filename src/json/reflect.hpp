// The reader, the writer and the processors of reflect-cpp that each file of src/json uses,
// and the templates that do not name a type of this project. This header includes no
// header of the project: a change of a struct does not change it.
//
// All JSON of the process goes through reflect-cpp. yyjson 0.13.0, the library of the
// executable, is the reader and the writer under it. No file of the project calls yyjson.
#pragma once

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <rfl.hpp>
#include <rfl/json.hpp>

namespace json {

// The reader and the writer of JSON.
using ReflectReader = rfl::json::Reader;
using ReflectWriter = rfl::json::Writer;
using ReflectInput = rfl::json::Reader::InputVarType;

// The processors of each read and each write of the process: an object has no member that
// its struct does not have, and the first problem stops the read. A member that is not
// there and a value of another type are problems in every case. Each read and each write
// uses this type, so the code of a struct is made one time.
using ReflectProcessors = rfl::Processors<rfl::NoExtraFields, rfl::FailFast>;

// The parser of a type for the reader, the writer and the processors of the process.
template <class T>
using ReflectParser = rfl::parsing::Parser<ReflectReader, ReflectWriter, T, ReflectProcessors>;

// The two parents that a value is written into: the object of a parent and the array that
// holds it.
using JsonObject = rfl::parsing::Parent<ReflectWriter>::Object;
using JsonArray = rfl::parsing::Parent<ReflectWriter>::Array;

// The JSON text of `value` with the processors of the process, or nothing if yyjson cannot
// write it: a text that is not UTF-8. `flags` are the flags of yyjson_mut_write.
template <class T>
std::optional<std::string> write_json(const T &value, yyjson_write_flag flags = 0) {
    try {
        return rfl::json::write<rfl::NoExtraFields, rfl::FailFast>(value, flags);
    } catch (const std::runtime_error &) {
        return std::nullopt;
    }
}

// The value of type T of the JSON text `text`, or the error of reflect-cpp. A text that is
// not strict JSON gives an error that starts with "Could not parse document".
template <class T> rfl::Result<T> read_json(std::string_view text) {
    return rfl::json::read<T, rfl::NoExtraFields, rfl::FailFast>(text);
}

// ---- The values of an object and of an array ----
//
// For the checks that a struct cannot state. The reader of reflect-cpp gives the members of
// an object and the items of an array to a handler, one at a time.

// The handler that keeps the members of an object, in the order of the text. A name that
// is there two times is two items.
struct ObjectMembers {
    explicit ObjectMembers(std::vector<std::pair<std::string, ReflectInput>> *list)
        : members(list) {
    }
    void read(std::string_view name, const ReflectInput &value) const {
        members->push_back(std::make_pair(std::string(name), value));
    }

  private:
    std::vector<std::pair<std::string, ReflectInput>> *members;
};

// The handler that keeps the items of an array, in order.
struct ArrayItems {
    explicit ArrayItems(std::vector<ReflectInput> *list) : items(list) {
    }
    std::optional<rfl::Error> read(const ReflectInput &value) const {
        items->push_back(value);
        return std::nullopt;
    }

  private:
    std::vector<ReflectInput> *items;
};

// The members of `value` if it is a JSON object, or nothing.
inline std::optional<std::vector<std::pair<std::string, ReflectInput>>>
members_of(const ReflectReader &reader, const ReflectInput &value) {
    rfl::Result<ReflectReader::InputObjectType> object = reader.to_object(value);
    if (!object) {
        return std::nullopt;
    }
    std::vector<std::pair<std::string, ReflectInput>> members;
    reader.read_object(ObjectMembers(&members), object.value());
    return members;
}

// The items of `value` if it is a JSON array, or nothing.
inline std::optional<std::vector<ReflectInput>> items_of(const ReflectReader &reader,
                                                         const ReflectInput &value) {
    rfl::Result<ReflectReader::InputArrayType> array = reader.to_array(value);
    if (!array) {
        return std::nullopt;
    }
    std::vector<ReflectInput> items;
    reader.read_array(ArrayItems(&items), array.value());
    return items;
}

// ---- Parts: read and write functions that are not inline ----

// A struct that is a member of a different struct, or an item of a list. The read gets the
// named tuple of its fields and makes the struct of it; the write writes the view of its
// fields. reflect-cpp makes the read of a struct `always_inline`, so with no part the read
// of a root object is one function with the code of each struct in it. The .cpp file of
// the group of a struct has its explicit instance (`template struct StructPart<T>;`), and
// the header of the group declares it `extern template`.
template <class T> struct StructPart {
    static rfl::Result<T> read(const ReflectReader &reader, const ReflectInput &var);
    static void write(const ReflectWriter &writer, const T &value, const JsonObject &parent);
    static void write(const ReflectWriter &writer, const T &value, const JsonArray &parent);
};

template <class T>
rfl::Result<T> StructPart<T>::read(const ReflectReader &reader, const ReflectInput &var) {
    using Fields = rfl::named_tuple_t<T>;
    return ReflectParser<Fields>::read(reader, var).transform([](Fields &&fields) {
        return rfl::from_named_tuple<T>(std::move(fields));
    });
}

template <class T>
void StructPart<T>::write(const ReflectWriter &writer, const T &value, const JsonObject &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

template <class T>
void StructPart<T>::write(const ReflectWriter &writer, const T &value, const JsonArray &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

// A struct that is only read, as StructPart. Its explicit instance has read only.
template <class T> struct ReadPart {
    static rfl::Result<T> read(const ReflectReader &reader, const ReflectInput &var);
};

template <class T>
rfl::Result<T> ReadPart<T>::read(const ReflectReader &reader, const ReflectInput &var) {
    using Fields = rfl::named_tuple_t<T>;
    return ReflectParser<Fields>::read(reader, var).transform([](Fields &&fields) {
        return rfl::from_named_tuple<T>(std::move(fields));
    });
}

// A struct that is only written, as StructPart. Its explicit instance has write only.
template <class T> struct WritePart {
    static void write(const ReflectWriter &writer, const T &value, const JsonObject &parent);
    static void write(const ReflectWriter &writer, const T &value, const JsonArray &parent);
};

template <class T>
void WritePart<T>::write(const ReflectWriter &writer, const T &value, const JsonObject &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

template <class T>
void WritePart<T>::write(const ReflectWriter &writer, const T &value, const JsonArray &parent) {
    using View = decltype(rfl::to_view(value));
    ReflectParser<View>::write(writer, rfl::to_view(value), parent);
}

} // namespace json

namespace rfl::parsing {

// A member of the type std::optional. A member that is not there is no value, as in
// reflect-cpp. A null is a value of the type of the member, and the parser of that type
// refuses it: no JSON of the process has null for "no value".
template <class T>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, std::optional<T>,
              ::json::ReflectProcessors> {
    using InputVarType = ::json::ReflectReader::InputVarType;

    static Result<std::optional<T>> read(const ::json::ReflectReader &reader,
                                         const InputVarType &var) {
        return ::json::ReflectParser<T>::read(reader, var).transform([](T &&value) {
            return std::optional<T>(std::move(value));
        });
    }

    template <class P>
    static void write(const ::json::ReflectWriter &writer, const std::optional<T> &value,
                      const P &parent) {
        if (value.has_value()) {
            ::json::ReflectParser<T>::write(writer, value.value(), parent);
        } else {
            Parent<::json::ReflectWriter>::add_null(writer, parent);
        }
    }
};

} // namespace rfl::parsing
