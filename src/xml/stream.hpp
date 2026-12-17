// The reading of a large metadata feed from a file, for `feed.verify`. SPECIFICATION.md,
// section 13.5.5.
//
// A feed is read two times, and no pass keeps the file in memory: libxml2 gets the bytes in
// parts from a read function. That function counts the bytes, `<` and `=`, refuses a NUL
// byte and a document type declaration, and makes the SHA-256 of the bytes, before the
// parser gets them. Past a limit it stops the parser. The parser cannot make more nodes than
// the `<` and `=` that it has read, so the limits are the limits of the memory.
#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "../handles.hpp"
#include "../words.hpp"
#include "doc.hpp"

namespace xml {

// The limits of one file of a feed.
struct StreamLimits {
    int64_t max_bytes = 0;
    int64_t max_tags = 0;
    int64_t max_equals = 0;
};

// The state of one read of a file: the counts, the last bytes and the SHA-256. The read
// function of libxml2 gets a pointer to it, so it has a fixed place in memory (a
// std::unique_ptr).
struct StreamRead {
    FileDescriptor file;
    StreamLimits limits;
    int64_t bytes = 0;
    int64_t tags = 0;
    int64_t equals = 0;
    // The last bytes of the part before, to find "<!DOCTYPE" across two parts.
    std::string tail;
    DigestContext digest;
    // Set by the read function when it stops the parser: the detail and the text of the
    // Refusal.
    std::optional<ErrorDetail> failure_detail;
    std::string failure_message;
};

// A feed as one parsed document: pass 1.
struct FeedDocument {
    Doc document;
    // The SHA-256 of all the bytes of the file, 64 hexadecimal digits.
    std::string sha256;
};

// Parses the file at `path` to a document, with the read function and the parser options of
// a feed: those of section 6.3, a dictionary, and XML_PARSE_COMPACT. The dictionary is the
// parser's own and is freed with the document. Then examines the tree: at most
// MAX_ELEMENT_DEPTH levels, MAX_ELEMENT_ATTRIBUTES attributes on an element, attribute values
// that are one text, and namespace declarations in the limits of section 11. Throws a
// Refusal ("limit" or "malformed") if a rule is broken, and an internal error if the file
// cannot be read.
FeedDocument parse_feed(const std::filesystem::path &path, const StreamLimits &limits);

// The values of an mdrpi:PublicationInfo element.
struct PublicationValues {
    std::string publisher;
    std::optional<std::string> creation_instant;
    std::optional<std::string> publication_id;
};

// The values of an mdrpi:PublicationInfo element. Nothing for xml::MISSING.
std::optional<PublicationValues> publication_values(xmlNode *element);

// One md:EntitiesDescriptor around the present position of a reader, with the data that its
// descriptors inherit.
struct GroupFrame {
    int32_t depth = 0;
    std::optional<std::string> valid_until;
    // A copy of its md:Extensions, or nothing.
    std::optional<Doc> extensions;
};

// One md:EntityDescriptor of a feed, as a document of its own.
struct FeedEntity {
    // The descriptor with the changes 1 and 2 of section 13.5.7: the namespaces that it uses
    // are declared on it, and the mdrpi:RegistrationInfo and mdrpi:PublicationPath that it
    // inherits are in its md:Extensions.
    Doc document;
    // The entityID attribute, or "".
    std::string entity_id;
    // The validUntil of each md:EntitiesDescriptor around it, the outer first.
    std::vector<std::string> group_valid_until;
    // True if change 1 could not keep a namespace prefix: the descriptor must be skipped.
    bool prefix_changed = false;
};

// The reader of pass 2. Use it with open_feed_reader, next_entity and finish_feed_reader.
struct FeedReader {
    std::unique_ptr<StreamRead> read;
    TextReader reader;
    std::vector<GroupFrame> groups;
    // True if the reader is already on the node after the last descriptor: next_entity
    // does not move it first.
    bool positioned = false;
    // The result of the last move of the reader: 1 on a node, 0 at the end.
    int32_t status = 1;
    // The mdrpi:PublicationInfo of the root, when the reader has seen it.
    std::optional<PublicationValues> root_publication;
};

// A reader of the file at `path`, with the read function and the limits of a feed.
FeedReader open_feed_reader(const std::filesystem::path &path, const StreamLimits &limits);

// The next md:EntityDescriptor of the feed, or nothing at the end. Throws a Refusal if the
// file breaks a limit or is not XML.
std::optional<FeedEntity> next_entity(FeedReader &reader);

// Reads the bytes after the end of the document with the same counts, and returns the
// SHA-256 of all the bytes of the file. Throws a Refusal if a limit is broken.
std::string finish_feed_reader(FeedReader &reader);

// The value of the attribute `name` (with no namespace) of the root element of the file at
// `path`. The reader of libxml2 reads the file only to the root element. Nothing if the file
// cannot be read, is not XML, or the root has no such attribute.
std::optional<std::string> read_root_attribute(const std::filesystem::path &path, const char *name);

} // namespace xml
