#include "stream.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlerror.h>
#include <libxml/xmlreader.h>
#include <openssl/evp.h>
#include <unistd.h>
#include <xmlsec/parser.h>

#include "../limits.hpp"
#include "../refusal.hpp"
#include "changes.hpp"
#include "names.hpp"
#include "xml.hpp"

namespace xml {

static const std::string DOCTYPE = "<!DOCTYPE";

// The parser options of a feed: those of a message (section 6.3), with a dictionary and
// short text in the node. The dictionary keeps each name one time: it removes about 40
// percent of the allocations of a large feed (SPECIFICATION.md, section 13.5.5).
static int32_t feed_options() {
    int32_t options = xmlSecParserGetDefaultOptions();
    options = options & ~XML_PARSE_NODICT;
    options = options | XML_PARSE_COMPACT;
    return options;
}

// Records why the read stops the parser. The first cause stays.
static void fail(StreamRead &read, ErrorDetail detail, const std::string &message) {
    if (!read.failure_detail.has_value()) {
        read.failure_detail = detail;
        read.failure_message = message;
    }
}

// Throws the Refusal of the cause that fail recorded.
static void throw_failure(const StreamRead &read) {
    if (!read.failure_detail.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::PARSER,
            .message = "the parser stopped without a cause",
        };
    }
    const ErrorDetail detail = read.failure_detail.value();
    if (detail == ErrorDetail::DOCTYPE || detail == ErrorDetail::ENCODING) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = detail,
            .message = read.failure_message,
        };
    }
    if (detail == ErrorDetail::READ) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = detail,
            .message = read.failure_message,
        };
    }
    throw Refusal{
        .reason = ErrorReason::LIMIT,
        .detail = detail,
        .message = read.failure_message,
    };
}

// Counts one part of the file and adds it to the SHA-256. Returns false, and records the
// cause, if the part breaks a rule.
static bool examine_part(StreamRead &read, std::string_view part) {
    read.bytes = read.bytes + static_cast<int64_t>(part.size());
    if (read.bytes > read.limits.max_bytes) {
        fail(read, ErrorDetail::DOCUMENT_TOO_LARGE, "the feed is larger than the limit");
        return false;
    }
    for (char character : part) {
        if (character == '<') {
            read.tags = read.tags + 1;
        } else if (character == '=') {
            read.equals = read.equals + 1;
        } else if (character == '\0') {
            fail(read, ErrorDetail::ENCODING, "the feed has a NUL byte");
            return false;
        }
    }
    if (read.tags > read.limits.max_tags) {
        fail(read, ErrorDetail::TOO_MANY_ELEMENTS, "the feed has more `<` than the limit");
        return false;
    }
    if (read.equals > read.limits.max_equals) {
        fail(read, ErrorDetail::TOO_MANY_ATTRIBUTES, "the feed has more `=` than the limit");
        return false;
    }
    std::string joined = read.tail + std::string(part);
    if (joined.find(DOCTYPE) != std::string::npos) {
        fail(read, ErrorDetail::DOCTYPE, "a document type declaration is not permitted");
        return false;
    }
    size_t keep = std::min(joined.size(), DOCTYPE.size() - 1);
    read.tail = joined.substr(joined.size() - keep);
    if (EVP_DigestUpdate(read.digest.get(), part.data(), part.size()) != 1) {
        fail(read, ErrorDetail::READ, "OpenSSL cannot make the SHA-256 of the feed");
        return false;
    }
    return true;
}

// The read function that libxml2 calls for the next part of the file. Its form is that of
// xmlInputReadCallback: `buffer` has room for `size` bytes. Returns the number of bytes, 0
// at the end of the file, or -1 to stop the parser.
static int32_t read_part(void *context, char *buffer, int32_t size) {
    StreamRead *read = static_cast<StreamRead *>(context);
    if (read->failure_detail.has_value()) {
        return -1;
    }
    if (size <= 0) {
        return 0;
    }
    ssize_t got = 0;
    do {
        got = ::read(read->file.value, buffer, static_cast<size_t>(size));
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        fail(*read, ErrorDetail::READ, "the feed file cannot be read");
        return -1;
    }
    if (got == 0) {
        return 0;
    }
    if (!examine_part(*read, std::string_view(buffer, static_cast<size_t>(got)))) {
        return -1;
    }
    return static_cast<int32_t>(got);
}

// Opens the file at `path` for a read with these limits. Throws an internal error if the
// file cannot be opened.
static std::unique_ptr<StreamRead> open_read(const std::filesystem::path &path,
                                             const StreamLimits &limits) {
    std::unique_ptr<StreamRead> read = std::make_unique<StreamRead>();
    read->file = FileDescriptor(open(path.c_str(), O_RDONLY));
    if (read->file.value < 0) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::READ,
            .message = "the feed file cannot be opened",
        };
    }
    read->limits = limits;
    read->digest = DigestContext(EVP_MD_CTX_new());
    if (read->digest == nullptr ||
        EVP_DigestInit_ex(read->digest.get(), EVP_sha256(), nullptr) != 1) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DIGEST,
            .message = "OpenSSL cannot start a SHA-256",
        };
    }
    return read;
}

// Reads the rest of the file with the same counts. Throws a Refusal if a rule is broken.
static void drain(StreamRead &read) {
    std::string buffer(65536, '\0');
    for (;;) {
        if (read.failure_detail.has_value()) {
            throw_failure(read);
        }
        ssize_t got = 0;
        do {
            got = ::read(read.file.value, buffer.data(), buffer.size());
        } while (got < 0 && errno == EINTR);
        if (got < 0) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::READ,
                .message = "the feed file cannot be read",
            };
        }
        if (got == 0) {
            return;
        }
        examine_part(read, std::string_view(buffer.data(), static_cast<size_t>(got)));
    }
}

// The SHA-256 of all the bytes that the read examined, as 64 hexadecimal digits.
static std::string finish_digest(StreamRead &read) {
    std::string digest(EVP_MAX_MD_SIZE, '\0');
    uint32_t size = 0;
    if (EVP_DigestFinal_ex(read.digest.get(), reinterpret_cast<uint8_t *>(digest.data()), &size) !=
        1) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DIGEST,
            .message = "OpenSSL cannot finish a SHA-256",
        };
    }
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (size_t i = 0; i < size; i++) {
        uint8_t byte = static_cast<uint8_t>(digest[i]);
        text += digits[byte / 16];
        text += digits[byte % 16];
    }
    return text;
}

// True if the value of the attribute is one text, or no text. A list of nodes is only made
// for an entity reference.
static bool is_one_text(const xmlAttr *attribute) {
    const xmlNode *value = attribute->children;
    if (value == nullptr) {
        return true;
    }
    return value->type == XML_TEXT_NODE && value->next == nullptr;
}

// Examines `element` and the elements in it: the levels, the attributes of one element,
// attribute values, and the size of each namespace declaration. `depth` is 1 for the root.
// The counts of the whole feed are the counts of the read function.
static void check_feed_tree(xmlNode *element, int64_t depth) {
    if (depth > MAX_ELEMENT_DEPTH) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_DEEP,
            .message = "the feed has too many levels of elements",
        };
    }
    int64_t attributes = 0;
    for (xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        attributes = attributes + 1;
        if (!is_one_text(item)) {
            throw Refusal{
                .reason = ErrorReason::MALFORMED,
                .detail = ErrorDetail::ATTRIBUTE,
                .message = "the value of an attribute is not one text",
            };
        }
    }
    if (attributes > MAX_ELEMENT_ATTRIBUTES) {
        throw Refusal{
            .reason = ErrorReason::LIMIT,
            .detail = ErrorDetail::TOO_MANY_ATTRIBUTES,
            .message = "an element of the feed has too many attributes",
        };
    }
    for (xmlNs *item = element->nsDef; item != nullptr; item = item->next) {
        if (xmlStrlen(item->href) > DEFAULT_NAMESPACE_URI_BYTES ||
            xmlStrlen(item->prefix) > DEFAULT_NAMESPACE_PREFIX_BYTES) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::NAMESPACE_TOO_LONG,
                .message = "a namespace declaration is too long",
            };
        }
    }
    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        if (child->type == XML_ELEMENT_NODE) {
            check_feed_tree(child, depth + 1);
        }
    }
}

FeedDocument parse_feed(const std::filesystem::path &path, const StreamLimits &limits) {
    std::unique_ptr<StreamRead> read = open_read(path, limits);
    ParserContext context(xmlNewParserCtxt());
    if (context == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::PARSER,
            .message = "libxml2 cannot make a parser",
        };
    }
    Doc document(xmlCtxtReadIO(context.get(), read_part, nullptr, read.get(), "feed.xml", nullptr,
                               feed_options()));
    if (read->failure_detail.has_value()) {
        throw_failure(*read);
    }
    const xmlError *error = xmlCtxtGetLastError(context.get());
    if (document == nullptr) {
        if (error != nullptr && error->code == XML_ERR_RESOURCE_LIMIT) {
            throw Refusal{
                .reason = ErrorReason::LIMIT,
                .detail = ErrorDetail::PARSER_LIMIT,
                .message = "the feed is over a limit of the XML parser",
            };
        }
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the feed is not XML",
        };
    }
    if (document->intSubset != nullptr || document->extSubset != nullptr) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::DOCTYPE,
            .message = "a document type declaration is not permitted",
        };
    }
    // A document is also given for an error that the parser can continue after, for example
    // a prefix with no namespace declaration. Two readers can understand it in two ways.
    if (error != nullptr && error->level >= XML_ERR_ERROR) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the feed is not correct XML with namespaces",
        };
    }
    xmlNode *root = xmlDocGetRootElement(document.get());
    if (root == nullptr) {
        throw Refusal{
            .reason = ErrorReason::MALFORMED,
            .detail = ErrorDetail::NOT_XML,
            .message = "the feed has no root element",
        };
    }
    check_feed_tree(root, 1);
    drain(*read);
    std::string sha256 = finish_digest(*read);
    return {.document = std::move(document), .sha256 = sha256};
}

std::optional<PublicationValues> publication_values(xmlNode *element) {
    Node node(element);
    std::optional<std::string> publisher =
        node.attr("publisher").transform(trim).transform(copy_text);
    if (!node.exists() || !publisher.has_value()) {
        return std::nullopt;
    }
    return PublicationValues{
        .publisher = publisher.value(),
        .creation_instant = node.attr("creationInstant").transform(trim).transform(copy_text),
        .publication_id = node.attr("publicationId").transform(trim).transform(copy_text),
    };
}

FeedReader open_feed_reader(const std::filesystem::path &path, const StreamLimits &limits) {
    FeedReader feed;
    feed.read = open_read(path, limits);
    feed.reader = TextReader(
        xmlReaderForIO(read_part, nullptr, feed.read.get(), "feed.xml", nullptr, feed_options()));
    if (feed.reader == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::PARSER,
            .message = "libxml2 cannot make a reader",
        };
    }
    return feed;
}

// Throws the Refusal for a reader that stopped with an error.
static void throw_reader_failure(const FeedReader &feed) {
    if (feed.read->failure_detail.has_value()) {
        throw_failure(*feed.read);
    }
    throw Refusal{
        .reason = ErrorReason::MALFORMED,
        .detail = ErrorDetail::NOT_XML,
        .message = "the feed is not XML",
    };
}

// The prefix of a namespace, or "" for the default namespace or no namespace.
static std::string_view prefix_of(const xmlNs *ns) {
    if (ns == nullptr || ns->prefix == nullptr) {
        return "";
    }
    return reinterpret_cast<const char *>(ns->prefix);
}

// The URI of a namespace, or "" for no namespace.
static std::string_view href_of(const xmlNs *ns) {
    if (ns == nullptr || ns->href == nullptr) {
        return "";
    }
    return reinterpret_cast<const char *>(ns->href);
}

// True if `copy`, a copy of `source`, has the same prefix and namespace on each element and
// each attribute.
static bool same_prefixes(const xmlNode *source, const xmlNode *copy) {
    if (prefix_of(source->ns) != prefix_of(copy->ns) || href_of(source->ns) != href_of(copy->ns)) {
        return false;
    }
    const xmlAttr *source_attribute = source->properties;
    const xmlAttr *copy_attribute = copy->properties;
    while (source_attribute != nullptr && copy_attribute != nullptr) {
        if (prefix_of(source_attribute->ns) != prefix_of(copy_attribute->ns) ||
            href_of(source_attribute->ns) != href_of(copy_attribute->ns)) {
            return false;
        }
        source_attribute = source_attribute->next;
        copy_attribute = copy_attribute->next;
    }
    if (source_attribute != nullptr || copy_attribute != nullptr) {
        return false;
    }
    const xmlNode *source_child = source->children;
    const xmlNode *copy_child = copy->children;
    for (;;) {
        while (source_child != nullptr && source_child->type != XML_ELEMENT_NODE) {
            source_child = source_child->next;
        }
        while (copy_child != nullptr && copy_child->type != XML_ELEMENT_NODE) {
            copy_child = copy_child->next;
        }
        if (source_child == nullptr || copy_child == nullptr) {
            return source_child == nullptr && copy_child == nullptr;
        }
        if (!same_prefixes(source_child, copy_child)) {
            return false;
        }
        source_child = source_child->next;
        copy_child = copy_child->next;
    }
}

// Copies into the md:Extensions of the root of `document` the element `wanted` of the
// nearest md:EntitiesDescriptor around it that has one, if the descriptor has none of its
// own. MDRPI, sections 2.1 and 2.3: the element of a group applies to each descriptor in it.
static void inherit(const FeedReader &feed, xmlDoc *document, const Name &wanted) {
    Node root = root_of(document);
    std::optional<Node> own = root.find_child(MD.Extensions);
    if (own.has_value() && own.value().find_child(wanted).has_value()) {
        return;
    }
    for (size_t i = feed.groups.size(); i > 0; i--) {
        const GroupFrame &frame = feed.groups[i - 1];
        if (!frame.extensions.has_value()) {
            continue;
        }
        std::optional<Node> found = root_of(frame.extensions.value().get()).find_child(wanted);
        if (!found.has_value()) {
            continue;
        }
        xmlNode *copy = xmlDocCopyNode(found.value().raw, document, 1);
        if (copy == nullptr) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::INHERIT,
                .message = "libxml2 cannot copy an element",
            };
        }
        xmlAddChild(ensure_extensions(document), copy);
        return;
    }
}

// The descriptor `source` of the reader as a document of its own, with the changes 1 and 2
// of section 13.5.7.
static FeedEntity make_entity(const FeedReader &feed, xmlNode *source) {
    FeedEntity entity;
    entity.document = Doc(xmlNewDoc(BAD_CAST "1.0"));
    if (entity.document == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::COPY,
            .message = "libxml2 cannot make a document",
        };
    }
    xmlNode *copy = xmlDocCopyNode(source, entity.document.get(), 1);
    if (copy == nullptr) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::COPY,
            .message = "libxml2 cannot copy a descriptor",
        };
    }
    xmlDocSetRootElement(entity.document.get(), copy);
    // A namespace that an element of the copy uses and the copy does not declare is
    // declared on the root of the copy. A prefix that must change is a reason to skip.
    if (xmlReconciliateNs(entity.document.get(), copy) < 0 || !same_prefixes(source, copy)) {
        entity.prefix_changed = true;
    }
    entity.entity_id =
        Node(copy).attr("entityID").transform(trim).transform(copy_text).value_or("");
    for (const GroupFrame &frame : feed.groups) {
        if (frame.valid_until.has_value()) {
            entity.group_valid_until.push_back(frame.valid_until.value());
        }
    }
    inherit(feed, entity.document.get(), MDRPI.RegistrationInfo);
    inherit(feed, entity.document.get(), MDRPI.PublicationPath);
    return entity;
}

// The name of the element of the reader.
static Name reader_name(xmlTextReader *reader) {
    const xmlChar *local = xmlTextReaderConstLocalName(reader);
    const xmlChar *uri = xmlTextReaderConstNamespaceUri(reader);
    std::string_view local_text;
    std::string_view uri_text;
    if (local != nullptr) {
        local_text = reinterpret_cast<const char *>(local);
    }
    if (uri != nullptr) {
        uri_text = reinterpret_cast<const char *>(uri);
    }
    return {.local_name = local_text, .namespace_uri = uri_text};
}

std::optional<FeedEntity> next_entity(FeedReader &feed) {
    xmlTextReader *reader = feed.reader.get();
    for (;;) {
        if (feed.positioned) {
            feed.positioned = false;
        } else {
            feed.status = xmlTextReaderRead(reader);
        }
        if (feed.status < 0 || feed.read->failure_detail.has_value()) {
            throw_reader_failure(feed);
        }
        if (feed.status == 0) {
            return std::nullopt;
        }
        int32_t type = xmlTextReaderNodeType(reader);
        int32_t depth = xmlTextReaderDepth(reader);
        if (type == XML_READER_TYPE_END_ELEMENT) {
            if (!feed.groups.empty() && feed.groups.back().depth == depth &&
                reader_name(reader) == MD.EntitiesDescriptor) {
                feed.groups.pop_back();
            }
            continue;
        }
        if (type != XML_READER_TYPE_ELEMENT) {
            continue;
        }
        Name name = reader_name(reader);
        if (name == MD.EntitiesDescriptor) {
            if (xmlTextReaderIsEmptyElement(reader) != 1) {
                XmlText valid_until(xmlTextReaderGetAttribute(reader, BAD_CAST "validUntil"));
                GroupFrame frame = {.depth = depth};
                if (valid_until != nullptr) {
                    frame.valid_until =
                        std::string(trim(reinterpret_cast<const char *>(valid_until.get())));
                }
                feed.groups.push_back(std::move(frame));
            }
            continue;
        }
        if (name == MD.Extensions && !feed.groups.empty() &&
            feed.groups.back().depth == depth - 1) {
            xmlNode *source = xmlTextReaderExpand(reader);
            if (source == nullptr) {
                throw_reader_failure(feed);
            }
            Doc holder(xmlNewDoc(BAD_CAST "1.0"));
            xmlNode *copy = xmlDocCopyNode(source, holder.get(), 1);
            if (holder == nullptr || copy == nullptr) {
                throw Refusal{
                    .reason = ErrorReason::INTERNAL_ERROR,
                    .detail = ErrorDetail::COPY,
                    .message = "libxml2 cannot copy an element",
                };
            }
            xmlDocSetRootElement(holder.get(), copy);
            if (depth == 1) {
                std::optional<Node> info = Node(copy).find_child(MDRPI.PublicationInfo);
                if (info.has_value()) {
                    feed.root_publication = publication_values(info.value().raw);
                }
            }
            feed.groups.back().extensions = std::move(holder);
            feed.status = xmlTextReaderNext(reader);
            feed.positioned = true;
            continue;
        }
        if (name == MD.EntityDescriptor) {
            xmlNode *source = xmlTextReaderExpand(reader);
            if (source == nullptr) {
                throw_reader_failure(feed);
            }
            FeedEntity entity = make_entity(feed, source);
            if (depth == 0) {
                std::optional<Node> extensions =
                    root_of(entity.document.get()).find_child(MD.Extensions);
                if (extensions.has_value()) {
                    std::optional<Node> info = extensions.value().find_child(MDRPI.PublicationInfo);
                    if (info.has_value()) {
                        feed.root_publication = publication_values(info.value().raw);
                    }
                }
            }
            feed.status = xmlTextReaderNext(reader);
            feed.positioned = true;
            return entity;
        }
    }
}

std::optional<std::string> read_root_attribute(const std::filesystem::path &path,
                                               const char *name) {
    TextReader reader(xmlReaderForFile(path.c_str(), nullptr, feed_options()));
    if (reader == nullptr) {
        return std::nullopt;
    }
    for (;;) {
        int32_t status = xmlTextReaderRead(reader.get());
        if (status != 1) {
            return std::nullopt;
        }
        if (xmlTextReaderNodeType(reader.get()) != XML_READER_TYPE_ELEMENT) {
            continue;
        }
        XmlText value(xmlTextReaderGetAttribute(reader.get(), BAD_CAST name));
        if (value == nullptr) {
            return std::nullopt;
        }
        return std::string(reinterpret_cast<const char *>(value.get()));
    }
}

std::string finish_feed_reader(FeedReader &feed) {
    if (feed.status < 0) {
        throw_reader_failure(feed);
    }
    drain(*feed.read);
    return finish_digest(*feed.read);
}

} // namespace xml
