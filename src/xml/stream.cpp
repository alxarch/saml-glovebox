#include "stream.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <utility>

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
#include "../text.hpp"
#include "changes.hpp"
#include "names.hpp"
#include "parser_errors.hpp"
#include "parts.hpp"
#include "xml.hpp"

namespace xml {

static const std::string DOCTYPE = "<!DOCTYPE";

// The parser options of a feed: those of a message (section 6.3), with a dictionary and
// short text in the node. The dictionary keeps each name one time: it removes about 40
// percent of the allocations of a large feed.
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
        throw internal_error(ErrorDetail::PARSER, "the parser stopped without a cause");
    }
    const ErrorDetail detail = read.failure_detail.value();
    if (detail == ErrorDetail::DOCTYPE || detail == ErrorDetail::ENCODING) {
        throw malformed_error(detail, read.failure_message);
    }
    if (detail == ErrorDetail::READ) {
        throw internal_error(detail, read.failure_message);
    }
    throw limit_error(detail, read.failure_message);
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

// A read of the open file `file` with these limits. Throws an internal error if the file is
// not open.
static std::unique_ptr<StreamRead> open_read(FileDescriptor file, const StreamLimits &limits) {
    std::unique_ptr<StreamRead> read = std::make_unique<StreamRead>();
    read->file = std::move(file);
    if (read->file.value < 0) {
        throw internal_error(ErrorDetail::READ, "the feed file cannot be opened");
    }
    read->limits = limits;
    read->digest = DigestContext(EVP_MD_CTX_new());
    if (read->digest == nullptr ||
        EVP_DigestInit_ex(read->digest.get(), EVP_sha256(), nullptr) != 1) {
        throw internal_error(ErrorDetail::DIGEST, "OpenSSL cannot start a SHA-256");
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
            throw internal_error(ErrorDetail::READ, "the feed file cannot be read");
        }
        if (got == 0) {
            return;
        }
        examine_part(read, std::string_view(buffer.data(), static_cast<size_t>(got)));
    }
}

// The SHA-256 of all the bytes that the read examined, as 64 hexadecimal digits.
static std::string finish_digest(StreamRead &read) {
    std::array<uint8_t, EVP_MAX_MD_SIZE> digest = {};
    uint32_t size = 0;
    if (EVP_DigestFinal_ex(read.digest.get(), digest.data(), &size) != 1) {
        throw internal_error(ErrorDetail::DIGEST, "OpenSSL cannot finish a SHA-256");
    }
    return hex_text(std::span(digest).first(size));
}

// Examines `element` and the elements in it: the levels, the attributes of one element,
// attribute values, and the size of each namespace declaration. `depth` is 1 for the root.
// The counts of the whole feed are the counts of the read function.
static void check_feed_tree(xmlNode *element, int64_t depth, const StreamLimits &limits) {
    if (depth > MAX_ELEMENT_DEPTH) {
        throw limit_error(ErrorDetail::TOO_DEEP, "the feed has too many levels of elements");
    }
    int64_t attributes = 0;
    for (xmlAttr *item = element->properties; item != nullptr; item = item->next) {
        attributes = attributes + 1;
        if (!is_one_text(item)) {
            throw malformed_error(ErrorDetail::ATTRIBUTE,
                                  "the value of an attribute is not one text");
        }
    }
    if (attributes > MAX_ELEMENT_ATTRIBUTES) {
        throw limit_error(ErrorDetail::TOO_MANY_ATTRIBUTES,
                          "an element of the feed has too many attributes");
    }
    for (xmlNs *item = element->nsDef; item != nullptr; item = item->next) {
        if (xmlStrlen(item->href) > limits.namespace_uri_bytes ||
            xmlStrlen(item->prefix) > limits.namespace_prefix_bytes) {
            throw limit_error(ErrorDetail::NAMESPACE_TOO_LONG,
                              "a namespace declaration is too long");
        }
    }
    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        if (child->type == XML_ELEMENT_NODE) {
            check_feed_tree(child, depth + 1, limits);
        }
    }
}

FeedDocument parse_feed(FileDescriptor file, const StreamLimits &limits) {
    std::unique_ptr<StreamRead> read = open_read(std::move(file), limits);
    ParserContext context(xmlNewParserCtxt());
    if (context == nullptr) {
        throw internal_error(ErrorDetail::PARSER, "libxml2 cannot make a parser");
    }
    xmlErrorLevel highest = XML_ERR_NONE;
    xmlCtxtSetErrorHandler(context.get(), note_parser_error, &highest);
    Doc document(xmlCtxtReadIO(context.get(), read_part, nullptr, read.get(), "feed.xml", nullptr,
                               feed_options()));
    if (read->failure_detail.has_value()) {
        throw_failure(*read);
    }
    if (document == nullptr) {
        const xmlError *error = xmlCtxtGetLastError(context.get());
        if (error != nullptr && error->code == XML_ERR_RESOURCE_LIMIT) {
            throw limit_error(ErrorDetail::PARSER_LIMIT,
                              "the feed is over a limit of the XML parser");
        }
        throw malformed_error(ErrorDetail::NOT_XML, "the feed is not XML");
    }
    if (document->intSubset != nullptr || document->extSubset != nullptr) {
        throw malformed_error(ErrorDetail::DOCTYPE, "a document type declaration is not permitted");
    }
    // A document is also given for an error that the parser can continue after, for example
    // a prefix with no namespace declaration. Two readers can understand it in two ways.
    if (highest >= XML_ERR_ERROR) {
        throw malformed_error(ErrorDetail::NOT_XML, "the feed is not correct XML with namespaces");
    }
    xmlNode *root = xmlDocGetRootElement(document.get());
    if (root == nullptr) {
        throw malformed_error(ErrorDetail::NOT_XML, "the feed has no root element");
    }
    check_feed_tree(root, 1, read->limits);
    drain(*read);
    std::string sha256 = finish_digest(*read);
    return {.document = std::move(document), .sha256 = sha256};
}

std::optional<PublicationValues> publication_values(xmlNode *element) {
    std::optional<Node> found = Node(element).if_exists();
    if (!found.has_value()) {
        return std::nullopt;
    }
    Node node = found.value();
    std::optional<std::string> publisher =
        node.attr("publisher").transform(trim).transform(copy_text);
    if (!publisher.has_value()) {
        return std::nullopt;
    }
    return PublicationValues{
        .publisher = publisher.value(),
        .creation_instant = node.attr("creationInstant").transform(trim).transform(copy_text),
        .publication_id = node.attr("publicationId").transform(trim).transform(copy_text),
    };
}

FeedReader open_feed_reader(FileDescriptor file, const StreamLimits &limits) {
    FeedReader feed;
    feed.read = open_read(std::move(file), limits);
    feed.reader = TextReader(
        xmlReaderForIO(read_part, nullptr, feed.read.get(), "feed.xml", nullptr, feed_options()));
    if (feed.reader == nullptr) {
        throw internal_error(ErrorDetail::PARSER, "libxml2 cannot make a reader");
    }
    return feed;
}

// Throws the Refusal for a reader that stopped with an error.
static void throw_reader_failure(const FeedReader &feed) {
    if (feed.read->failure_detail.has_value()) {
        throw_failure(*feed.read);
    }
    throw malformed_error(ErrorDetail::NOT_XML, "the feed is not XML");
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

// Declares on the root of the copy `root` the prefix of each xsi:type of `element` and of the
// elements in it that has no declaration in the copy. Only a value uses that prefix, so
// xmlDocCopyNode does not see it. `source` is the element that `root` is a copy of: the copy
// has each declaration in the descriptor, so the missing one is around `source`.
static void declare_type_prefixes(xmlNode *root, const Node &source, xmlNode *element) {
    std::optional<std::string_view> type = Node(element).attr(XSI.type).transform(trim);
    if (type.has_value()) {
        std::string prefix;
        const size_t colon = type.value().find(':');
        if (colon != std::string_view::npos) {
            prefix = type.value().substr(0, colon);
        }
        if (!prefix_namespace(Node(element), prefix).has_value()) {
            const std::optional<std::string> uri = prefix_namespace(source, prefix);
            const xmlChar *name = prefix.empty() ? nullptr : BAD_CAST prefix.c_str();
            if (uri.has_value() && xmlNewNs(root, BAD_CAST uri.value().c_str(), name) == nullptr) {
                throw internal_error(ErrorDetail::COPY, "libxml2 cannot declare a namespace");
            }
        }
    }
    for (xmlNode *child = element->children; child != nullptr; child = child->next) {
        if (child->type == XML_ELEMENT_NODE) {
            declare_type_prefixes(root, source, child);
        }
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
            throw internal_error(ErrorDetail::INHERIT, "libxml2 cannot copy an element");
        }
        xmlAddChild(ensure_extensions(document), copy);
        return;
    }
}

// The descriptor `source` of the reader as a document of its own, with the namespaces
// and the elements that it inherits from the feed: see FeedEntity.
static FeedEntity make_entity(const FeedReader &feed, xmlNode *source) {
    FeedEntity entity;
    entity.document = Doc(xmlNewDoc(BAD_CAST "1.0"));
    if (entity.document == nullptr) {
        throw internal_error(ErrorDetail::COPY, "libxml2 cannot make a document");
    }
    xmlNode *copy = xmlDocCopyNode(source, entity.document.get(), 1);
    if (copy == nullptr) {
        throw internal_error(ErrorDetail::COPY, "libxml2 cannot copy a descriptor");
    }
    xmlDocSetRootElement(entity.document.get(), copy);
    // xmlDocCopyNode keeps each declaration in its place, and declares on the root of the copy
    // a namespace that a name uses and that only the feed declares. xmlReconciliateNs must
    // not follow: it gives the names the declarations of the root only, and thus changes the
    // prefix of a namespace that an inner element declares. The comparison guards this
    // behaviour of libxml2: a name in a different namespace must not be signed.
    if (!same_prefixes(source, copy)) {
        entity.prefix_changed = true;
    }
    declare_type_prefixes(copy, Node(source), copy);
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
                throw internal_error(ErrorDetail::COPY, "libxml2 cannot copy an element");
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

std::string finish_feed_reader(FeedReader &feed) {
    if (feed.status < 0) {
        throw_reader_failure(feed);
    }
    drain(*feed.read);
    return finish_digest(*feed.read);
}

} // namespace xml
