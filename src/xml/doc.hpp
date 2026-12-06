// The type that owns a document of libxml2. It has the unusual C++ syntax of
// ../handles.hpp, which tells how to read it.
#pragma once

#include <memory>

#include <libxml/tree.h>

namespace xml {

struct ReleaseDoc {
    void operator()(xmlDoc *document) const {
        xmlFreeDoc(document);
    }
};
// An XML document of libxml2. It owns each node of its tree.
using Doc = std::unique_ptr<xmlDoc, ReleaseDoc>;

struct ReleaseNode {
    void operator()(xmlNode *node) const {
        xmlFreeNode(node);
    }
};
// A node that is not in the tree of its document any more, and the nodes in it. Release
// it before its document: its names can be in the dictionary of the document.
using DetachedNode = std::unique_ptr<xmlNode, ReleaseNode>;

struct ReleaseNodeList {
    void operator()(xmlNode *first) const {
        xmlFreeNodeList(first);
    }
};
// A list of nodes that is not in the tree of its document: the first node and the nodes
// after it (`next`). Release it before its document.
using DetachedNodes = std::unique_ptr<xmlNode, ReleaseNodeList>;

} // namespace xml
