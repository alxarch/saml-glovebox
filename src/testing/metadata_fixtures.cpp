// The metadata fixture bytes are embedded with #embed. A change to a file under fixtures/
// rebuilds this object; the Makefile keeps ccache away from it.
#include "metadata_fixtures.hpp"

const char METADATA_NOT_XML[] = {
#embed "fixtures/metadata/not_xml.txt" suffix(, '\0')
};

const char METADATA_ROOT_ONLY[] = {
#embed "fixtures/metadata/root_only.xml" suffix(, '\0')
};

const char METADATA_DOCTYPE[] = {
#embed "fixtures/metadata/doctype.xml" suffix(, '\0')
};
