// The descriptor XML fixture bytes are embedded with #embed. A change to a file under
// fixtures/ rebuilds this object; the Makefile keeps ccache away from it.
#include "descriptor_xml_fixtures.hpp"

const char DESCRIPTOR_SP_ALL_MEMBERS[] = {
#embed "fixtures/descriptor_xml/sp_all_members.xml" suffix(, '\0')
};

const char DESCRIPTOR_ACCEPT_PREFIXES[] = {
#embed "fixtures/descriptor_xml/accept_prefixes.xml" suffix(, '\0')
};

const char DESCRIPTOR_ACCEPT_ATTRIBUTE_ORDER[] = {
#embed "fixtures/descriptor_xml/accept_attribute_order.xml" suffix(, '\0')
};

const char DESCRIPTOR_ACCEPT_WHITESPACE[] = {
#embed "fixtures/descriptor_xml/accept_whitespace.xml" suffix(, '\0')
};

const char DESCRIPTOR_ACCEPT_EMPTY_ELEMENT[] = {
#embed "fixtures/descriptor_xml/accept_empty_element.xml" suffix(, '\0')
};

const char DESCRIPTOR_ACCEPT_CDATA[] = {
#embed "fixtures/descriptor_xml/accept_cdata.xml" suffix(, '\0')
};
