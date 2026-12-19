// The errors of the XML parser. libxml2 keeps only the last one, so a warning can take the
// place of an error before it.
#pragma once

#include <libxml/xmlerror.h>

namespace xml {

// A structured error function of libxml2. `highest` is an xmlErrorLevel that gets the level
// of `error` if that is higher, or nullptr to keep nothing. The function writes nothing:
// stderr has only the log lines of the process, and an error has text of the document.
void note_parser_error(void *highest, const xmlError *error);

} // namespace xml
