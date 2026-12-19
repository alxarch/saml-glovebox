#include "parser_errors.hpp"

#include <algorithm>

namespace xml {

void note_parser_error(void *highest, const xmlError *error) {
    if (highest == nullptr || error == nullptr) {
        return;
    }
    xmlErrorLevel *level = static_cast<xmlErrorLevel *>(highest);
    *level = std::max(*level, error->level);
}

} // namespace xml
