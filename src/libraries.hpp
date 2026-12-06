// The libraries that the executable is linked with.
#pragma once

#include <string>
#include <vector>

struct Library {
    std::string name;
    std::string version;
};

// Starts libxml2 and xmlsec for the life of the process, with the options that all the
// XML work uses. Call it one time, before other work. Throws StartError if xmlsec cannot
// start, or if xmlsec is not the version that the executable was compiled with.
void start_libraries();

// The name and the version of each library, as the library itself reports it at run time.
std::vector<Library> library_versions();
