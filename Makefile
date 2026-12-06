# Builds build/saml-glovebox from src/*.cpp and the .cpp files of each namespace directory. The Dockerfile runs this with the Fil-C C++
# compiler (CXX) and the static libraries that pkg-config finds.
VERSION ?= 0.0.0
CXX ?= fil++
PKG_CONFIG ?= pkg-config
PACKAGES := xmlsec1-openssl zlib

# -Werror: a warning in the sources of this project stops the build.
WARNINGS := -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -Wformat=2 \
  -Wnull-dereference -Wimplicit-fallthrough -Werror -Wno-c23-extensions \
  -Wno-missing-designated-field-initializers
# -Wno-c23-extensions: src/rpc/dispatch.cpp uses #embed to put openrpc.json in the executable.
# #embed is in the C23 and C++26 standards, and clang has it for C++23 as an extension.
# -Wno-missing-designated-field-initializers: a struct is made with its field names
# (`Name value = {.field = ...}`), and a field that is not named gets its default.
# -ffunction-sections, -fdata-sections and --gc-sections remove the library code that the
# executable does not use.
CXXFLAGS := -std=c++23 -O2 -g0 -ffunction-sections -fdata-sections $(WARNINGS) \
  -DSAML_GLOVEBOX_VERSION='"$(VERSION)"' $(shell $(PKG_CONFIG) --cflags $(PACKAGES))
LDFLAGS := -static -Wl,--gc-sections
LIBS := -lyyjson $(shell $(PKG_CONFIG) --static --libs $(PACKAGES))

# Each directory of src/ with code of a namespace (docs/code-style.md, "Namespaces").
NAMESPACES := xml json rpc
SOURCES := $(sort $(wildcard src/*.cpp $(NAMESPACES:%=src/%/*.cpp)))
OBJECTS := $(patsubst src/%.cpp,build/%.o,$(SOURCES))
HEADERS := $(wildcard src/*.hpp src/testing/*.hpp $(NAMESPACES:%=src/%/*.hpp))
BUILD_DIRECTORIES := build/testing $(NAMESPACES:%=build/%)

# build/saml-glovebox is the executable. build/saml-glovebox-test is the same code with the
# test methods of src/testing/test_methods.cpp: only the tests use it.
all: build/saml-glovebox build/saml-glovebox-test

build/saml-glovebox: $(OBJECTS) build/testing/no_test_methods.o
	$(CXX) $(LDFLAGS) -o $@ $^ $(LIBS)
	strip $@

build/saml-glovebox-test: $(OBJECTS) build/testing/test_methods.o
	$(CXX) $(LDFLAGS) -o $@ $^ $(LIBS)
	strip $@

# src/rpc/dispatch.cpp has the bytes of openrpc.json (#embed), and
# src/descriptor_schema.cpp has the bytes of descriptor.schema.json.
build/%.o: src/%.cpp $(HEADERS) openrpc.json descriptor.schema.json | $(BUILD_DIRECTORIES)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIRECTORIES):
	mkdir -p $@

# The checks of the sources: SPECIFICATION.md, section 15.3. They compile nothing that
# runs. The `lint` stage of the Dockerfile runs them, with the headers of the libraries.
#   clang-format   the format of .clang-format
#   $(CXX) --analyze   the static analyzer of the Fil-C compiler (clang)
#   clang-tidy     the checks of .clang-tidy, with the include directories of the Fil-C compiler
#   cppcheck       a second static analyzer
ALL_SOURCES := $(SOURCES) $(sort $(wildcard src/testing/*.cpp))
# The checks of each file run at the same time, one process for each CPU.
JOBS ?= $(shell nproc)
ANALYZE_FLAGS := -std=c++23 -Wno-c23-extensions -DSAML_GLOVEBOX_VERSION='"0.0.0"' \
  $(shell $(PKG_CONFIG) --cflags $(PACKAGES))
# The include directories that the compiler prints, each one as an -isystem option.
COMPILER_INCLUDES = $(shell $(CXX) -E -v -x c++ /dev/null 2>&1 \
  | sed -n '/<...> search starts here/,/End of search list/p' | sed -n 's/^ /-isystem /p')

lint:
	clang-format --dry-run -Werror $(ALL_SOURCES) $(HEADERS)
	printf '%s\n' $(ALL_SOURCES) | xargs -P $(JOBS) -I {} \
	  $(CXX) --analyze --analyzer-output text -Werror $(ANALYZE_FLAGS) {} -o /dev/null
	printf '%s\n' $(ALL_SOURCES) | xargs -P $(JOBS) -I {} \
	  clang-tidy --quiet {} -- $(TIDY_TARGET) -nostdinc -nostdinc++ \
	  $(COMPILER_INCLUDES) $(ANALYZE_FLAGS)
	cppcheck -j $(JOBS) --std=c++23 --check-level=exhaustive --enable=warning,performance,portability \
	  --inline-suppr --suppress=missingIncludeSystem --error-exitcode=1 --quiet \
	  -DSAML_GLOVEBOX_VERSION='"0.0.0"' src

# The compiler options of `lint`, one on each line. tools/editor-setup.py gives them to the
# editor of a developer, with the headers that the Dockerfile target `headers` copies.
editor-flags:
	@printf '%s\n' $(TIDY_TARGET) -nostdinc -nostdinc++ $(COMPILER_INCLUDES) $(ANALYZE_FLAGS)

clean:
	rm -rf build

.PHONY: all clean editor-flags lint
