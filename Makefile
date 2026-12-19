# Builds build/saml-glovebox from src/*.cpp and the .cpp files of each namespace directory.
# It uses the Fil-C C++ compiler (CXX) and the static libraries that pkg-config finds.
VERSION ?= 0.0.0
CXX ?= fil++
OBJCOPY ?= objcopy
OBJDUMP ?= objdump
PKG_CONFIG ?= pkg-config
PYTHON ?= python3
PACKAGES := xmlsec1-openssl zlib

# -Werror: a warning in the sources of this project stops the build.
WARNINGS := -Wall -Wextra -Wconversion -Wsign-conversion -Wshadow -Wformat=2 \
  -Wnull-dereference -Wimplicit-fallthrough -Werror -Wno-c23-extensions \
  -Wno-missing-designated-field-initializers
# -Wno-c23-extensions: src/embedded.cpp uses #embed to put openrpc.json, descriptor.schema.json,
# settings.schema.json, entity.schema.json, sql/replay/0001_replay.sql, feed-methods.schema.json
# and publish-methods.schema.json in the executable, and the test files use it for the
# fixtures under src/testing/fixtures/.
# #embed is in the C23 and C++26 standards, and clang has it for C++23 as an extension.
# -Wno-missing-designated-field-initializers: a struct is made with its field names
# (`Name value = {.field = ...}`), and a field that is not named gets its default.
# The doctest header of the C++ tests. The production executable does not include it.
DOCTEST_INCLUDE ?= /src/doctest/include
# The headers of the libraries are system headers: a warning in them is not a warning in the
# sources of this project, and -Werror does not stop the build. The analyzer and clang-tidy
# do not examine the library headers. pkg-config gives its include options with -I.
PACKAGE_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(PACKAGES))
PACKAGE_SYSTEM_CFLAGS := $(patsubst -I%,-isystem %,$(PACKAGE_CFLAGS))
# -ffunction-sections, -fdata-sections and --gc-sections remove the code and data that the
# executable does not use. -z pack-relative-relocs stores the static PIE relative relocations
# in DT_RELR instead of one 24-byte entry for each pointer.
# -Oz: optimize the project sources for size. The profile build replaces it with PROFILE_OPT.
# Fil-C does not support the sigaltstack call of doctest's fatal-signal handler.
OPT ?= -Oz
CXXFLAGS := -std=c++23 $(OPT) -g0 -ffunction-sections -fdata-sections $(WARNINGS) \
  $(PACKAGE_SYSTEM_CFLAGS) -isystem $(DOCTEST_INCLUDE) \
  -DDOCTEST_CONFIG_NO_POSIX_SIGNALS
# -MMD -MP: the compiler writes build/X.d, the headers and the #embed files that build/X.o
# reads. make reads these files, so a change of a header compiles only the files that read it.
DEPENDENCY_FLAGS := -MMD -MP
# The program that runs each compile, for example `ccache`. It is empty by default.
COMPILER_LAUNCHER ?=
LDFLAGS := -static -Wl,--gc-sections -Wl,-z,pack-relative-relocs
# The unit-test executable is not shipped. Keep its symbols and skip the dead-code pass so
# a test change links faster. It stays static so the test-unit image needs no Fil-C files.
TEST_LDFLAGS := -static
LIBS := -lyyjson $(shell $(PKG_CONFIG) --static --libs $(PACKAGES))
# The unit-test executable uses a yyjson library that has JSON Pointer and JSON Patch.
TEST_LIBS := -lyyjson_test $(filter-out -lyyjson,$(LIBS))

# Each directory of src/ with code of a namespace (docs/design/code-style.md, "Namespaces").
NAMESPACES := xml json rpc profiles
SOURCES := $(sort $(wildcard src/*.cpp $(NAMESPACES:%=src/%/*.cpp)))
OBJECTS := $(patsubst src/%.cpp,build/%.o,$(SOURCES))
HEADERS := $(wildcard src/*.hpp src/testing/*.hpp $(NAMESPACES:%=src/%/*.hpp))
BUILD_DIRECTORIES := build/testing $(NAMESPACES:%=build/%)

# build/saml-glovebox is the executable.
all: build/saml-glovebox

# build is the other name for the executable.
build: all

# The executable is linked without strip first, so that profiling tools and crash
# reports can use its symbols. build/saml-glovebox is the stripped copy.
build/saml-glovebox.unstripped: $(OBJECTS) build/testing/no_test_methods.o
	$(CXX) $(LDFLAGS) -o $@ $^ $(LIBS)

build/saml-glovebox: build/saml-glovebox.unstripped
	cp $< $@
	strip $@

# A separate build with debug information and frame pointers for profilers and debuggers.
# It stays optimized and keeps its symbol table. The full debug information is in the
# separate .debug file next to the executable. gdb reads that file through the
# .gnu_debuglink section of the executable. The objects and the debug file live in
# build/profile, so the release build and its cache stay small.
PROFILE_DIR := build/profile
PROFILE_OPT ?= $(OPT)
PROFILE_BINARY := $(PROFILE_DIR)/saml-glovebox
PROFILE_DEBUG := $(PROFILE_BINARY).debug
PROFILE_CXXFLAGS := $(patsubst $(OPT),$(PROFILE_OPT),$(patsubst -g0,-g,$(CXXFLAGS))) \
  -fno-omit-frame-pointer
PROFILE_OBJECTS := $(patsubst src/%.cpp,$(PROFILE_DIR)/%.o,$(SOURCES))
PROFILE_DIRECTORIES := $(PROFILE_DIR) $(PROFILE_DIR)/testing \
  $(NAMESPACES:%=$(PROFILE_DIR)/%)

$(PROFILE_BINARY) $(PROFILE_DEBUG) &: $(PROFILE_OBJECTS) $(PROFILE_DIR)/testing/no_test_methods.o
	$(CXX) $(LDFLAGS) -o $(PROFILE_BINARY) $^ $(LIBS)
	$(OBJCOPY) --only-keep-debug $(PROFILE_BINARY) $(PROFILE_DEBUG)
	$(OBJCOPY) --strip-debug --add-gnu-debuglink=$(PROFILE_DEBUG) $(PROFILE_BINARY)

profile: $(PROFILE_BINARY) $(PROFILE_DEBUG)

$(PROFILE_DIR)/%.o: src/%.cpp | $(PROFILE_DIRECTORIES)
	$(COMPILER_LAUNCHER) $(CXX) $(PROFILE_CXXFLAGS) $(DEPENDENCY_FLAGS) -c $< -o $@

$(PROFILE_DIR)/embedded.o: override COMPILER_LAUNCHER :=
$(PROFILE_DIR)/version.o: PROFILE_CXXFLAGS += -DSAML_GLOVEBOX_VERSION='"$(VERSION)"'

-include $(wildcard $(PROFILE_DIR)/*.d $(PROFILE_DIR)/*/*.d $(PROFILE_DIR)/*/*/*.d)

# The C++ tests call the functions of the executable directly, not through JSON-RPC. The
# unit-test executable defines its doctest main in src/testing/unit_tests.cpp.
UNIT_TEST_OBJECTS := $(filter-out build/main.o,$(OBJECTS)) \
  build/testing/unit_test_methods.o build/testing/unit_tests.o \
  build/testing/signature_tests.o \
  build/testing/signature_support.o build/testing/signature_metadata_tests.o \
  build/testing/signature_rule_tests.o \
  build/testing/content_tests.o \
  build/testing/rpc_tests.o build/testing/mode_tests.o \
  build/testing/descriptor_test_support.o build/testing/descriptor_json_tests.o \
  build/testing/refusal_tests.o build/testing/restriction_tests.o build/testing/sandbox_tests.o \
  build/testing/descriptor_xml_tests.o \
  build/testing/decrypt_support.o build/testing/decrypt_tests.o build/testing/key_tests.o \
  build/testing/redirect_tests.o build/testing/feed_tests.o \
  build/testing/xml_test_support.o build/testing/worst_tests.o
build/saml-glovebox-unit-test: $(UNIT_TEST_OBJECTS)
	$(CXX) $(TEST_LDFLAGS) -o $@ $^ $(TEST_LIBS)

unit-tests: build/saml-glovebox-unit-test
	./build/saml-glovebox-unit-test

# The tests in the dev container: the C++ unit tests, the integration tests of test/ and
# the Python SDK tests. The Dockerfile test stages run the integration tests in sealed
# images without Fil-C files, and CI runs the PostgreSQL tests.
test: all
	$(MAKE) check-symbols
	$(MAKE) unit-tests
	$(MAKE) test-integration
	$(MAKE) test-sdk

test-integration: all
	SAML_GLOVEBOX="$(CURDIR)/build/saml-glovebox" \
	  SAML_GLOVEBOX_VERSION="$(VERSION)" $(PYTHON) -I test/run_tests.py

test-sdk: all
	cd python && SAML_GLOVEBOX="$(CURDIR)/build/saml-glovebox" \
	  SAML_GLOVEBOX_VERSION="$(VERSION)" $(PYTHON) -m pytest -q -rs

build/%.o: src/%.cpp | $(BUILD_DIRECTORIES)
	$(COMPILER_LAUNCHER) $(CXX) $(CXXFLAGS) $(DEPENDENCY_FLAGS) -c $< -o $@

# src/embedded.cpp has the bytes of openrpc.json, descriptor.schema.json,
# settings.schema.json, entity.schema.json, sql/replay/0001_replay.sql, feed-methods.schema.json
# and publish-methods.schema.json (#embed).
# ccache 4.11 does not read the files of #embed and can give an object with the old bytes,
# so this one small file compiles with no launcher.
build/embedded.o: override COMPILER_LAUNCHER :=

# The test files embed the fixtures under src/testing/fixtures/ with #embed. ccache 4.11
# does not read the files of #embed and can give an object with the old bytes, so the test
# objects compile with no launcher. The dependency files name the fixture files.
build/testing/%.o: override COMPILER_LAUNCHER :=

# Only build/version.o has the version, so a different VERSION compiles one file.
build/version.o: CXXFLAGS += -DSAML_GLOVEBOX_VERSION='"$(VERSION)"'

# The dependency files of the objects (build/, build/NAMESPACE/) and of `lint-changed`
# (build/lint/, build/lint/NAMESPACE/).
-include $(wildcard build/*.d build/*/*.d build/*/*/*.d)

$(BUILD_DIRECTORIES) $(PROFILE_DIRECTORIES):
	mkdir -p $@

# The checks of the sources: SPECIFICATION.md, section 15.4. They compile nothing that
# runs. The dev container and the `lint` stage of the Dockerfile run them, with the headers
# of the libraries.
#   clang-format   the format of .clang-format
#   $(CXX) --analyze   the static analyzer of the Fil-C compiler (clang)
#   clang-tidy     the checks of .clang-tidy, with the include directories of the Fil-C compiler
#   cppcheck       a second static analyzer
ALL_SOURCES := $(SOURCES) $(sort $(wildcard src/testing/*.cpp))
# The checks of each file run at the same time, one process for each CPU.
JOBS ?= $(shell nproc)
ANALYZE_FLAGS := -std=c++23 -Wno-c23-extensions -DSAML_GLOVEBOX_VERSION='"0.0.0"' \
  $(PACKAGE_SYSTEM_CFLAGS) -isystem $(DOCTEST_INCLUDE) \
  -DDOCTEST_CONFIG_NO_POSIX_SIGNALS
# The options of the analyzer only. c++-template-inlining=false: the analyzer does not go
# into the code of a template, for example of the standard library, when a function of this
# project calls it. It examines the functions of this project in about half of the time. It
# knows less about the result of such a call: it can report a problem that is not there.
# `make analyze` runs the analyzer without this option.
ANALYZER_CONFIG := -Xclang -analyzer-config -Xclang c++-template-inlining=false
# The doctest assertion macros trigger a false positive of the analyzer checker
# clang-analyzer-cplusplus.NewDeleteLeaks; the production sources keep that checker.
TEST_ANALYZER_CONFIG := -Xclang -analyzer-disable-checker -Xclang cplusplus.NewDeleteLeaks
# The include directories that the compiler prints, each one as an -isystem option.
COMPILER_INCLUDES = $(shell $(CXX) -E -v -x c++ /dev/null 2>&1 \
  | sed -n '/<...> search starts here/,/End of search list/p' | sed -n 's/^ /-isystem /p')
# The clang-tidy program. From version 22 it does not run its checks on the declarations of
# the system headers (the libraries, -isystem). The dev container and the `lint` stage of
# the Dockerfile give clang-tidy-22.
CLANG_TIDY ?= clang-tidy
# The target triple of the compiler. The Dockerfile writes it to /etc/filc-triple; outside
# the image it is empty. clang-tidy needs it to find the headers of the target.
FILC_TRIPLE ?= $(shell cat /etc/filc-triple 2>/dev/null)
TIDY_TARGET ?= $(if $(FILC_TRIPLE),--target=$(FILC_TRIPLE))
# The compiler options of clang-tidy.
TIDY_FLAGS = $(TIDY_TARGET) -nostdinc -nostdinc++ $(COMPILER_INCLUDES) $(ANALYZE_FLAGS)
# cppcheck defines no macro of the compiler, and src/sandbox.cpp stops with #error if it does
# not know the architecture. x86_64 on each machine: the result is the same on all of them,
# and it is the architecture with more code in src/sandbox.cpp.
CPPCHECK := cppcheck -j $(JOBS) --std=c++23 --check-level=exhaustive \
  --enable=warning,performance,portability --inline-suppr --suppress=missingIncludeSystem \
  --error-exitcode=1 --quiet -D__x86_64__ -DSAML_GLOVEBOX_VERSION='"0.0.0"'

# The analyzer and clang-tidy take minutes, and the other two take seconds: these run first.
# LINT_CACHE is a directory with a record of each file that passed the analyzer and clang-tidy
# (tools/lint-file.sh). It is empty by default: all files are checked. A record that no run
# used for 30 days is removed.
# LINT_PART=N LINT_PARTS=M checks each M-th file, from file N. Part 1 also runs clang-format
# and cppcheck, for all the files.
LINT_CACHE ?=
LINT_PART ?= 1
LINT_PARTS ?= 1
lint: export CXX := $(CXX)
lint: export CLANG_TIDY := $(CLANG_TIDY)
lint: export LINT_CACHE := $(LINT_CACHE)
lint: export ANALYZE_FLAGS := $(ANALYZE_FLAGS)
lint: export LINT_ANALYZER_CONFIG := $(ANALYZER_CONFIG)
lint: export LINT_TIDY_FLAGS = $(TIDY_FLAGS)
lint:
ifeq ($(LINT_PART),1)
	clang-format --dry-run -Werror $(ALL_SOURCES) $(HEADERS)
	$(CPPCHECK) src
endif
	printf '%s\n' $(ALL_SOURCES) | awk 'NR % $(LINT_PARTS) == $(LINT_PART) % $(LINT_PARTS)' \
	  | xargs -P $(JOBS) -n 1 tools/lint-file.sh
	if [ -n "$(LINT_CACHE)" ]; then find "$(LINT_CACHE)" -type f -mtime +30 -delete; fi

# The checks of `lint` for the development loop. The analyzer and clang-tidy check only the
# .cpp files that changed after their last pass, or that read a header that changed:
#   make -j$(nproc) --output-sync lint-changed
# For each file that passes, build/lint/X.stamp records the pass, and build/lint/X.d (from
# the analyzer) has the headers that the file reads. A change of .clang-tidy or of the
# Makefile checks all the files again. clang-format and cppcheck are fast, and they check
# all the files.
LINT_CONFIG ?= .clang-tidy
LINT_DIR ?= build/lint
LINT_STAMPS := $(patsubst src/%.cpp,$(LINT_DIR)/%.stamp,$(ALL_SOURCES))

lint-changed: $(LINT_STAMPS)
	clang-format --dry-run -Werror $(ALL_SOURCES) $(HEADERS)
	$(CPPCHECK) src

# Fast checks only the files that changed and uses the lighter .clang-tidy-fast profile.
# Full checks every file with .clang-tidy. Keep `lint` and `lint-changed` for existing
# callers.
lint-fast:
	$(MAKE) -j$(JOBS) --output-sync lint-changed \
	  LINT_CONFIG=.clang-tidy-fast LINT_DIR=build/lint-fast
lint-full: lint

# The layout of .clang-format and the fast development check.
format:
	clang-format -i $(ALL_SOURCES) $(HEADERS)

check: lint-fast

$(LINT_DIR)/%.stamp: src/%.cpp $(LINT_CONFIG) Makefile
	@mkdir -p $(@D)
	$(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(ANALYZER_CONFIG) \
	  $(ANALYZE_FLAGS) \
	  -MMD -MP -MF $(LINT_DIR)/$*.d -MT $@ $< -o /dev/null
	$(CLANG_TIDY) --quiet --config-file=$(LINT_CONFIG) $< -- $(TIDY_FLAGS)
	touch $@

$(LINT_DIR)/testing/%.stamp: ANALYZER_CONFIG += $(TEST_ANALYZER_CONFIG)

# The analyzer on all the files, with no records and with its default options: it goes into
# the code of the templates (ANALYZER_CONFIG does not apply). It takes about two times the
# time of the analyzer in `lint`, so it is separate from `lint`.
TEST_ANALYZER_FLAGS := $(ANALYZE_FLAGS) $(TEST_ANALYZER_CONFIG)
analyze:
	printf '%s\n' $(filter-out src/testing/%,$(ALL_SOURCES)) | xargs -P $(JOBS) -I '{}' \
	  $(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(ANALYZE_FLAGS) '{}' -o /dev/null
	printf '%s\n' $(filter src/testing/%,$(ALL_SOURCES)) | xargs -P $(JOBS) -I '{}' \
	  $(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(TEST_ANALYZER_FLAGS) '{}' -o /dev/null

# The dependency boundaries of src/: the XML layer, the process state, the JSON edge and
# the low profile policy. It needs Python 3 and reads no compiled code.
# The executable has no code for sockets, name resolution or a second process.
check-symbols: build/saml-glovebox.unstripped
	OBJDUMP="$(OBJDUMP)" sh tools/check-symbols.sh $< "$(CXX)"

check-dependencies:
	$(PYTHON) tools/check-dependencies.py

# The third-party notices have the library versions of the Dockerfile. It needs Python 3.
check-notices:
	$(PYTHON) tools/check-notices.py

# The tests and the symbols that docs/assurance/ names are in the sources. It needs Python 3.
check-assurance:
	$(PYTHON) tools/check-assurance.py

binary-version:
	@if [ -n "$(RELEASE_VERSION)" ]; then \
	  $(PYTHON) tools/set-version.py binary "$(RELEASE_VERSION)"; \
	elif [ -n "$(RELEASE_BUMP)" ]; then \
	  $(PYTHON) tools/set-version.py binary --bump "$(RELEASE_BUMP)"; \
	else \
	  echo "usage: make binary-version RELEASE_VERSION=0.2.0 | RELEASE_BUMP=minor" >&2; \
	  exit 2; \
	fi

sdk-version:
	@if [ -n "$(RELEASE_VERSION)" ]; then \
	  $(PYTHON) tools/set-version.py sdk "$(RELEASE_VERSION)"; \
	elif [ -n "$(RELEASE_BUMP)" ]; then \
	  $(PYTHON) tools/set-version.py sdk --bump "$(RELEASE_BUMP)"; \
	else \
	  echo "usage: make sdk-version RELEASE_VERSION=0.2.0 | RELEASE_BUMP=minor" >&2; \
	  exit 2; \
	fi

# The compiler options of `lint`, one on each line. `compile-commands` gives them to an
# editor in the dev container, with the sources of `ALL_SOURCES`.
editor-flags:
	@printf '%s\n' $(TIDY_FLAGS)

# Writes compile_commands.json for an editor with clangd. The dev container runs this after
# it creates the container.
compile-commands:
	@set -eu; \
	  flags=$$(mktemp); \
	  trap 'rm -f "$$flags"' EXIT; \
	  $(MAKE) --silent editor-flags > "$$flags"; \
	  arguments=$$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$$/"/' "$$flags" | paste -sd, -); \
	  { \
	    printf '[\n'; \
	    first=1; \
	    for source in $(ALL_SOURCES); do \
	      if [ "$$first" -eq 0 ]; then printf ',\n'; fi; \
	      first=0; \
	      printf '  {\n'; \
	      printf '    "directory": "%s",\n' "$(CURDIR)"; \
	      printf '    "file": "%s/%s",\n' "$(CURDIR)" "$$source"; \
	      printf '    "arguments": ["clang++", %s, "-c", "%s/%s"]\n' "$$arguments" "$(CURDIR)" "$$source"; \
	      printf '  }'; \
	    done; \
	    printf '\n]\n'; \
	  } > compile_commands.json

clean:
	rm -rf build

.PHONY: all analyze check-assurance check-dependencies check-notices check-symbols clean compile-commands editor-flags lint lint-changed \
  lint-fast lint-full format check unit-tests test test-integration test-sdk build profile \
  binary-version sdk-version
