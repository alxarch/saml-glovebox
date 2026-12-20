# Builds saml-glovebox from src/*.cpp and the .cpp files of each namespace directory, with
# the Fil-C C++ compiler and the static libraries of DEPS_PREFIX (mk/deps.mk).
#
#   make                      the release build: build/release/saml-glovebox
#   make CONFIG=gcverify test the tests with the checking Fil-C runtimes: build/gcverify/
#   make CONFIG=profile       the build for profilers and debuggers: build/profile/
#   make test                 the C++ unit tests, the integration tests and the SDK tests
#
# CONFIG names a file of mk/config/: the optimization, the debug information and the way
# the executable is linked. Each CONFIG has its own directory BUILD_DIR/CONFIG, so the
# builds do not replace the objects of each other. BUILD_DIR/CONFIG/compile-flags and
# link-flags record the options, the toolchain and the libraries of the last build: a change
# of them compiles or links again.
VERSION ?= 0.0.0
CONFIG ?= release
BUILD_DIR ?= build
B := $(BUILD_DIR)/$(CONFIG)

ifeq ($(origin CXX),default)
CXX := fil++
endif
OBJCOPY ?= objcopy
OBJDUMP ?= objdump
STRIP ?= strip
PKG_CONFIG ?= pkg-config
PYTHON ?= python3
FILC_PREFIX ?= /opt/filc
DEPS_PREFIX ?= /static
PKG_CONFIG_LIBDIR ?= $(DEPS_PREFIX)/lib/pkgconfig
DESTDIR ?=
bindir ?= /usr/bin
# The program that runs each compile, for example `ccache`. It is empty by default.
COMPILER_LAUNCHER ?=

ifeq ($(wildcard mk/config/$(CONFIG).mk),)
$(error CONFIG=$(CONFIG): there is no mk/config/$(CONFIG).mk)
endif
include mk/config/$(CONFIG).mk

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

PACKAGES := xmlsec1-openssl zlib
# The headers of the libraries are system headers: a warning in them is not a warning in the
# sources of this project, and -Werror does not stop the build. The analyzer and clang-tidy
# do not examine the library headers. pkg-config gives its include options with -I.
# make before 4.4 does not give exported variables to $(shell), so the variable is on the
# command line of pkg-config.
PKG_CONFIG_RUN := PKG_CONFIG_LIBDIR="$(PKG_CONFIG_LIBDIR)" $(PKG_CONFIG)
PACKAGE_CFLAGS := $(shell $(PKG_CONFIG_RUN) --cflags $(PACKAGES))
PACKAGE_SYSTEM_CFLAGS := $(patsubst -I%,-isystem %,$(PACKAGE_CFLAGS)) \
  -isystem $(DEPS_PREFIX)/include
LIBS := -lyyjson $(shell $(PKG_CONFIG_RUN) --static --libs $(PACKAGES))
# The unit-test executable uses a yyjson library that has JSON Pointer and JSON Patch.
TEST_LIBS := -lyyjson_test $(filter-out -lyyjson,$(LIBS))

# -ffunction-sections and -fdata-sections put each function and datum in its own section,
# for the --gc-sections pass of a static CONFIG.
# Fil-C does not support the sigaltstack call of doctest's fatal-signal handler.
CXXFLAGS := -std=c++23 $(OPT) $(DEBUG_FLAGS) -ffunction-sections -fdata-sections $(WARNINGS) \
  $(PACKAGE_SYSTEM_CFLAGS) -DDOCTEST_CONFIG_NO_POSIX_SIGNALS
LDFLAGS := $(if $(filter static,$(LINK)),-static) $(CONFIG_LDFLAGS)
# The unit-test executable is not shipped: it keeps its symbols. A static CONFIG links it
# statically, so the test-unit image needs no Fil-C files.
# mold links it in 0.2 s, and GNU ld in 5 s. The dev container has mold. Without it, as in the
# stages of the Dockerfile, the linker is GNU ld, which always links the executable that ships.
TEST_LINKER ?= $(shell command -v mold 2>/dev/null)
TEST_LDFLAGS := $(if $(filter static,$(LINK)),-static) \
  $(if $(TEST_LINKER),--ld-path=$(TEST_LINKER))
# -MMD -MP: the compiler writes build/CONFIG/X.d, the headers and the #embed files that X.o
# reads. make reads these files, so a change of a header compiles only the files that read
# it.
DEPENDENCY_FLAGS := -MMD -MP

# Each directory of src/ with code of a namespace (docs/design/code-style.md, "Namespaces").
NAMESPACES := xml json rpc profiles
SOURCES := $(sort $(wildcard src/*.cpp $(NAMESPACES:%=src/%/*.cpp)))
HEADERS := $(wildcard src/*.hpp src/testing/*.hpp $(NAMESPACES:%=src/%/*.hpp))
TEST_SOURCES := $(filter-out src/testing/no_test_methods.cpp,$(sort $(wildcard src/testing/*.cpp)))
ALL_SOURCES := $(SOURCES) $(sort $(wildcard src/testing/*.cpp))

objects = $(patsubst src/%.cpp,$(B)/%.o,$1)
OBJECTS := $(call objects,$(SOURCES))
# The objects of the executable without its main: the C++ tests call these functions
# directly, not through JSON-RPC.
CORE_OBJECTS := $(filter-out $(B)/main.o,$(OBJECTS))
TEST_OBJECTS := $(call objects,$(TEST_SOURCES))

all: $(B)/saml-glovebox
build: all

# The executable is linked without strip first, so that profiling tools and crash reports
# can use its symbols. $(B)/saml-glovebox is the copy that POST_LINK of the CONFIG makes.
$(B)/saml-glovebox.unstripped: $(OBJECTS) $(B)/testing/no_test_methods.o $(B)/link-flags
	$(CXX) $(LDFLAGS) -o $@ $(filter %.o,$^) $(LIBS)

$(B)/saml-glovebox: $(B)/saml-glovebox.unstripped mk/config/$(CONFIG).mk
	$(POST_LINK)

# With debug information each link needs gigabytes of memory. For such a build the
# link of the unit tests waits for the link of the executable.
ifneq ($(filter -g,$(DEBUG_FLAGS)),)
$(B)/saml-glovebox-unit-test: | $(B)/saml-glovebox.unstripped
endif
$(B)/saml-glovebox-unit-test: $(CORE_OBJECTS) $(TEST_OBJECTS) $(B)/link-flags
	$(CXX) $(TEST_LDFLAGS) -o $@ $(filter %.o,$^) $(TEST_LIBS)

$(B)/%.o: src/%.cpp $(B)/compile-flags
	@mkdir -p $(@D)
	$(COMPILER_LAUNCHER) $(CXX) $(CXXFLAGS) $(DEPENDENCY_FLAGS) -c $< -o $@

# Only version.o has the version, so a different VERSION compiles one file.
$(B)/version.o: src/version.cpp $(B)/compile-flags $(B)/version
	@mkdir -p $(@D)
	$(COMPILER_LAUNCHER) $(CXX) $(CXXFLAGS) -DSAML_GLOVEBOX_VERSION='"$(VERSION)"' \
	  $(DEPENDENCY_FLAGS) -c $< -o $@

# ccache 4.11 does not read the files of #embed and can give an object with the old bytes,
# so the sources with an #embed (src/embedded.cpp and the tests with fixtures) compile with no
# launcher. Their dependency files name the embedded files. A header must not have an #embed:
# each source that reads it could then get the old bytes.
HASH := \#
EMBED_SOURCES := $(shell grep -lE '^[[:space:]]*$(HASH)[[:space:]]*embed' $(ALL_SOURCES) $(HEADERS))
ifneq ($(filter %.hpp,$(EMBED_SOURCES)),)
$(error $(HASH)embed in a header: $(filter %.hpp,$(EMBED_SOURCES)))
endif
$(call objects,$(EMBED_SOURCES)): override COMPILER_LAUNCHER :=

# $(call record,FILE,TEXT): writes TEXT to FILE if it is different, so that FILE is newer
# only after a change.
record = @mkdir -p $(@D); printf '%s\n' '$2' | cmp -s - $1 || printf '%s\n' '$2' >$1
# The dependency files of -MMD do not name the headers of the libraries, and no rule names the
# library files. So the records have the Fil-C version (mk/filc.mk) and the SHA-256 of each
# library recipe (mk/deps.mk).
INSTALLED := $(shell cat $(FILC_PREFIX)/version $(DEPS_PREFIX)/.built/* 2>/dev/null)
$(B)/compile-flags: FORCE
	$(call record,$@,$(CXX) $(CXXFLAGS) $(INSTALLED))
$(B)/link-flags: FORCE
	$(call record,$@,$(CXX) $(LDFLAGS) $(TEST_LDFLAGS) $(LIBS) $(INSTALLED))
$(B)/version: FORCE
	$(call record,$@,$(VERSION))

-include $(wildcard $(B)/*.d $(B)/*/*.d)

install: $(B)/saml-glovebox
	install -D -m 0755 $< $(DESTDIR)$(bindir)/saml-glovebox

# The build of an image (Dockerfile): the executable, the checks of a static CONFIG (a
# static-pie executable, check-symbols), and the install in DESTDIR.
dist: all
ifeq ($(LINK),static)
	file $(B)/saml-glovebox.unstripped | grep --quiet 'static-pie linked'
endif
	$(if $(CHECK_SYMBOLS),$(MAKE) check-symbols)
	$(MAKE) install

# The tests in the dev container: the C++ unit tests, the integration tests of test/ and
# the Python SDK tests. The Dockerfile test stages run the integration tests in sealed
# images without Fil-C files, and CI runs the PostgreSQL tests.
#
# FILC_RUNTIME=test, gcverify or test_gcverify runs the tests with that libpizlo.so of the
# pizfix, for a CONFIG that links the runtime dynamically. CONFIG=gcverify sets gcverify, and
# FILC_RUNTIME= runs its tests with the normal runtime.
FILC_RUNTIME ?=
ifneq ($(FILC_RUNTIME),)
ifneq ($(LINK),dynamic)
$(error FILC_RUNTIME needs a dynamically linked CONFIG, and CONFIG=$(CONFIG) is $(LINK))
endif
RUNTIME_ENV := LD_LIBRARY_PATH=$(FILC_PREFIX)/pizfix/lib_$(FILC_RUNTIME)
endif
# SAML_GLOVEBOX_DYNAMIC=1: test_version.py does not require a static executable.
TEST_ENV := $(RUNTIME_ENV) SAML_GLOVEBOX="$(abspath $(B)/saml-glovebox)" \
  SAML_GLOVEBOX_VERSION="$(VERSION)" $(if $(filter dynamic,$(LINK)),SAML_GLOVEBOX_DYNAMIC=1)

test: all
	$(if $(CHECK_SYMBOLS),$(MAKE) check-symbols)
	$(MAKE) unit-tests
	$(MAKE) test-integration
	$(MAKE) test-sdk

unit-tests: $(B)/saml-glovebox-unit-test
	$(RUNTIME_ENV) $(abspath $<)

# GROUP names a group of test/run_tests.py (core, saml, metadata, mutation, limits) or a
# module. The default is all of them.
GROUP ?=
test-integration: all
	$(TEST_ENV) $(PYTHON) -I test/run_tests.py $(GROUP)

test-sdk: all
	cd python && $(TEST_ENV) $(PYTHON) -m pytest -q -rs

# The executable has no code for sockets, name resolution or a second process. The check
# reads the code that the --gc-sections pass kept, so it needs a CONFIG with that pass.
check-symbols: $(B)/saml-glovebox.unstripped
ifeq ($(CHECK_SYMBOLS),)
	@echo "check-symbols: CONFIG=$(CONFIG) has no --gc-sections pass; use CONFIG=release" >&2; exit 2
endif
	OBJDUMP="$(OBJDUMP)" sh tools/check-symbols.sh $< "$(CXX)"

# The dependency boundaries of src/: the XML layer, the process state, the JSON edge and
# the low profile policy. It needs Python 3 and reads no compiled code.
check-dependencies:
	$(PYTHON) tools/check-dependencies.py

# The third-party notices have the library versions of mk/filc.mk and mk/deps/.
check-notices:
	$(PYTHON) tools/check-notices.py

# The tests and the symbols that docs/assurance/ names are in the sources.
check-assurance:
	$(PYTHON) tools/check-assurance.py

binary-version sdk-version:
	@if [ -n "$(RELEASE_VERSION)" ]; then \
	  $(PYTHON) tools/set-version.py $(@:-version=) "$(RELEASE_VERSION)"; \
	elif [ -n "$(RELEASE_BUMP)" ]; then \
	  $(PYTHON) tools/set-version.py $(@:-version=) --bump "$(RELEASE_BUMP)"; \
	else \
	  echo "usage: make $@ RELEASE_VERSION=0.2.0 | RELEASE_BUMP=minor" >&2; \
	  exit 2; \
	fi

# The static checks, the format and the editor files.
include mk/lint.mk

clean:
	rm -rf $(BUILD_DIR)

FORCE:

.PHONY: all build install dist test unit-tests test-integration test-sdk check-symbols \
  check-dependencies check-notices check-assurance binary-version sdk-version clean FORCE
