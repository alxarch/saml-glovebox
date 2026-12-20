# The checks of the sources, the format, and the files of an editor. The Makefile includes
# this file: ALL_SOURCES, HEADERS, CXX and PACKAGE_SYSTEM_CFLAGS are from it.
#
# The checks: SPECIFICATION.md, section 15.4. They compile nothing that runs. The dev
# container and the `lint` stage of the Dockerfile run them, with the headers of the
# libraries.
#   clang-format   the format of .clang-format
#   $(CXX) --analyze   the static analyzer of the Fil-C compiler (clang)
#   clang-tidy     the checks of .clang-tidy, with the include directories of the Fil-C compiler
#   cppcheck       a second static analyzer

# The checks of each file run at the same time, one process for each CPU.
JOBS ?= $(shell nproc)
ANALYZE_FLAGS := -std=c++23 -Wno-c23-extensions -DSAML_GLOVEBOX_VERSION='"0.0.0"' \
  $(PACKAGE_SYSTEM_CFLAGS) -DDOCTEST_CONFIG_NO_POSIX_SIGNALS
# The options of the analyzer only. c++-template-inlining=false: the analyzer does not go
# into the code of a template, for example of the standard library, when a function of this
# project calls it. It examines the functions of this project in about half of the time. It
# knows less about the result of such a call: it can report a problem that is not there.
ANALYZER_CONFIG := -Xclang -analyzer-config -Xclang c++-template-inlining=false
# The include directories that the compiler prints, each one as an -isystem option.
COMPILER_INCLUDES = $(shell $(CXX) -E -v -x c++ /dev/null 2>&1 \
  | sed -n '/<...> search starts here/,/End of search list/p' | sed -n 's/^ /-isystem /p')
# The clang-tidy program. From version 22 it does not run its checks on the declarations of
# the system headers (the libraries, -isystem). The dev container and the `lint` stage of
# the Dockerfile give clang-tidy-22.
CLANG_TIDY ?= clang-tidy
# The target triple of the compiler. mk/filc.mk writes it to FILC_PREFIX/triple; without
# the toolchain it is empty. clang-tidy needs it to find the headers of the target.
FILC_TRIPLE ?= $(shell cat $(FILC_PREFIX)/triple 2>/dev/null)
TIDY_TARGET ?= $(if $(FILC_TRIPLE),--target=$(FILC_TRIPLE))
# The compiler options of clang-tidy.
TIDY_FLAGS = $(TIDY_TARGET) -nostdinc -nostdinc++ $(COMPILER_INCLUDES) $(ANALYZE_FLAGS)
# cppcheck defines no macro of the compiler, and src/sandbox.cpp stops with #error if it does
# not know the architecture. x86_64 on each machine: the result is the same on all of them,
# and it is the architecture with more code in src/sandbox.cpp.
CPPCHECK := cppcheck -j $(JOBS) --std=c++23 --check-level=exhaustive \
  --enable=warning,performance,portability --inline-suppr --suppress=missingIncludeSystem \
  --error-exitcode=1 --quiet -D__x86_64__ -DSAML_GLOVEBOX_VERSION='"0.0.0"'

# clang-format and cppcheck take one second for all the files, so they run first. The analyzer
# and clang-tidy check only the files with no record of a pass in LINT_CACHE: the files that
# changed, or that read a header that changed (tools/lint-file.sh). `make lint LINT_CACHE=`
# checks all the files. A record that no run used for 30 days is removed.
LINT_CACHE ?= $(BUILD_DIR)/lint
lint: export CXX := $(CXX)
lint: export CLANG_TIDY := $(CLANG_TIDY)
lint: export LINT_CACHE := $(LINT_CACHE)
lint: export ANALYZE_FLAGS := $(ANALYZE_FLAGS)
lint: export LINT_ANALYZER_CONFIG := $(ANALYZER_CONFIG)
lint: export LINT_TIDY_FLAGS = $(TIDY_FLAGS)
lint:
	clang-format --dry-run -Werror $(ALL_SOURCES) $(HEADERS)
	$(CPPCHECK) src
	printf '%s\n' $(ALL_SOURCES) | xargs -P $(JOBS) -n 1 tools/lint-file.sh
	if [ -n "$(LINT_CACHE)" ]; then find "$(LINT_CACHE)" -type f -mtime +30 -delete; fi

# All the checks of the sources, before a push. The scripts need Python 3 and read no compiled
# code:
#   check-dependencies.py   the include boundaries of src/
#   check-notices.py        the third-party notices have the versions of mk/filc.mk and mk/deps/
#   check-assurance.py      the tests and the symbols that docs/assurance/ names exist
check:
	$(PYTHON) tools/check-dependencies.py
	$(PYTHON) tools/check-notices.py
	$(PYTHON) tools/check-assurance.py
	$(MAKE) lint

# Writes the layout of .clang-format.
format:
	clang-format -i $(ALL_SOURCES) $(HEADERS)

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

.PHONY: lint check format editor-flags compile-commands
