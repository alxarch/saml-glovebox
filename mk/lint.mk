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
# the analyzer) has the headers that the file reads. A change of .clang-tidy, of the
# Makefile or of mk/lint.mk checks all the files again. clang-format and cppcheck are fast,
# and they check all the files.
LINT_CONFIG ?= .clang-tidy
LINT_DIR ?= $(BUILD_DIR)/lint
LINT_STAMPS := $(patsubst src/%.cpp,$(LINT_DIR)/%.stamp,$(ALL_SOURCES))

lint-changed: $(LINT_STAMPS)
	clang-format --dry-run -Werror $(ALL_SOURCES) $(HEADERS)
	$(CPPCHECK) src

# Fast checks only the files that changed and uses the lighter .clang-tidy-fast profile.
# Full checks every file with .clang-tidy. Keep `lint` and `lint-changed` for existing
# callers.
lint-fast:
	$(MAKE) -j$(JOBS) --output-sync lint-changed \
	  LINT_CONFIG=.clang-tidy-fast LINT_DIR=$(BUILD_DIR)/lint-fast
lint-full: lint

# The layout of .clang-format and the fast development check.
format:
	clang-format -i $(ALL_SOURCES) $(HEADERS)

check: lint-fast

$(LINT_DIR)/%.stamp: src/%.cpp $(LINT_CONFIG) Makefile mk/lint.mk
	@mkdir -p $(@D)
	$(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(ANALYZER_CONFIG) \
	  $(ANALYZE_FLAGS) \
	  -MMD -MP -MF $(LINT_DIR)/$*.d -MT $@ $< -o /dev/null
	$(CLANG_TIDY) --quiet --config-file=$(LINT_CONFIG) $< -- $(TIDY_FLAGS)
	touch $@

$(LINT_DIR)/testing/%.stamp: ANALYZER_CONFIG += $(TEST_ANALYZER_CONFIG)

-include $(wildcard $(LINT_DIR)/*.d $(LINT_DIR)/*/*.d)

# The analyzer on all the files, with no records and with its default options: it goes into
# the code of the templates (ANALYZER_CONFIG does not apply). It takes about two times the
# time of the analyzer in `lint`, so it is separate from `lint`.
TEST_ANALYZER_FLAGS := $(ANALYZE_FLAGS) $(TEST_ANALYZER_CONFIG)
analyze:
	printf '%s\n' $(filter-out src/testing/%,$(ALL_SOURCES)) | xargs -P $(JOBS) -I '{}' \
	  $(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(ANALYZE_FLAGS) '{}' -o /dev/null
	printf '%s\n' $(filter src/testing/%,$(ALL_SOURCES)) | xargs -P $(JOBS) -I '{}' \
	  $(CXX) --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $(TEST_ANALYZER_FLAGS) '{}' -o /dev/null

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

.PHONY: lint lint-changed lint-fast lint-full format check analyze editor-flags compile-commands
