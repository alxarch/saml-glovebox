# The libraries of the executable, compiled with Fil-C as static libraries in DEPS_PREFIX:
# OpenSSL, libxml2, zlib, yyjson and xmlsec, and the doctest header of the C++ tests.
#
#   make -f mk/deps.mk -j"$(nproc)" all
#   make -f mk/deps.mk -j"$(nproc)" openssl
#
# Each library has its file mk/deps/NAME.mk: its version, the SHA-256 of its source archive,
# and its build. tools/update-library.py writes the version and the SHA-256 lines. Only the
# files of mk/deps/ that exist are read, so the Dockerfile gives each library stage only the
# file of its library: a change of one library builds only its stage again.
#
# DEPS_PREFIX/.built/NAME records that NAME is installed, with the SHA-256 of its recipe and
# patches: the Makefile compiles again after a change of it. xmlsec needs OpenSSL and libxml2:
# with their files it builds them first, and without them their records must be in
# DEPS_PREFIX (the Dockerfile copies them from the stages of the two libraries).
DEPS_PREFIX ?= /static
DEPS_WORK ?= /tmp/deps
DEPS_DIR := $(dir $(lastword $(MAKEFILE_LIST)))
DEPS_BUILT := $(DEPS_PREFIX)/.built
PATCHES ?= $(DEPS_DIR)../patches

CC := filcc
CXX := fil++
# -ffunction-sections and -fdata-sections put each function and datum in its own section,
# so the --gc-sections pass of the executable removes the library code and data that it does
# not use.
CFLAGS := -O2 -g0 -ffunction-sections -fdata-sections
PKG_CONFIG_LIBDIR := $(DEPS_PREFIX)/lib/pkgconfig
FILC_PREFIX ?= /opt/filc
DEPS_HOST := $(shell cat $(FILC_PREFIX)/triple 2>/dev/null)
export CC CXX CFLAGS PKG_CONFIG_LIBDIR

# The variables of this command line are not for the make of a library: OpenSSL and the
# automake files have their own variables.
MAKEOVERRIDES :=

# $(call fetch,NAME,URL,SHA256): downloads a source archive, checks it, and extracts it to
# DEPS_WORK/NAME.
define fetch
	rm -rf "$(DEPS_WORK)/$1" && mkdir -p "$(DEPS_WORK)/$1"
	curl --fail --silent --show-error --location --output "$(DEPS_WORK)/$1.tar" "$2"
	echo "$3  $(DEPS_WORK)/$1.tar" | sha256sum --check
	tar --extract --strip-components=1 --directory "$(DEPS_WORK)/$1" --file "$(DEPS_WORK)/$1.tar"
	rm "$(DEPS_WORK)/$1.tar"
endef

# $(call patch,NAME): applies each PATCHES/NAME-*.patch. A patch that does not apply stops
# the build.
define patch
	for patch in $(PATCHES)/$1-*.patch; do \
	  if [ -e "$$patch" ]; then \
	    patch --directory="$(DEPS_WORK)/$1" --strip=1 --forward --batch <"$$patch" || exit 1; \
	  fi; \
	done
endef

# $(call built,NAME): records NAME, with the SHA-256 of this file and of the recipe and the
# patches of NAME, and removes its sources and objects.
define built
	mkdir -p "$(DEPS_BUILT)"
	cat "$(DEPS_DIR)deps.mk" $(filter %.mk %.patch,$^) | sha256sum | cut -d" " -f1 \
	  >"$(DEPS_BUILT)/$1"
	rm -rf "$(DEPS_WORK)/$1"
endef

DEPS :=
include $(sort $(wildcard $(DEPS_DIR)deps/*.mk))

all: $(DEPS)

.PHONY: all $(DEPS)
