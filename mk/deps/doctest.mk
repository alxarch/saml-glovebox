# doctest: the header of the C++ test framework, in DEPS_PREFIX/include/doctest. It is only
# in the unit-test build and the lint build; the production executable does not include it.
DOCTEST_VERSION := 2.5.3
DOCTEST_SHA256 := eb4a39729d091e43d4d593888bf4d145ee9a0f0e13f7404484b6f2fb60d5d50f
DOCTEST_URL ?= https://github.com/doctest/doctest/releases/download/v$(DOCTEST_VERSION)/doctest-v$(DOCTEST_VERSION).tar.gz

DEPS += doctest
doctest: $(DEPS_BUILT)/doctest
$(DEPS_BUILT)/doctest: $(DEPS_DIR)deps/doctest.mk
	$(call fetch,doctest,$(DOCTEST_URL),$(DOCTEST_SHA256))
	mkdir -p "$(DEPS_PREFIX)/include/doctest"
	cp "$(DEPS_WORK)/doctest/doctest.h" "$(DEPS_PREFIX)/include/doctest/doctest.h"
	$(call built,doctest)
