# zlib, for the HTTP-Redirect binding: the message is deflated.
ZLIB_VERSION := 1.4
ZLIB_SHA256 := 4f11c512053d7bab8d9e9b89bde3575add3e4c50a383b42ef6cb837035fc5a7c
ZLIB_URL ?= https://github.com/madler/zlib/releases/download/v$(ZLIB_VERSION)/zlib-$(ZLIB_VERSION).tar.xz

DEPS += zlib
zlib: $(DEPS_BUILT)/zlib
$(DEPS_BUILT)/zlib: $(DEPS_DIR)deps/zlib.mk
	$(call fetch,zlib,$(ZLIB_URL),$(ZLIB_SHA256))
	cd "$(DEPS_WORK)/zlib" && CHOST="$(DEPS_HOST)" ./configure --static --prefix="$(DEPS_PREFIX)"
	$(MAKE) -C "$(DEPS_WORK)/zlib" libz.a
	$(MAKE) -C "$(DEPS_WORK)/zlib" install
	$(call built,zlib)
