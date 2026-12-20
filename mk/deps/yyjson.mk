# yyjson, the JSON library: one C file. libyyjson.a has the parts that the executable uses.
# libyyjson_test.a adds JSON Pointer and JSON Patch for the unit tests. YYJSON_FLAGS removes
# JSON that is not standard and file functions from both libraries.
YYJSON_VERSION := 0.13.0
YYJSON_SHA256 := 34e0f62a2bc11ab20d601e8ca1cc2b2079503aa45119a19133d89d19b94a0fae
YYJSON_URL ?= https://github.com/ibireme/yyjson/archive/refs/tags/$(YYJSON_VERSION).tar.gz
YYJSON_FLAGS := -DYYJSON_DISABLE_NON_STANDARD=1 -DYYJSON_DISABLE_FILE=1

DEPS += yyjson
yyjson: $(DEPS_BUILT)/yyjson
$(DEPS_BUILT)/yyjson: $(DEPS_DIR)deps/yyjson.mk
	$(call fetch,yyjson,$(YYJSON_URL),$(YYJSON_SHA256))
	mkdir -p "$(DEPS_PREFIX)/lib" "$(DEPS_PREFIX)/include"
	cd "$(DEPS_WORK)/yyjson" \
	  && $(CC) $(CFLAGS) $(YYJSON_FLAGS) -DYYJSON_DISABLE_UTILS=1 -c src/yyjson.c -o yyjson.o \
	  && ar rcs "$(DEPS_PREFIX)/lib/libyyjson.a" yyjson.o \
	  && $(CC) $(CFLAGS) $(YYJSON_FLAGS) -c src/yyjson.c -o yyjson-test.o \
	  && ar rcs "$(DEPS_PREFIX)/lib/libyyjson_test.a" yyjson-test.o \
	  && cp src/yyjson.h "$(DEPS_PREFIX)/include/"
	$(call built,yyjson)
