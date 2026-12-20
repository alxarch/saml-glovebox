# The release build with debug information and frame pointers, for profilers and debuggers.
# It stays optimized and static, and keeps its symbol table for perf. The full debug
# information is in build/profile/saml-glovebox.debug: the executable has a .gnu_debuglink
# section that points to it, so gdb finds it when both files are in build/profile.
OPT ?= -Oz
DEBUG_FLAGS ?= -g -fno-omit-frame-pointer
LINK := static
CONFIG_LDFLAGS := -Wl,--gc-sections -Wl,-z,pack-relative-relocs
CHECK_SYMBOLS := yes
define POST_LINK
$(OBJCOPY) --only-keep-debug $< $@.debug
$(OBJCOPY) --strip-debug --add-gnu-debuglink=$@.debug $< $@
endef
