# The release build: one static executable that needs no other file.
# -Oz: optimize the project sources for size. -g0: no debug information.
# --gc-sections removes the code and data that the executable does not use, and
# tools/check-symbols.sh reads what is left. -z pack-relative-relocs stores the static PIE
# relative relocations in DT_RELR instead of one 24-byte entry for each pointer.
OPT ?= -Oz
DEBUG_FLAGS ?= -g0
LINK := static
CONFIG_LDFLAGS := -Wl,--gc-sections -Wl,-z,pack-relative-relocs
CHECK_SYMBOLS := yes
define POST_LINK
cp $< $@
$(STRIP) $@
endef
