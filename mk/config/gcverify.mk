# The code of the release build, linked dynamically with the Fil-C runtime and libc of
# FILC_PREFIX/pizfix/lib. Its tests run with the libpizlo.so of lib_gcverify, which checks
# the garbage collector and takes about two times as long. FILC_RUNTIME chooses another
# runtime of the Fil-C distribution (test, test_gcverify), and FILC_RUNTIME= the normal one,
# with no new build (Makefile). It is not for release: it runs only where these files are,
# and it has no --gc-sections pass, so check-symbols does not apply.
#
# DEBUG_FLAGS=-g gives the Fil-C runtime the debug
# information for more helpful errors, and a link with it needs about 2 GB of memory.
OPT ?= -Oz
DEBUG_FLAGS ?= -g0
FILC_RUNTIME ?= gcverify
LINK := dynamic
CONFIG_LDFLAGS :=
CHECK_SYMBOLS :=
define POST_LINK
cp $< $@
endef
