# libxml2 with only the parts that saml-glovebox and xmlsec use: the tree, the push parser, the
# reader (saml-glovebox feed), XPath, XPointer (the XPointer transform of xmlsec calls
# xmlXPtrEval), canonicalization and output. The parts that can load a resource or read a
# DTD are not in the library: catalogs, XInclude, DTD validation, XML Schemas, RELAX NG and
# Schematron (with their regular expressions and patterns). HTML, SAX1 and the xmlWriter
# are not used. Without ICU and iconv it reads UTF-8, UTF-16, the ISO-8859 encodings and
# ASCII, which is sufficient for SAML.
LIBXML2_VERSION := 2.15.4
LIBXML2_SHA256 := 98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821
LIBXML2_URL ?= https://download.gnome.org/sources/libxml2/$(basename $(LIBXML2_VERSION))/libxml2-$(LIBXML2_VERSION).tar.xz

DEPS += libxml2
libxml2: $(DEPS_BUILT)/libxml2
$(DEPS_BUILT)/libxml2: $(DEPS_DIR)deps/libxml2.mk
	$(call fetch,libxml2,$(LIBXML2_URL),$(LIBXML2_SHA256))
	cd "$(DEPS_WORK)/libxml2" && ./configure \
	  --host="$(DEPS_HOST)" \
	  --prefix="$(DEPS_PREFIX)" \
	  --disable-shared \
	  --enable-static \
	  --without-icu \
	  --without-python \
	  --without-zlib \
	  --without-http \
	  --without-readline \
	  --without-history \
	  --without-debug \
	  --without-modules \
	  --without-legacy \
	  --without-catalog \
	  --without-xinclude \
	  --without-valid \
	  --without-schemas \
	  --without-relaxng \
	  --without-schematron \
	  --without-html \
	  --without-iconv \
	  --without-pattern \
	  --without-regexps \
	  --without-sax1 \
	  --without-writer
	$(MAKE) -C "$(DEPS_WORK)/libxml2"
	$(MAKE) -C "$(DEPS_WORK)/libxml2" install
	$(call built,libxml2)
