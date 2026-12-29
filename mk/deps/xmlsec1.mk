# xmlsec as a library only: the xmlsec1 command is not built. It reads the headers and the
# pkg-config files of OpenSSL and libxml2 in DEPS_PREFIX.
# - OpenSSL is the only crypto backend, linked in directly: --disable-crypto-dl removes the
#   run-time loading of backends, and with it libltdl.
# - libxslt is disabled: SAML does not use XSLT transforms.
# - The file, HTTP and FTP readers are disabled: a message cannot read a resource.
# - --disable-pedantic: pedantic mode adds -Werror, and the Fil-C clang (20) stops on
#   warnings in the xmlsec sources.
# - --enable-des: 1.3.14 disabled Triple DES by default; the process permits tripledes-cbc.
# - The experimental algorithms (ML-KEM, ML-DSA and SLH-DSA) are disabled. The process
#   permits only RSA and ECDSA signatures and AES, Triple DES and RSA/ECDH-ES encryption.
# - The algorithms that the profiles do not use are disabled: MD5, RIPEMD-160, SHA3, HMAC,
#   DH, DSA, EdDSA, XDH, ChaCha20, Camellia, PBKDF2 and HKDF.
# patches/xmlsec1-*.patch are changes of xmlsec that are not in a release. The start of each
# file states its reason.
XMLSEC1_VERSION := 1.3.14
XMLSEC1_SHA256 := ba4c9c1271ba746582a5b823bdaca31d423a4200489fc452acfd52f3d5073612
XMLSEC1_URL ?= https://github.com/lsh123/xmlsec/releases/download/$(XMLSEC1_VERSION)/xmlsec1-$(XMLSEC1_VERSION).tar.gz

DEPS += xmlsec1
xmlsec1: $(DEPS_BUILT)/xmlsec1
$(DEPS_BUILT)/xmlsec1: $(DEPS_DIR)deps/xmlsec1.mk $(wildcard $(PATCHES)/xmlsec1-*.patch) \
  $(DEPS_BUILT)/openssl $(DEPS_BUILT)/libxml2
	$(call fetch,xmlsec1,$(XMLSEC1_URL),$(XMLSEC1_SHA256))
	$(call patch,xmlsec1)
	cd "$(DEPS_WORK)/xmlsec1" && ./configure \
	  --host="$(DEPS_HOST)" \
	  --prefix="$(DEPS_PREFIX)" \
	  --disable-shared \
	  --enable-static \
	  --disable-crypto-dl \
	  --disable-apps-crypto-dl \
	  --disable-apps \
	  --with-openssl="$(DEPS_PREFIX)" \
	  --without-nss \
	  --without-gnutls \
	  --without-gcrypt \
	  --without-libxslt \
	  --disable-pedantic \
	  --disable-legacy-features \
	  --enable-des \
	  --disable-experimental-features \
	  --disable-files \
	  --disable-http \
	  --disable-ftp \
	  --disable-md5 \
	  --disable-ripemd160 \
	  --disable-sha3 \
	  --disable-hmac \
	  --disable-dh \
	  --disable-dsa \
	  --disable-eddsa \
	  --disable-xdh \
	  --disable-chacha20 \
	  --disable-camellia \
	  --disable-pbkdf2 \
	  --disable-hkdf \
	  --disable-ml-kem \
	  --disable-ml-dsa \
	  --disable-slh-dsa
	$(MAKE) -C "$(DEPS_WORK)/xmlsec1"
	$(MAKE) -C "$(DEPS_WORK)/xmlsec1" install
	$(call built,xmlsec1)
